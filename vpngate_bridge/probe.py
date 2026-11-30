"""Probe an already isolated SOCKS gateway; never open an unvalidated tunnel."""
import ipaddress
import json
import math
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request

from . import __version__
from .selection import Measurement, score


class ProbeError(Exception):
    """A candidate could not be verified and must not be advertised."""


class ExitRejected(ProbeError):
    """The exit answered but is not eligible (country, hosting, latency, address): a stable
    property of its network, unlike a connection failure, which may clear within minutes."""


class ClassificationError(ProbeError):
    """Unavailable metadata rejects a candidate without proving its subnet is bad."""


def _curl(proxy, url, output, format_string, *, proxy_auth=None, proxy_scheme='socks5h'):
    if proxy_scheme == 'socks5h':
        proxy_args = ['--socks5-hostname', proxy]
    elif proxy_scheme == 'https':
        proxy_args = ['--proxy', 'https://' + proxy]
    else:
        raise ValueError('unsupported proxy scheme')
    command = ['curl', '--disable', '--silent', '--show-error', '--fail', '--noproxy', '',
               *proxy_args, '--proto', '=https', '--connect-timeout', '10',
               '--max-time', '10', '--max-filesize', '1048576', '--output', output,
               '--write-out', format_string, url]
    if proxy_auth is not None:
        user, password = proxy_auth
        if not isinstance(user, str) or not user or not isinstance(password, str) or not password:
            raise ValueError('invalid proxy credentials')
        # Credentials travel only in the curl argv, never in a log line or error.
        # Index 9 is just after the proxy flag's value at index 8.
        command[9:9] = ['--proxy-user', user + ':' + password]
    try:
        result = subprocess.run(command, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=11)
        return result.stdout.decode('ascii').strip()
    except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
        raise ProbeError('gateway request failed') from exc


def probe(expected_country, uptime_ms, proxy, api_key, *, proxy_auth=None, proxy_scheme='socks5h'):
    if proxy_scheme not in ('socks5h', 'https'):
        raise ValueError('unsupported proxy scheme')
    if not re.fullmatch(r'[A-Za-z0-9.-]+:[0-9]{1,5}', proxy) or not 1 <= int(proxy.rsplit(':', 1)[1]) <= 65535:
        raise ValueError('invalid SOCKS address')
    if not isinstance(expected_country, str) or not re.fullmatch(r'[A-Z]{2}', expected_country):
        raise ValueError('invalid expected country')
    if type(uptime_ms) is not int or uptime_ms < 0:
        raise ValueError('invalid uptime')
    if proxy_auth is not None:
        user, password = proxy_auth
        if not isinstance(user, str) or not user or not isinstance(password, str) or not password:
            raise ValueError('invalid proxy credentials')
    ips, latencies = [], []
    for _ in range(3):
        try:
            # The first line is curl's body; the last is its end-to-end time.
            body = _curl(proxy, 'https://api.ipify.org/', '-', '\n%{time_total}',
                         proxy_auth=proxy_auth, proxy_scheme=proxy_scheme)
            address, elapsed = body.splitlines()
            address = str(ipaddress.ip_address(address))
            seconds = float(elapsed)
            if not math.isfinite(seconds) or not 0 <= seconds <= 10:
                raise ValueError('invalid time')
            ips.append(address)
            latencies.append(seconds * 1000)
        except (ValueError, TypeError) as exc:
            raise ProbeError('invalid exit probe response') from exc
    if len(set(ips)) != 1:
        raise ProbeError('exit IP changed during probe')
    if api_key:
        query = urllib.parse.urlencode({'q': ips[0], 'key': api_key})
        url = 'https://api.ipapi.is/?' + query
    else:
        url = 'https://whatsmyip.now/api/v1/lookup/' + ips[0]
    try:
        request = urllib.request.Request(url, headers={'User-Agent': f'vpngate-bridge/{__version__}'})
        with urllib.request.urlopen(request, timeout=10) as response:
            payload = response.read(65537)
        if len(payload) > 65536:
            raise ValueError('classification response too large')
        data = json.loads(payload)
        if api_key:
            country = data['location']['country_code']
            hosting = data['is_datacenter']
        else:
            if data.get('error'):
                raise ValueError('classification unavailable')
            country = data['country_code']
            hosting = data['is_hosting']
        if data['ip'] != ips[0] or type(hosting) is not bool or not isinstance(country, str):
            raise ValueError('incomplete classification')
    except urllib.error.HTTPError as exc:
        raise ClassificationError(f'exit classification HTTP {exc.code}') from None
    except urllib.error.URLError:
        raise ClassificationError('exit classification network error') from None
    except (OSError, ValueError, TypeError, KeyError):
        # Do not chain exceptions: URL errors can contain the API key.
        raise ClassificationError('exit classification invalid response') from None
    preliminary = Measurement(expected_country, country, ips[0], hosting, tuple(latencies), 0, uptime_ms)
    if score(preliminary) is None:
        raise ExitRejected('exit did not meet country, hosting, latency or address requirements')
    try:
        speed = float(_curl(proxy, 'https://speed.cloudflare.com/__down?bytes=1000000', '/dev/null',
                            '%{speed_download}', proxy_auth=proxy_auth, proxy_scheme=proxy_scheme)) * 8
        if not math.isfinite(speed) or speed <= 0:
            raise ValueError('invalid speed')
    except (ValueError, TypeError) as exc:
        raise ProbeError('speed test failed') from exc
    return Measurement(expected_country, country, ips[0], hosting, tuple(latencies), speed, uptime_ms)
