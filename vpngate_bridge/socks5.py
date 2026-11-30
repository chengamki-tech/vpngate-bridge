"""Static SOCKS5 exits: config loading and exit-id grammar.

A SOCKS5 exit is a remote proxy the bridge dials directly (no OpenVPN
container). The runtime config is a root-owned 0600 JSON file listing the
exits the operator has curated; it is the scope, not a discovery feed.
Proxy URLs, usernames, passwords and tokens must never be logged.
"""
import ipaddress
import json
import os
import re
import stat
import tempfile
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

MAX_CONFIG_BYTES = 1024 * 1024
_EXIT_ID = re.compile(r'[a-z0-9]+(?:-[a-z0-9]+)*')
_COUNTRY = re.compile(r'[A-Z]{2}')
_HOSTNAME_LABEL = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?')


def is_exit_id(value):
    """An exit id is a VPNGate country code (``US``) or a lowercase slug."""
    return isinstance(value, str) and bool(
        _COUNTRY.fullmatch(value) or _EXIT_ID.fullmatch(value))


_VPNGATE_SLOT = re.compile(r'([a-z]{2})-vg-(\d{2,})')


def vpngate_slot_id(country, number):
    """Exit id of a country's n-th VPNGate slot: ``JP``, then ``jp-vg-02`` ...

    The first slot keeps the bare country code so existing subscriptions and
    port assignments of single-relay deployments stay unchanged.
    """
    if not _COUNTRY.fullmatch(country) or type(number) is not int or number < 1:
        raise ValueError('invalid VPNGate slot')
    return country if number == 1 else f'{country.lower()}-vg-{number:02d}'


def vpngate_slot_country(exit_id):
    """The country of a VPNGate slot id, or None for any other exit id."""
    if isinstance(exit_id, str) and _COUNTRY.fullmatch(exit_id):
        return exit_id
    match = _VPNGATE_SLOT.fullmatch(exit_id) if isinstance(exit_id, str) else None
    return match.group(1).upper() if match and int(match.group(2)) >= 2 else None


def is_hostname(host):
    """A DNS name (one or more dot-separated labels), no trailing dot."""
    if not isinstance(host, str) or not host or len(host) > 253:
        return False
    return all(_HOSTNAME_LABEL.fullmatch(label) for label in host.split('.'))


def label_from_slug(slug):
    """Derive the human label from an exit id (``us-wa-tukwila-01`` -> ``US-WA-Tukwila-01``)."""
    if not is_exit_id(slug):
        raise ValueError('invalid exit id')
    parts = slug.split('-')
    labeled = []
    for index, part in enumerate(parts):
        labeled.append(part.upper() if index < 2 else part[:1].upper() + part[1:])
    return '-'.join(labeled)


@dataclass(frozen=True)
class SocksExit:
    exit_id: str
    country: str
    region: str
    city: str
    proxy_host: str
    proxy_port: int
    username: str
    password: str
    hint_exit_ip: str = ''
    proxy_scheme: str = 'socks5h'

    def __post_init__(self):
        if self.proxy_scheme not in ('socks5h', 'https'):
            raise ValueError('proxy scheme must be socks5h or https')


def parse_exit_proxy_url(url, *, allowed_schemes=('socks5h', 'https')):
    """Split a ``socks5h://`` or ``https://`` ``user:pass@host:port`` URL.

    Returns ``(scheme, host, port, username, password)``. Never log the result.
    """
    if not isinstance(url, str) or not url:
        raise ValueError('invalid proxy URL')
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in allowed_schemes or parsed.path or parsed.query or parsed.fragment:
        raise ValueError('proxy URL must use socks5h or https without path, query or fragment')
    if not parsed.hostname or parsed.port is None or not 1 <= parsed.port <= 65535:
        raise ValueError('proxy URL requires a host and a port 1-65535')
    username = urllib.parse.unquote(parsed.username) if parsed.username else ''
    password = urllib.parse.unquote(parsed.password) if parsed.password else ''
    if not username or not password:
        raise ValueError('proxy URL requires a username and password')
    host = parsed.hostname.lower()
    return parsed.scheme, host, parsed.port, username, password


def parse_proxy_url(url):
    """Split a ``socks5h://user:pass@host:port`` URL; never log the result.

    Returns ``(host, port, username, password)``. The URL must carry a
    non-empty username and password; anything else is a load-time error.
    """
    _, host, port, username, password = parse_exit_proxy_url(url, allowed_schemes=('socks5h',))
    return host, port, username, password


def _record(exit_id, record):
    if not is_exit_id(exit_id):
        raise ValueError('invalid exit id')
    country = record.get('country')
    if not isinstance(country, str) or not _COUNTRY.fullmatch(country):
        raise ValueError('exit country must be a two-letter code')
    region = record.get('region', '')
    city = record.get('city', '')
    if not isinstance(region, str) or not isinstance(city, str):
        raise ValueError('exit region and city must be strings')
    proxy_url = record.get('proxy_url')
    scheme, host, port, username, password = parse_exit_proxy_url(proxy_url)
    hint = record.get('hint_exit_ip', '')
    if hint:
        address = ipaddress.ip_address(hint)
        if not address.is_global:
            raise ValueError('hint exit IP must be a public address')
        hint = str(address)
    return SocksExit(exit_id, country, region, city, host, port, username, password, hint,
                     proxy_scheme=scheme)


def load_exits(path):
    """Load and validate the SOCKS5 exit config file.

    The file must be a regular file with no group/other permissions
    (mode 0600); a malformed entry fails the whole load, never silently
    skipping it. Returns the exits in file order.
    """
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError('SOCKS5 exit config must be a regular file')
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode & 0o077:
        raise ValueError('SOCKS5 exit config must not be group- or world-accessible')
    payload = path.read_bytes()
    if len(payload) > MAX_CONFIG_BYTES:
        raise ValueError('SOCKS5 exit config exceeds 1 MiB')
    try:
        records = json.loads(payload)
    except (ValueError, UnicodeError) as exc:
        raise ValueError('SOCKS5 exit config is not valid JSON') from exc
    if not isinstance(records, list):
        raise ValueError('SOCKS5 exit config must be a JSON list')
    exits, seen_ids, seen_endpoints, seen_hints = [], set(), set(), set()
    for record in records:
        if not isinstance(record, dict):
            raise ValueError('SOCKS5 exit record must be an object')
        exit_id = record.get('id')
        if exit_id in seen_ids:
            raise ValueError('duplicate SOCKS5 exit id')
        exit_ = _record(exit_id, record)
        # The endpoint identity includes the username: providers such as
        # ur.io share one gateway host:port across many proxy clients, and
        # the credential is what selects the client (and its exit). Two
        # records on the same host:port with different credentials are
        # different exits; only an identical host+port+username is a duplicate.
        endpoint = (exit_.proxy_scheme, exit_.proxy_host, exit_.proxy_port, exit_.username)
        if endpoint in seen_endpoints:
            raise ValueError('duplicate SOCKS5 proxy endpoint')
        if exit_.hint_exit_ip:
            if exit_.hint_exit_ip in seen_hints:
                raise ValueError('duplicate SOCKS5 exit IP')
            seen_hints.add(exit_.hint_exit_ip)
        seen_ids.add(exit_id)
        seen_endpoints.add(endpoint)
        exits.append(exit_)
    return exits


def read_records(path):
    """The raw records of a valid config file, for an edit that rewrites it."""
    load_exits(path)
    return json.loads(Path(path).read_bytes())


def save_records(path, records):
    """Atomically replace the config with records, keeping it 0600."""
    path = Path(path)
    payload = json.dumps(records, indent=1).encode('utf-8')
    if len(payload) > MAX_CONFIG_BYTES:
        raise ValueError('SOCKS5 exit config exceeds 1 MiB')
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix='.socks5-exits-')
    try:
        with os.fdopen(descriptor, 'wb') as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary, 0o600)
        load_exits(temporary)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
