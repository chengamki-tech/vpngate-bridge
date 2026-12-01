"""Read 3x-ui client state; bridge traffic must be accounted separately."""
import http.cookiejar
import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass

from . import __version__


class PanelError(Exception):
    """The panel response cannot be trusted for authorization."""


# A panel inbound the gateway feature owns: remark gw-in-<lower-case country>.
# The bridge tolerates these enabled (they route through gateway balancers);
# any other enabled inbound still stops bridge accounting.
GATEWAY_INBOUND_REMARK_PREFIX = 'gw-in-'


def is_gateway_inbound(row):
    """True when an inbound list row is a panel-owned gateway inbound."""
    return (isinstance(row, dict) and isinstance(row.get('remark'), str)
            and row['remark'].startswith(GATEWAY_INBOUND_REMARK_PREFIX))


@dataclass(frozen=True)
class PanelClient:
    email: str
    uuid: str
    sub_id: str
    enabled: bool
    expiry_ms: int
    total_bytes: int
    panel_bytes: int
    panel_up: int = 0
    panel_down: int = 0

    def authorized(self, *, now_ms, unreported_bridge_bytes):
        if (type(now_ms) is not int or now_ms < 0 or type(unreported_bridge_bytes) is not int
                or unreported_bridge_bytes < 0 or not self.enabled or self.expiry_ms < 0):
            return False
        if self.expiry_ms and now_ms >= self.expiry_ms:
            return False
        return not self.total_bytes or self.panel_bytes + unreported_bridge_bytes < self.total_bytes


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Panel:
    def __init__(self, base_url, username, password, *, transient_retries=2, retry_delay=0.5):
        if not isinstance(base_url, str) or any(ord(ch) <= 32 for ch in base_url):
            raise ValueError('invalid panel URL')
        try:
            parts = urllib.parse.urlsplit(base_url)
            host = parts.hostname
            _ = parts.port
        except ValueError as exc:
            raise ValueError('invalid panel URL') from exc
        if not host or parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError('invalid panel URL')
        if parts.scheme == 'http':
            try:
                if not ipaddress.ip_address(host).is_loopback:
                    raise ValueError('HTTP panel access requires a loopback address')
            except ValueError as exc:
                raise ValueError('HTTP panel access requires a loopback address') from exc
        elif parts.scheme != 'https':
            raise ValueError('panel URL must use HTTPS')
        decoded = urllib.parse.unquote(parts.path)
        if any(segment in ('.', '..') for segment in decoded.split('/')) or '//' in decoded:
            raise ValueError('invalid panel base path')
        if not isinstance(username, str) or not username or not isinstance(password, str) or not password:
            raise ValueError('panel credentials required')
        self._base = base_url.rstrip('/') + '/'
        self._username, self._password = username, password
        self._cookies = http.cookiejar.CookieJar()
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(), urllib.request.HTTPCookieProcessor(self._cookies))
        self._logged_in = False
        self._csrf = None
        self._two_factor_code = None
        self._transient_retries = max(0, int(transient_retries))
        self._retry_delay = max(0.0, float(retry_delay))

    def _request_once(self, path, body=None):
        data = None if body is None else json.dumps(body).encode('utf-8')
        headers = {
            'Content-Type': 'application/json',
            'Accept': 'application/json',
            'User-Agent': f'vpngate-bridge/{__version__}',
        }
        if body is not None and self._csrf:
            headers['X-CSRF-Token'] = self._csrf
        request = urllib.request.Request(self._base + path, data=data, headers=headers)
        try:
            with self._opener.open(request, timeout=10) as response:
                payload = response.read(16 * 1024 * 1024 + 1)
            if len(payload) > 16 * 1024 * 1024:
                raise ValueError('response too large')
            result = json.loads(payload)
            if not isinstance(result, dict):
                raise ValueError('panel request unsuccessful')
            if result.get('success') is not True:
                # The panel's own short message (e.g. a port conflict) names
                # the problem; the request path is static and secret-free.
                message = result.get('msg')
                message = (''.join(ch for ch in message if ch.isprintable())[:120]
                           if isinstance(message, str) else '')
                raise PanelError(f'panel rejected {path.split("/")[-1]}'
                                 + (f': {message}' if message else ''))
            return result
        except urllib.error.HTTPError as exc:
            raise PanelError(f'panel HTTP {exc.code}') from None
        except urllib.error.URLError:
            raise PanelError('panel network error') from None
        except (OSError, ValueError, TypeError):
            # HTTP errors and URLs may contain secrets; do not expose their details.
            raise PanelError('invalid panel response') from None

    @staticmethod
    def _is_transient_error(exc):
        message = str(exc)
        return message == 'panel network error' or message in ('panel HTTP 502', 'panel HTTP 503', 'panel HTTP 504')

    def _request(self, path, body=None):
        """One request, tolerating brief panel restarts and expired sessions.

        The panel answers unauthenticated API calls with 404, so a
        session that died mid-run looks like a missing endpoint; the live
        service died on exactly that about six hours after login. When a
        call fails that way while logged in, log in again once (replaying
        the two-factor code given at login) and retry once instead of
        killing the service; brief connection/502-504 errors during a panel
        restart also retry a couple of times before failing closed.
        """
        relogged = False
        for attempt in range(self._transient_retries + 1):
            try:
                return self._request_once(path, body)
            except PanelError as exc:
                message = str(exc)
                if (self._logged_in and not relogged and message.startswith('panel HTTP ')
                        and message[len('panel HTTP '):] in ('401', '403', '404')):
                    relogged = True
                    self.login(two_factor_code=self._two_factor_code)
                    return self._request_once(path, body)
                if attempt < self._transient_retries and self._is_transient_error(exc):
                    time.sleep(self._retry_delay * (attempt + 1))
                    continue
                raise

    def _fetch_csrf_token(self):
        token = self._request_once('csrf-token').get('obj')
        if not isinstance(token, str) or not token or len(token) > 256 or any(ord(ch) < 33 or ord(ch) > 126 for ch in token):
            raise PanelError('invalid panel CSRF token')
        return token

    def login(self, *, two_factor_code=None):
        self._logged_in = False
        self._cookies.clear()
        self._csrf = None
        self._two_factor_code = two_factor_code
        self._csrf = self._fetch_csrf_token()
        body = {'username': self._username, 'password': self._password}
        if two_factor_code is not None:
            if not isinstance(two_factor_code, str) or not two_factor_code:
                raise ValueError('invalid two-factor code')
            body['twoFactorCode'] = two_factor_code
        self._request_once('login', body)
        if not self._cookies:
            raise PanelError('panel login did not provide a session cookie')
        # Login rotates the session: the panel clears everything the
        # anonymous session held, CSRF token included, so the pre-login
        # token is stale and every later POST would fail CSRF validation
        # (403). Re-fetch the token for the authenticated session.
        self._csrf = self._fetch_csrf_token()
        self._logged_in = True

    def push_global_totals(self, source_guid, totals):
        """Push absolute aggregate totals; these overlay rather than add to Xray usage."""
        if not self._logged_in:
            raise PanelError('panel login required')
        try:
            source = str(uuid.UUID(source_guid))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError('invalid traffic source GUID') from exc
        if not isinstance(totals, dict) or not totals:
            raise ValueError('nonempty traffic totals required')
        rows = []
        for email, values in totals.items():
            if (not isinstance(email, str) or not email or len(email) > 128 or any(ord(ch) < 33 for ch in email)
                    or not isinstance(values, (tuple, list)) or len(values) != 2
                    or any(type(n) is not int or not 0 <= n <= 2**63 - 1 for n in values)):
                raise ValueError('invalid traffic total')
            rows.append({'email': email, 'up': values[0], 'down': values[1]})
        self._request('panel/api/inbounds/pushClientTraffics', {'masterGuid': source, 'traffics': rows})

    def clients(self):
        if not self._logged_in:
            raise PanelError('panel login required')
        rows = self._request('panel/api/clients/list').get('obj')
        if not isinstance(rows, list):
            raise PanelError('invalid client list')
        result, emails, identifiers = [], set(), set()
        try:
            for row in rows:
                email, sub_id = row['email'], row['subId']
                identifier = str(uuid.UUID(row['uuid']))
                traffic = row['traffic']
                enabled = row['enable'] and traffic['enable']
                expiry, total, up, down = row['expiryTime'], row['totalGB'], traffic['up'], traffic['down']
                if (not isinstance(email, str) or not email or len(email) > 128 or any(ord(ch) < 33 for ch in email)
                        or not isinstance(sub_id, str) or len(sub_id) > 256
                        or type(row['enable']) is not bool or type(traffic['enable']) is not bool
                        or any(type(n) is not int for n in (expiry, total, up, down)) or min(total, up, down) < 0
                        or email in emails or identifier in identifiers or uuid.UUID(identifier).int == 0):
                    raise ValueError('invalid client record')
                emails.add(email)
                identifiers.add(identifier)
                result.append(PanelClient(email, identifier, sub_id, enabled, expiry, total, up + down, up, down))
        except (KeyError, ValueError, TypeError, AttributeError):
            raise PanelError('invalid client list') from None
        return result

    # -- provisioning (used by setup_panel; the service only reads) ---------

    def inbounds(self):
        if not self._logged_in:
            raise PanelError('panel login required')
        rows = self._request('panel/api/inbounds/list').get('obj')
        if rows is None:
            return []
        if not isinstance(rows, list):
            raise PanelError('invalid inbound list')
        try:
            return [{'id': int(row['id']), 'remark': str(row.get('remark', '')),
                     'enable': row['enable'] is True, 'port': int(row['port'])}
                    for row in rows]
        except (KeyError, ValueError, TypeError, AttributeError):
            raise PanelError('invalid inbound list') from None

    def add_management_inbound(self, remark, port):
        """Create a disabled VLESS inbound that only holds client records."""
        if not self._logged_in:
            raise PanelError('panel login required')
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError('invalid inbound port')
        row = self._request('panel/api/inbounds/add', {
            'enable': False, 'remark': remark, 'port': port, 'protocol': 'vless',
            'settings': {'clients': [], 'decryption': 'none'},
            'streamSettings': {'network': 'tcp', 'security': 'none'},
        }).get('obj')
        try:
            return int(row['id'])
        except (KeyError, ValueError, TypeError):
            raise PanelError('invalid inbound response') from None

    def add_client(self, email, inbound_id, *, total_bytes=0, expiry_ms=0):
        if not self._logged_in:
            raise PanelError('panel login required')
        if (not isinstance(email, str) or not email or len(email) > 128
                or any(ord(ch) < 33 or ord(ch) > 126 for ch in email)):
            raise ValueError('client name must be 1-128 printable ASCII characters without spaces')
        if type(total_bytes) is not int or total_bytes < 0 or type(expiry_ms) is not int or expiry_ms < 0:
            raise ValueError('invalid client quota or expiry')
        identifier = str(uuid.uuid4())
        self._request('panel/api/clients/add', {'client': {
            'id': identifier, 'email': email, 'subId': uuid.uuid4().hex[:16], 'enable': True,
            'totalGB': total_bytes, 'expiryTime': expiry_ms}, 'inboundIds': [inbound_id]})
        return identifier
