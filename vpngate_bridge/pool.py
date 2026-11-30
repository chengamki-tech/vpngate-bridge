"""Stage and revalidate private gateways before changing active routes."""
import ipaddress
import logging
import threading
from contextlib import contextmanager
from dataclasses import dataclass

from .docker_gateway import DirectGateway
from .probe import probe
from .selection import score
from .socks5 import SocksExit, is_exit_id, is_hostname, label_from_slug, vpngate_slot_country


@dataclass(frozen=True)
class ActiveRoute:
    country: str
    server_ip: str
    exit_ip: str
    socks_host: str
    socks_port: int
    vless_port: int
    hy2_port: int
    exit_id: str = None
    kind: str = 'vpngate'
    region: str = ''
    city: str = ''
    label: str = None
    socks_user: str = None
    socks_pass: str = None
    proxy_scheme: str = 'socks5h'

    def __post_init__(self):
        exit_id = self.exit_id if self.exit_id is not None else self.country
        if not is_exit_id(exit_id):
            raise ValueError('invalid exit id')
        object.__setattr__(self, 'exit_id', exit_id)
        object.__setattr__(self, 'label', self.label if self.label is not None else label_from_slug(exit_id))
        if self.kind not in ('vpngate', 'socks5'):
            raise ValueError('invalid route kind')
        if self.proxy_scheme not in ('socks5h', 'https'):
            raise ValueError('invalid proxy scheme')


class GatewayPool:
    def __init__(self, gateways, ports, api_key, max_countries, publish, *, max_exits=None, max_exits_per_country=None):
        # 0 means unlimited: operators choose countries and exit counts themselves.
        if max_exits is None:
            max_exits = max_countries
        if max_exits_per_country is None:
            max_exits_per_country = max_exits
        for name, value in (('max_countries', max_countries), ('max_exits', max_exits),
                            ('max_exits_per_country', max_exits_per_country)):
            if type(value) is not int or value < 0:
                raise ValueError(f'{name} must be zero (unlimited) or positive')
        self.gateways, self.ports, self.api_key = gateways, ports, api_key
        self.max_countries, self.publish = max_countries, publish
        self.max_exits, self.max_exits_per_country = max_exits, max_exits_per_country
        self._direct = DirectGateway()
        # Readers (management API, healer) use an immutable route snapshot
        # swapped on every change, so they never wait behind a slow
        # activation probe that holds the pool lock.
        self._active = {}
        self._closed = False
        self._close_error = None
        self._lock = threading.RLock()
        # on_change is called after every committed route change (replace /
        # remove) so the serve loop can rebuild the bridge and the data
        # plane follows the pool. It must be non-blocking and must never
        # call back into the pool (the serve loop sets a threading.Event).
        # While a batch_changes() block is open the notification is deferred
        # to the end of the batch: one rebuild per logical operation.
        self.on_change = None
        self._notify_suspended = 0
        self._notify_dirty = False

    @contextmanager
    def batch_changes(self):
        """Coalesce route-change notifications into one rebuild.

        A gateway create activates several exits in a row; without batching
        the serve loop would rebuild the bridge once per exit. Single
        replacements (healer, swap) do not use this, so each of their
        changes rebuilds once.
        """
        with self._lock:
            self._notify_suspended += 1
        try:
            yield
        finally:
            fire = False
            with self._lock:
                self._notify_suspended -= 1
                if self._notify_suspended == 0 and self._notify_dirty:
                    self._notify_dirty = False
                    fire = True
            if fire:
                self._fire_change()

    def _fire_change(self):
        callback = self.on_change
        if callback is not None:
            try:
                callback()
            except Exception:
                logging.exception('pool change notification failed')

    def _changed(self):
        """Record a committed route change; notify unless batched."""
        if self._notify_suspended:
            self._notify_dirty = True
            return
        self._fire_change()

    @property
    def _active(self):
        return self._entries

    @_active.setter
    def _active(self, value):
        self._entries = value
        self._commit()

    def routes(self):
        return dict(self._snapshot)

    def _commit(self):
        self._snapshot = {exit_id: route for exit_id, (route, _) in self._active.items()}

    def _publish_routes(self, proposed):
        # Every exit goes through the router, so replacing a backend never changes sing-box's config.
        self.publish(dict(proposed))

    def replace(self, candidate, blocked, *, expected_absent=False, exit_id=None):
        with self._lock:
            if self._closed:
                raise RuntimeError("gateway pool is closed")
            socks5 = isinstance(candidate, SocksExit)
            if socks5:
                exit_id = exit_id or candidate.exit_id
                if not is_exit_id(exit_id):
                    raise ValueError('invalid exit id')
                country = candidate.country
                if not candidate.username or not candidate.password:
                    raise ValueError('SOCKS5 exit requires credentials')
                try:
                    host_ip = ipaddress.ip_address(candidate.proxy_host)
                except ValueError:
                    if not is_hostname(candidate.proxy_host):
                        raise ValueError('invalid SOCKS5 proxy host')
                else:
                    if not host_ip.is_global:
                        raise ValueError('SOCKS5 proxy host must be a public address or hostname')
            else:
                country = candidate.country
                exit_id = exit_id or country
                if vpngate_slot_country(exit_id) != country:
                    raise ValueError('invalid VPNGate slot for this country')
            if expected_absent and exit_id in self._active:
                raise ValueError('exit was concurrently activated')
            is_new = exit_id not in self._active
            if is_new:
                countries = {route.country for route, _ in self._active.values()}
                if self.max_exits and len(self._active) >= self.max_exits:
                    raise ValueError('exit limit reached')
                if self.max_exits_per_country and sum(
                        1 for route, _ in self._active.values() if route.country == country) >= self.max_exits_per_country:
                    raise ValueError('per-country exit limit reached')
                if (not socks5 and self.max_countries and country not in countries
                        and len(countries) >= self.max_countries):
                    raise ValueError('country limit reached')
            networks = tuple(ipaddress.ip_network(net) for net in blocked)
            if socks5:
                relay = None
            else:
                relay = ipaddress.ip_address(candidate.ip)
                if not relay.is_global or any(relay in net for net in networks):
                    raise ValueError('relay is not eligible')
            vless_port, hy2_port = self.ports.assign(exit_id)
            context = self._direct.open(candidate) if socks5 else self.gateways.open(candidate)
            endpoint = context.__enter__()
            try:
                if socks5:
                    kwargs = {'proxy_auth': (candidate.username, candidate.password)}
                    if candidate.proxy_scheme != 'socks5h':
                        kwargs['proxy_scheme'] = candidate.proxy_scheme
                    measurement = probe(country, 0, endpoint, self.api_key, **kwargs)
                else:
                    measurement = probe(candidate.country, candidate.uptime_ms, endpoint, self.api_key)
                exit_ip = ipaddress.ip_address(measurement.exit_ip)
                if (measurement.expected_country != country or measurement.country != country or score(measurement) is None
                        or any(exit_ip in net for net in networks)
                        or any(route.exit_ip == str(exit_ip) for other, (route, _) in self._active.items() if other != exit_id)):
                    raise ValueError('gateway did not pass activation checks')
                host, port = endpoint.rsplit(':', 1)
                if socks5:
                    try:
                        ip = ipaddress.ip_address(host)
                    except ValueError:
                        if not is_hostname(host):
                            raise ValueError('invalid SOCKS5 endpoint')
                        server_ip = ''
                    else:
                        if not ip.is_global:
                            raise ValueError('invalid SOCKS5 endpoint')
                        server_ip = str(ip)
                    if not 1 <= int(port) <= 65535:
                        raise ValueError('invalid SOCKS5 endpoint')
                    route = ActiveRoute(country, server_ip, str(exit_ip), host, int(port), vless_port, hy2_port,
                                        exit_id=exit_id, kind='socks5', region=candidate.region, city=candidate.city,
                                        socks_user=candidate.username, socks_pass=candidate.password,
                                        proxy_scheme=candidate.proxy_scheme)
                else:
                    ip = ipaddress.ip_address(host)
                    if ip.version != 4 or not ip.is_private or ip.is_loopback or ip.is_link_local or not 1 <= int(port) <= 65535:
                        raise ValueError('invalid gateway endpoint')
                    route = ActiveRoute(country, str(relay), str(exit_ip), str(ip), int(port), vless_port, hy2_port,
                                        exit_id=exit_id)
                proposed = self.routes()
                proposed[exit_id] = route
                self._publish_routes(proposed)
            except BaseException as exc:
                context.__exit__(type(exc), exc, exc.__traceback__)
                raise
            previous = self._active.get(exit_id)
            self._active[exit_id] = (route, context)
            self._commit()
            if previous:
                previous[1].__exit__(None, None, None)
            self._changed()
            return route

    def remove(self, exit_id, *, expected=None):
        with self._lock:
            previous = self._active.get(exit_id)
            if previous is None:
                return False
            if expected is not None and previous[0] != expected:
                raise ValueError('exit route changed during health check')
            proposed = self.routes()
            del proposed[exit_id]
            self._publish_routes(proposed)
            del self._active[exit_id]
            self._commit()
            previous[1].__exit__(None, None, None)
            self._changed()
            return True

    def close(self):
        """Withdraw routes before attempting every gateway cleanup."""
        with self._lock:
            if self._closed:
                if self._close_error is not None:
                    raise self._close_error
                return
            self.publish({})
            self._closed = True
            contexts = [context for _, context in self._active.values()]
            self._active.clear()
            self._commit()
            for context in contexts:
                try:
                    context.__exit__(None, None, None)
                except Exception as exc:
                    if self._close_error is None:
                        self._close_error = exc
            if self._close_error is not None:
                raise self._close_error
