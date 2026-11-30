"""Loopback management API for the bridge's gateways and exits.

The panel (control plane) talks to this API; the bridge stays the
executor. It binds loopback only, requires a Bearer token from a 0600
file, and shares the live GatewayPool / blacklist / healer state of the
running service -- it is a control surface on the live pool, never a
second copy of it.

Creating a gateway reuses the existing probe + score + blacklist
(scanner.scan_ranked / scanner.scan_socks5, pool.replace); no endpoint
accepts a raw IP as an exit, so probing can never be bypassed. When no
candidate qualifies, POST /gateways answers 409 and creates nothing.
"""
import hmac
import json
import logging
import os
import re
import secrets
import stat
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .fetcher import fetch
from .probe import ClassificationError, ExitRejected, ProbeError
from .scanner import scan_ranked, scan_socks5
from .selection import score
from .socks5 import parse_exit_proxy_url, read_records, save_records, vpngate_slot_id

DEFAULT_PORT = 8091
DEFAULT_TOKEN_FILE = '/etc/vpngate-bridge/gateway-api.token'
DEFAULT_EXITS_PER_COUNTRY = 4
MAX_BODY_BYTES = 256 * 1024  # a bulk SOCKS5 import of a few hundred links
_COUNTRY = re.compile(r'[A-Z]{2}')
_SOURCES = ('vpngate', 'socks5')


class ApiError(Exception):
    """An error the API reports to the caller as JSON."""

    def __init__(self, status, error, detail=None):
        super().__init__(error)
        self.status = status
        self.error = error
        self.detail = detail


class _ActivationFailed(Exception):
    """One candidate could not be activated; the reason decides the reply."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def load_or_create_token(path):
    """Read the Bearer token from a 0600 file, creating it if missing.

    The value is a secret: it is never logged and never appears in a
    response. A file with group/other permissions is refused.
    """
    path = Path(path)
    if path.exists():
        if path.is_symlink() or not path.is_file():
            raise ValueError('gateway API token must be a regular file')
        if stat.S_IMODE(os.stat(path).st_mode) & 0o077:
            raise ValueError('gateway API token file must not be group- or world-accessible')
        try:
            token = path.read_text(encoding='ascii').strip()
        except (OSError, UnicodeError) as exc:
            raise ValueError('gateway API token file is unreadable') from exc
        if not token:
            raise ValueError('gateway API token file is empty')
        return token
    token = secrets.token_urlsafe(32)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'w', encoding='ascii') as output:
        output.write(token + '\n')
        output.flush()
        os.fsync(output.fileno())
    return token


def _normalize_country(value):
    if not isinstance(value, str):
        raise ApiError(400, 'invalid_country')
    country = value.strip().upper()
    if not _COUNTRY.fullmatch(country):
        raise ApiError(400, 'invalid_country')
    return country


def _normalize_sources(value):
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not value:
        raise ApiError(400, 'invalid_sources')
    if len(value) == 1 and value[0] == 'both':
        return {'vpngate', 'socks5'}
    sources = set()
    for item in value:
        if item not in _SOURCES:
            raise ApiError(400, 'invalid_sources')
        sources.add(item)
    return sources


def _normalize_count(value, limit):
    # limit 0: the operator set no per-country cap; the user picks any count.
    if type(value) is not int or value < 1 or (limit and value > limit):
        raise ApiError(400, 'invalid_count')
    return value


def _latency_ms(measurement):
    if measurement is None or not measurement.latencies_ms:
        return None
    return round(sum(measurement.latencies_ms) / len(measurement.latencies_ms), 1)


def _speed_bps(measurement):
    # The panel decodes speedBps into an int64; a fractional value (the
    # probe's raw float, e.g. 2450976.0) breaks its sync decode, so the
    # bridge must emit a whole number of bytes per second.
    if measurement is None or measurement.speed_bps is None:
        return None
    return int(round(measurement.speed_bps))


class GatewayManager:
    """Gateway intent and exit state on top of the live GatewayPool."""

    def __init__(self, pool, blacklist, *, fetcher=None, socks5_loader=None,
                 subscription_provider=None, state_path=None, socks5_path=None):
        self.pool, self.blacklist = pool, blacklist
        self.fetcher = fetch if fetcher is None else fetcher
        self.socks5_loader = socks5_loader
        self.socks5_path = None if socks5_path is None else Path(socks5_path)
        self._socks5_file_lock = threading.Lock()
        self.subscription_provider = subscription_provider
        self.source_status = None
        # exit id -> (host, port) of the host-local relay the panel's Xray can dial.
        self.relay_provider = None
        # _lock guards route changes (one activation probe at most), never a
        # whole scan; VPNGate scans share the Docker probe gateways, so
        # _vpngate_scan_lock runs them one at a time. _state guards the dicts.
        self._lock = threading.RLock()
        self._vpngate_scan_lock = threading.Lock()
        self._state = threading.RLock()
        self._creating = {}
        self._intents = {}
        self._measurements = {}
        self._disabled = {}
        # Background jobs for the slow mutations (create / swap / enable):
        # probing takes minutes, far longer than any HTTP client or the
        # panel is willing to wait on one request, so the API answers 202
        # at once and the caller polls GET /jobs/{id}. The job thread runs
        # the same synchronous method the direct call used to run.
        self._jobs = {}
        self._jobs_lock = threading.Lock()
        self.state_path = None if state_path is None else Path(state_path)

    @staticmethod
    def load_intents(path):
        """Gateways the operator created, as {country: {sources, target_count}}."""
        try:
            value = json.loads(Path(path).read_text())
        except FileNotFoundError:
            return {}
        if not isinstance(value, dict) or any(
                not _COUNTRY.fullmatch(country) or not isinstance(intent, dict)
                or type(intent.get('target_count')) is not int or intent['target_count'] < 1
                or not isinstance(intent.get('sources'), list)
                or not set(intent['sources']) <= set(_SOURCES) or not intent['sources']
                for country, intent in value.items()):
            raise ValueError('invalid gateway intent file')
        return value

    def restore(self, intents, *, stop_event=None):
        """Rebuild operator-created gateways after a restart. A country that has
        no qualified exit yet keeps its intent (shown with no exits)."""
        for country, intent in sorted(intents.items()):
            if stop_event is not None and stop_event.is_set():
                return
            try:
                self.create_gateway(country, intent['sources'], intent['target_count'])
            except ApiError as exc:
                logging.warning('gateway %s not restored yet: %s', country, exc.error)
                with self._state:
                    self._intents[country] = dict(intent)
                    self._save_intents()

    def restore_in_background(self, intents, *, stop_event=None):
        """Run restore() on its own thread. Each country is scanned serially and a
        country whose candidates all fail can take many minutes, so the service
        must not wait for it before serving the exits it already has."""
        def run():
            try:
                self.restore(intents, stop_event=stop_event)
            except Exception:
                logging.exception('restoring saved gateways failed')
        thread = threading.Thread(target=run, daemon=True, name='gateway-restore')
        thread.start()
        return thread

    def cancel_pending(self):
        """Ask every gateway that is still being built to stop (service shutdown)."""
        with self._state:
            for cancel in self._creating.values():
                cancel.set()

    def _save_intents(self):
        if self.state_path is None:
            return
        filename = None
        try:
            with tempfile.NamedTemporaryFile('w', dir=self.state_path.parent, prefix='.gateways-',
                                             delete=False) as output:
                filename = output.name
                json.dump(self._intents, output, sort_keys=True)
                output.flush()
                os.fsync(output.fileno())
            os.replace(filename, self.state_path)
        finally:
            if filename and os.path.exists(filename):
                os.unlink(filename)

    def _free_vpngate_slots(self, country):
        taken = set(self.pool.routes()) | set(self._disabled)
        number = 1
        while True:
            exit_id = vpngate_slot_id(country, number)
            if exit_id not in taken:
                yield exit_id
            number += 1

    # -- serialisation -------------------------------------------------

    def _exit_json(self, route, status, measurement=None, relay=None):
        if measurement is None:
            measurement = self._measurements.get(route.exit_id)
        relay_host, relay_port = relay if relay is not None else (None, None)
        return {
            'exitId': route.exit_id,
            'kind': route.kind,
            'label': route.label,
            'country': route.country,
            'region': route.region,
            'city': route.city,
            'exitIp': route.exit_ip,
            'vlessPort': route.vless_port,
            'hy2Port': route.hy2_port,
            'status': status,
            'latencyMs': _latency_ms(measurement),
            'speedBps': _speed_bps(measurement),
            'hosting': measurement.hosting if measurement is not None else None,
            'relayHost': relay_host,
            'relayPort': relay_port,
        }

    def _country_routes(self, country):
        return {exit_id: route for exit_id, route in self.pool.routes().items()
                if route.country == country}

    def _gateway_countries(self):
        countries = {route.country for route in self.pool.routes().values()}
        countries.update(record['country'] for record in self._disabled.values())
        countries.update(self._intents)
        return sorted(countries)

    def _gateway_json(self, country):
        routes = self._country_routes(country)
        relays = self._relays()
        exits = [self._exit_json(route, 'active', relay=relays.get(exit_id))
                 for exit_id, route in sorted(routes.items())]
        for exit_id, record in sorted(self._disabled.items()):
            if record['country'] == country:
                exits.append(self._exit_json(record['route'], 'disabled',
                                             record.get('measurement')))
        intent = self._intents.get(country)
        if intent is not None:
            sources, target = intent['sources'], intent['target_count']
        else:
            sources = sorted({route.kind for route in routes.values()})
            target = len(exits)
        return {'country': country, 'sources': sources, 'targetCount': target,
                'exits': exits}

    def _relays(self):
        if self.relay_provider is None:
            return {}
        try:
            return self.relay_provider()
        except Exception:
            logging.warning('gateway relay addresses unavailable', exc_info=True)
            return {}

    # -- candidate sources (existing probe + score, never relaxed) -----

    def _scan_vpngate(self, country, blocked, exclude_ips, stop_event=None):
        try:
            grouped = self.fetcher()
        except Exception as exc:
            raise ApiError(503, 'exit_source_unavailable') from exc
        candidates = grouped.get(country, [])
        if not candidates:
            return []
        with self._vpngate_scan_lock:
            return scan_ranked({country: candidates}, self.pool.gateways,
                               self.pool.api_key, blocked, exclude_exits=exclude_ips,
                               blacklist=self.blacklist, stop_event=stop_event)

    def _scan_socks5(self, country, blocked, exclude_ips, exclude_ids=(), stop_event=None):
        if self.socks5_loader is None:
            return []
        try:
            exits = [exit for exit in self.socks5_loader()
                     if exit.country == country and exit.exit_id not in exclude_ids]
        except Exception as exc:
            raise ApiError(503, 'exit_source_unavailable') from exc
        if not exits:
            return []
        return scan_socks5(exits, self.pool.api_key, blocked,
                           exclude_exits=exclude_ips, blacklist=self.blacklist,
                           stop_event=stop_event)

    def _try_activate(self, candidate, kind, blocked, *, exit_id=None):
        """Activate one scanned candidate; None when it does not qualify."""
        try:
            return self.pool.replace(candidate, blocked, exit_id=exit_id)
        except ProbeError as exc:
            # A SOCKS5 exit that merely failed to connect is retried later; only
            # an ineligible one (or any failing VPNGate relay) blacklists its /24.
            if not isinstance(exc, ClassificationError) and (
                    kind != 'socks5' or isinstance(exc, ExitRejected)):
                dead = candidate.hint_exit_ip if kind == 'socks5' else candidate.ip
                if dead:
                    try:
                        self.blacklist.add(dead, 'gateway API activation failed',
                                           time.time())
                    except ValueError:
                        pass
            return None
        except ValueError as exc:
            if 'limit' in str(exc):
                raise _ActivationFailed('limit') from exc
            return None

    def _activate_standby(self, country, slot_exit_id, kind, region, blocked, still_wanted):
        """Activate the best same-country standby under a stable slot id.

        The replacement keeps the dead exit's id and ports (the
        PortRegistry pair belongs to the slot), preferring a standby from
        the same region. The scan runs without _lock; each activation takes
        it and first re-checks still_wanted(), so a slot deleted meanwhile is
        never resurrected. Returns the new route, or None when none qualifies.
        """
        with self._state:
            active = self.pool.routes()
            exclude_ips = [route.exit_ip for route in active.values()]
            exclude_ids = set(active) | set(self._disabled)
        if kind == 'socks5':
            ranked = self._scan_socks5(country, blocked, exclude_ips, exclude_ids)
            ranked.sort(key=lambda item: (item[0].region != region,
                                          -(score(item[1]) or 0)))
        else:
            ranked = self._scan_vpngate(country, blocked, exclude_ips)
        for candidate, measurement in ranked:
            with self._lock:
                if not still_wanted():
                    return None
                try:
                    route = self._try_activate(candidate, kind, blocked,
                                               exit_id=slot_exit_id)
                except _ActivationFailed:
                    return None
                if route is not None:
                    self._remember(slot_exit_id, measurement)
                    return route
        return None

    def _remember(self, exit_id, measurement):
        with self._state:
            self._measurements[exit_id] = measurement

    def default_count(self):
        limit = self.pool.max_exits_per_country
        return min(DEFAULT_EXITS_PER_COUNTRY, limit) if limit else DEFAULT_EXITS_PER_COUNTRY

    # -- background jobs (slow mutations answer 202, then poll) ---------

    def _prune_jobs_locked(self, max_age=3600):
        now = time.time()
        stale = [job_id for job_id, job in self._jobs.items()
                 if now - job['createdAt'] > max_age]
        for job_id in stale:
            del self._jobs[job_id]

    def submit_job(self, kind, country, exit_id, work):
        """Run a slow mutation in the background; returns the job record.

        `work` is a zero-argument callable returning the result payload (or
        raising ApiError). Jobs serialise on the manager lock through the
        synchronous method they run, so at most one mutation probes at a
        time; GETs are never blocked. The caller polls get_job(job_id).
        """
        job_id = uuid.uuid4().hex
        job = {'jobId': job_id, 'kind': kind, 'country': country,
               'exitId': exit_id, 'status': 'pending', 'result': None,
               'error': None, 'statusCode': None, 'createdAt': time.time()}
        with self._jobs_lock:
            self._prune_jobs_locked()
            self._jobs[job_id] = job

        def run():
            with self._jobs_lock:
                job['status'] = 'running'
            try:
                result = work()
            except ApiError as exc:
                logging.warning('gateway job %s failed: %s', job_id, exc.error)
                with self._jobs_lock:
                    job['status'] = 'failed'
                    job['error'] = exc.error
                    job['statusCode'] = exc.status
            except Exception:
                logging.exception('gateway job %s failed', job_id)
                with self._jobs_lock:
                    job['status'] = 'failed'
                    job['error'] = 'internal_error'
                    job['statusCode'] = 500
            else:
                with self._jobs_lock:
                    job['status'] = 'done'
                    job['result'] = result

        thread = threading.Thread(target=run, daemon=True,
                                  name='gateway-job-' + job_id[:8])
        thread.start()
        return self._job_json(job)

    @staticmethod
    def _job_json(job):
        return {'jobId': job['jobId'], 'kind': job['kind'],
                'country': job['country'], 'exitId': job['exitId'],
                'status': job['status'], 'result': job['result'],
                'error': job['error'], 'statusCode': job['statusCode']}

    def get_job(self, job_id):
        with self._jobs_lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise ApiError(404, 'job_not_found', {'jobId': job_id})
            return self._job_json(job)

    def list_jobs(self):
        with self._jobs_lock:
            return {'jobs': [self._job_json(job)
                             for job in sorted(self._jobs.values(),
                                               key=lambda item: item['createdAt'])]}

    def has_gateway(self, country):
        """Fast pre-check for POST /gateways: does the country already exist?"""
        with self._state:
            if country in self._intents or country in self._creating:
                return True
            if any(record['country'] == country for record in self._disabled.values()):
                return True
            return any(route.country == country for route in self.pool.routes().values())

    def has_exit(self, country, exit_id):
        """Fast pre-check for swap/enable: is the exit known for this country?"""
        with self._state:
            route = self.pool.routes().get(exit_id)
            if route is not None and route.country == country:
                return True
            record = self._disabled.get(exit_id)
            return record is not None and record['country'] == country

    # -- endpoints ------------------------------------------------------

    def list_gateways(self):
        with self._state:
            return {'gateways': [self._gateway_json(country)
                                 for country in self._gateway_countries()]}

    def get_gateway(self, country):
        country = _normalize_country(country)
        with self._state:
            if country not in self._gateway_countries():
                raise ApiError(404, 'gateway_not_found', {'country': country})
            return self._gateway_json(country)

    def create_gateway(self, country, sources, count):
        country = _normalize_country(country)
        sources = _normalize_sources(sources)
        count = _normalize_count(count, self.pool.max_exits_per_country)
        cancel = threading.Event()
        with self._state:
            if self._country_routes(country) or country in self._intents \
                    or country in self._creating:
                raise ApiError(409, 'gateway_exists', {'country': country})
            self._creating[country] = cancel
        try:
            return self._build_gateway(country, sources, count, cancel)
        finally:
            with self._state:
                if self._creating.get(country) is cancel:
                    del self._creating[country]

    def _build_gateway(self, country, sources, count, cancel):
        blocked = self.blacklist.active(time.time())
        active_ips = [route.exit_ip for route in self.pool.routes().values()]
        ranked = []
        if 'vpngate' in sources:
            ranked.extend((score(measurement) or 0, 'vpngate', candidate, measurement)
                          for candidate, measurement
                          in self._scan_vpngate(country, blocked, active_ips, cancel))
        if 'socks5' in sources:
            ranked.extend((score(measurement) or 0, 'socks5', exit, measurement)
                          for exit, measurement
                          in self._scan_socks5(country, blocked, active_ips,
                                               stop_event=cancel))
        ranked.sort(key=lambda item: -item[0])
        activated, limit_hit = [], False
        # Batch the pool notifications: activating several exits is one
        # logical change, so the serve loop rebuilds the bridge once.
        with self.pool.batch_changes():
            for _, kind, candidate, measurement in ranked:
                if len(activated) >= count:
                    break
                with self._lock:
                    if cancel.is_set():
                        break
                    # Each VPNGate relay takes the country's next free slot id, so
                    # an activation never replaces a gateway that already qualified.
                    slot = next(self._free_vpngate_slots(country)) if kind == 'vpngate' else None
                    try:
                        route = self._try_activate(candidate, kind, blocked, exit_id=slot)
                    except _ActivationFailed:
                        limit_hit = True
                        break
                    if route is not None:
                        self._remember(route.exit_id, measurement)
                        activated.append(route)
        with self._lock, self._state:
            # DELETE sets cancel before taking _lock and removes what was built.
            if cancel.is_set():
                raise ApiError(409, 'cancelled', {'country': country})
            if not activated:
                if limit_hit:
                    raise ApiError(409, 'exit_limit_reached', {'country': country})
                raise ApiError(409, 'no_qualified_exit', {'country': country})
            self._intents[country] = {'sources': sorted(sources),
                                      'target_count': count}
            self._save_intents()
            return self._gateway_json(country)

    def delete_gateway(self, country):
        country = _normalize_country(country)
        with self._state:
            # Popped, not just set: a re-create may start while the old scan winds down.
            creating = self._creating.pop(country, None)
            if creating is not None:
                creating.set()
        with self.pool.batch_changes(), self._lock:
            routes = self._country_routes(country)
            disabled = [exit_id for exit_id, record in self._disabled.items()
                        if record['country'] == country]
            if not routes and not disabled and country not in self._intents \
                    and creating is None:
                raise ApiError(404, 'gateway_not_found', {'country': country})
            removed = []
            for exit_id in sorted(routes):
                if self.pool.remove(exit_id):
                    removed.append(exit_id)
                    with self._state:
                        self._measurements.pop(exit_id, None)
            with self._state:
                for exit_id in disabled:
                    del self._disabled[exit_id]
                    self._measurements.pop(exit_id, None)
                self._intents.pop(country, None)
                self._save_intents()
            return {'country': country, 'removed': removed}

    def swap_exit(self, country, exit_id):
        country = _normalize_country(country)
        route = self.pool.routes().get(exit_id)
        if route is None or route.country != country:
            raise ApiError(404, 'exit_not_found',
                           {'country': country, 'exitId': exit_id})

        def still_wanted():
            current = self.pool.routes().get(exit_id)
            return current is not None and current.country == country

        with self.pool.batch_changes():
            blocked = self.blacklist.active(time.time())
            replacement = self._activate_standby(country, exit_id, route.kind,
                                                 route.region, blocked, still_wanted)
            if replacement is None:
                raise ApiError(409, 'no_standby',
                               {'country': country, 'exitId': exit_id})
            return self._exit_json(replacement, 'active')

    def set_exit_enabled(self, country, exit_id, enable):
        country = _normalize_country(country)
        if type(enable) is not bool:
            raise ApiError(400, 'invalid_enable')
        if enable:
            return self._enable_exit(country, exit_id)
        with self.pool.batch_changes(), self._lock:
            routes = self.pool.routes()
            route = routes.get(exit_id)
            if route is None or route.country != country:
                record = self._disabled.get(exit_id)
                if record is not None and record['country'] == country:
                    return self._exit_json(record['route'], 'disabled',
                                           record.get('measurement'))
                raise ApiError(404, 'exit_not_found',
                               {'country': country, 'exitId': exit_id})
            self.pool.remove(exit_id)
            with self._state:
                self._disabled[exit_id] = {'route': route,
                                           'measurement': self._measurements.get(exit_id),
                                           'country': country, 'kind': route.kind}
            return self._exit_json(route, 'disabled')

    def _enable_exit(self, country, exit_id):
        with self.pool.batch_changes():
            with self._lock:
                route = self.pool.routes().get(exit_id)
                if route is not None and route.country == country:
                    return self._exit_json(route, 'active')
                record = self._disabled.get(exit_id)
                if record is None or record['country'] != country:
                    raise ApiError(404, 'exit_not_found',
                                   {'country': country, 'exitId': exit_id})
                blocked = self.blacklist.active(time.time())
                if record['kind'] == 'socks5' and self.socks5_loader is not None:
                    try:
                        same = [exit for exit in self.socks5_loader()
                                if exit.exit_id == exit_id]
                    except Exception as exc:
                        raise ApiError(503, 'exit_source_unavailable') from exc
                    if same:
                        try:
                            route = self._try_activate(same[0], 'socks5', blocked)
                        except _ActivationFailed as exc:
                            raise ApiError(409, 'exit_limit_reached',
                                           {'country': country}) from exc
                        if route is not None:
                            self._remember(exit_id, record.get('measurement'))
                            with self._state:
                                del self._disabled[exit_id]
                            return self._exit_json(route, 'active')

            def still_wanted():
                with self._state:
                    return self._disabled.get(exit_id) is record

            route = self._activate_standby(country, exit_id, record['kind'],
                                           record['route'].region, blocked, still_wanted)
            if route is None:
                raise ApiError(409, 'no_qualified_exit',
                               {'country': country, 'exitId': exit_id})
            with self._state:
                if self._disabled.get(exit_id) is record:
                    del self._disabled[exit_id]
            return self._exit_json(route, 'active')

    # -- SOCKS5 exit pool (the file the healer and scans re-read) --------

    def _socks5_records(self):
        if self.socks5_path is None:
            raise ApiError(503, 'socks5_unconfigured')
        try:
            return read_records(self.socks5_path)
        except (OSError, ValueError) as exc:
            raise ApiError(503, 'exit_source_unavailable') from exc

    def _endpoints_in_use(self):
        return {(getattr(route, 'proxy_scheme', 'socks5h'), route.socks_host, route.socks_port, route.socks_user)
                for route in self.pool.routes().values() if route.kind == 'socks5'}

    def list_socks5_exits(self):
        with self._socks5_file_lock:
            records = self._socks5_records()
        in_use = self._endpoints_in_use()
        exits = []
        for record in records:
            scheme, host, port, username, _ = parse_exit_proxy_url(record['proxy_url'])
            entry = {'id': record['id'], 'country': record['country'],
                     'region': record.get('region', ''), 'city': record.get('city', ''),
                     'host': host, 'port': port,
                     'hintExitIp': record.get('hint_exit_ip', ''),
                     'inUse': (scheme, host, port, username) in in_use}
            if scheme != 'socks5h':
                entry['scheme'] = scheme
            exits.append(entry)
        return {'exits': exits}

    def _new_socks5_record(self, item, taken_ids, endpoints):
        if not isinstance(item, dict):
            raise ValueError('invalid_exit')
        url = item.get('proxyUrl')
        if isinstance(url, str) and url.strip().lower().startswith('socks5://'):
            url = 'socks5h://' + url.strip()[len('socks5://'):]
        try:
            scheme, host, port, username, _ = parse_exit_proxy_url(url.strip() if isinstance(url, str) else url)
        except ValueError:
            raise ValueError('invalid_proxy_url')
        country = item.get('country')
        country = country.strip().upper() if isinstance(country, str) else ''
        if not _COUNTRY.fullmatch(country):
            raise ValueError('invalid_country')
        region = str(item.get('region') or '').strip().upper()
        if region and not re.fullmatch(r'[A-Z0-9]{1,8}', region):
            raise ValueError('invalid_region')
        city = re.sub(r'[^a-z0-9]+', '-', str(item.get('city') or '').lower()).strip('-')
        if (scheme, host, port, username) in endpoints:
            raise ValueError('duplicate_endpoint')
        stem = '-'.join(part for part in (country.lower(), region.lower(), city) if part)
        number = 1
        while f'{stem}-{number:02d}' in taken_ids:
            number += 1
        endpoints.add((scheme, host, port, username))
        return {'id': f'{stem}-{number:02d}', 'country': country, 'region': region,
                'city': city, 'proxy_url': url.strip()}

    def add_socks5_exits(self, items):
        if not isinstance(items, list) or not items or len(items) > 500:
            raise ApiError(400, 'invalid_exits')
        with self._socks5_file_lock:
            records = self._socks5_records()
            taken = {record['id'] for record in records}
            endpoints = {parse_exit_proxy_url(record['proxy_url'])[:4] for record in records}
            added, rejected = [], []
            for index, item in enumerate(items):
                try:
                    record = self._new_socks5_record(item, taken, endpoints)
                except ValueError as exc:
                    rejected.append({'index': index, 'error': str(exc)})
                    continue
                taken.add(record['id'])
                records.append(record)
                added.append(record['id'])
            if added:
                save_records(self.socks5_path, records)
        return {'added': added, 'rejected': rejected}

    def delete_socks5_exit(self, exit_id):
        with self._socks5_file_lock:
            records = self._socks5_records()
            match = [record for record in records if record['id'] == exit_id]
            if not match:
                raise ApiError(404, 'exit_not_found', {'exitId': exit_id})
            if parse_exit_proxy_url(match[0]['proxy_url'])[:4] in self._endpoints_in_use():
                raise ApiError(409, 'exit_in_use', {'exitId': exit_id})
            save_records(self.socks5_path, [r for r in records if r['id'] != exit_id])
        return {'removed': exit_id}

    def list_vpngate_servers(self):
        try:
            grouped = self.fetcher()
        except Exception as exc:
            raise ApiError(503, 'exit_source_unavailable') from exc
        countries = {}
        total = 0
        for country, candidates in sorted(grouped.items()):
            rows = []
            for cand in candidates:
                total += 1
                protos = []
                for cfg in (cand.config, *getattr(cand, 'alt_configs', ())):
                    match = re.search(r'(?im)^\s*proto\s+(udp|tcp(?:-client)?)\b', cfg)
                    if match:
                        proto = 'tcp' if match.group(1).lower().startswith('tcp') else 'udp'
                        if proto not in protos:
                            protos.append(proto)
                rows.append({
                    'ip': cand.ip,
                    'uptimeMs': cand.uptime_ms,
                    'speedBps': cand.advertised_speed_bps,
                    'protocols': protos,
                })
            countries[country] = rows
        result = {'countries': countries, 'totalServers': total, 'totalCountries': len(countries)}
        if self.source_status is not None:
            result['source'] = self.source_status()
        return result

    def subscription_content(self):
        if self.subscription_provider is None:
            raise ApiError(503, 'subscription_unavailable')
        try:
            content = self.subscription_provider()
        except Exception as exc:
            raise ApiError(503, 'subscription_unavailable') from exc
        if not isinstance(content, dict):
            raise ApiError(503, 'subscription_unavailable')
        return {'subscriptions': content}


def gateway_api_server(port, token, manager):
    """Loopback-only management API server; token is never logged."""
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError('invalid gateway API port')
    if not isinstance(token, str) or not token:
        raise ValueError('gateway API token required')

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # Requests carry a bearer token.

        def _respond(self, status, payload):
            body = json.dumps(payload).encode('utf-8')
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.end_headers()
            self.wfile.write(body)

        def _error(self, status, error, detail=None):
            payload = {'error': error}
            if detail:
                payload.update(detail)
            self._respond(status, payload)

        def _authorized(self):
            header = self.headers.get('Authorization', '')
            if not header.startswith('Bearer '):
                return False
            return hmac.compare_digest(header[len('Bearer '):], token)

        def _read_json(self):
            try:
                length = int(self.headers.get('Content-Length') or 0)
            except ValueError:
                raise ApiError(400, 'invalid_body')
            if length < 0 or length > MAX_BODY_BYTES:
                raise ApiError(400, 'invalid_body')
            raw = self.rfile.read(length) if length else b''
            if not raw:
                return {}
            try:
                body = json.loads(raw.decode('utf-8'))
            except (ValueError, UnicodeError) as exc:
                raise ApiError(400, 'invalid_body') from exc
            if not isinstance(body, dict):
                raise ApiError(400, 'invalid_body')
            return body

        def _dispatch(self):
            self.path = urlsplit(self.path).path
            if self.path == '/health':
                return 200, {'status': 'ok'}
            if not self._authorized():
                return 401, {'error': 'unauthorized'}
            match = re.fullmatch(r'/gateways/([A-Za-z]{2})/exits/([^/]+)/swap', self.path)
            if self.command == 'POST' and match is not None:
                self._read_json()
                country, exit_id = match.group(1), unquote(match.group(2))
                if not manager.has_exit(_normalize_country(country), exit_id):
                    raise ApiError(404, 'exit_not_found',
                                   {'country': country.upper(), 'exitId': exit_id})
                return 202, manager.submit_job(
                    'swap', country.upper(), exit_id,
                    lambda: manager.swap_exit(country, exit_id))
            match = re.fullmatch(r'/gateways/([A-Za-z]{2})/exits/([^/]+)/enable', self.path)
            if self.command == 'POST' and match is not None:
                body = self._read_json()
                if 'enable' not in body or type(body['enable']) is not bool:
                    raise ApiError(400, 'invalid_enable')
                country, exit_id = match.group(1), unquote(match.group(2))
                if not manager.has_exit(_normalize_country(country), exit_id):
                    raise ApiError(404, 'exit_not_found',
                                   {'country': country.upper(), 'exitId': exit_id})
                if not body['enable']:
                    # Disabling only removes a route; it never probes.
                    return 200, manager.set_exit_enabled(country, exit_id, False)
                return 202, manager.submit_job(
                    'enable', country.upper(), exit_id,
                    lambda: manager.set_exit_enabled(country, exit_id, True))
            match = re.fullmatch(r'/gateways/([A-Za-z]{2})', self.path)
            if match is not None:
                if self.command == 'GET':
                    return 200, manager.get_gateway(match.group(1))
                if self.command == 'DELETE':
                    return 200, manager.delete_gateway(match.group(1))
            if self.path == '/gateways' and self.command == 'GET':
                return 200, manager.list_gateways()
            if self.path == '/gateways' and self.command == 'POST':
                body = self._read_json()
                if 'country' not in body:
                    raise ApiError(400, 'invalid_country')
                # Validate synchronously (fast): a bad request or a duplicate
                # is answered at once; only the probing work goes async.
                country = _normalize_country(body['country'])
                _normalize_sources(body.get('sources', 'both'))
                if manager.has_gateway(country):
                    raise ApiError(409, 'gateway_exists', {'country': country})
                _normalize_count(body.get('count', manager.default_count()),
                                 manager.pool.max_exits_per_country)
                return 202, manager.submit_job(
                    'create', country, None,
                    lambda: manager.create_gateway(
                        body['country'], body.get('sources', 'both'),
                        body.get('count', manager.default_count())))
            if self.path == '/jobs' and self.command == 'GET':
                return 200, manager.list_jobs()
            match = re.fullmatch(r'/jobs/([0-9a-f]{32})', self.path)
            if match is not None and self.command == 'GET':
                return 200, manager.get_job(match.group(1))
            if self.path == '/socks5-exits' and self.command == 'GET':
                return 200, manager.list_socks5_exits()
            if self.path == '/socks5-exits' and self.command == 'POST':
                return 200, manager.add_socks5_exits(self._read_json().get('exits'))
            match = re.fullmatch(r'/socks5-exits/([^/]+)', self.path)
            if match is not None and self.command == 'DELETE':
                return 200, manager.delete_socks5_exit(unquote(match.group(1)))
            if self.path == '/vpngate/servers' and self.command == 'GET':
                return 200, manager.list_vpngate_servers()
            if self.path == '/subscription' and self.command == 'GET':
                return 200, manager.subscription_content()
            return 404, {'error': 'not_found'}

        def _handle(self):
            try:
                status, payload = self._dispatch()
            except ApiError as exc:
                payload = {'error': exc.error}
                if exc.detail:
                    payload.update(exc.detail)
                self._respond(exc.status, payload)
                return
            except Exception:
                logging.exception('gateway API request failed')
                self._respond(500, {'error': 'internal_error'})
                return
            self._respond(status, payload)

        do_GET = _handle
        do_POST = _handle
        do_DELETE = _handle

    return ThreadingHTTPServer(('127.0.0.1', port), Handler)
