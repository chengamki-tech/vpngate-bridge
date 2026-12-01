"""Detect consecutive gateway failures and retry same-exit replacement."""
import ipaddress
import logging
import sqlite3
import threading
import time

from .fetcher import fetch
from .longevity import LongevityLedger
from .probe import ClassificationError, ProbeError, _curl
from .scanner import scan, scan_socks5
from .socks5 import vpngate_slot_country
from .standby import WarmStandbyPool

DAY = 86400
WEEK = 7 * DAY
COOLDOWN = 1800


def check_route(route):
    try:
        proxy_auth = None
        kwargs = {}
        if getattr(route, 'kind', 'vpngate') == 'socks5':
            proxy_auth = (route.socks_user, route.socks_pass)
            scheme = getattr(route, 'proxy_scheme', 'socks5h')
            if scheme != 'socks5h':
                kwargs['proxy_scheme'] = scheme
        body = _curl(f'{route.socks_host}:{route.socks_port}', 'https://api.ipify.org/', '-', '\n%{time_total}',
                     proxy_auth=proxy_auth, **kwargs)
        address, elapsed = body.splitlines()
        duration = float(elapsed)
        return str(ipaddress.ip_address(address)) == route.exit_ip and 0 <= duration <= 10
    except (ProbeError, ValueError, TypeError):
        return False


class Healer:
    def __init__(self, pool, blacklist, state_path, *, fetcher=fetch, check=check_route, socks5_loader=None,
                 interval=600, failures=2, recheck_delay=30,
                 light_interval=120, observe_delay=300, standby_per_country=2):
        # Defaults are the specified policy: check every 10 minutes, replace after two failures.
        if type(interval) is not int or interval < 10 or type(failures) is not int or failures < 1:
            raise ValueError('health interval must be >= 10 seconds and failures >= 1')
        if type(recheck_delay) not in (int, float) or not 0 <= recheck_delay < interval:
            raise ValueError('recheck delay must be >= 0 and shorter than the interval')
        self.interval, self.failure_limit = interval, failures
        # A failed check is repeated once after this many seconds in the same
        # cycle. Both failing confirms the exit is dead now, so it leaves the
        # active set (and the subscription) this cycle instead of staying
        # advertised for another full interval. 0 disables the recheck.
        self.recheck_delay = recheck_delay
        self.light_interval = light_interval
        self.observe_delay = observe_delay
        self.pool, self.blacklist, self.state_path = pool, blacklist, state_path
        self.fetcher, self.check = fetcher, check
        self.socks5_loader = socks5_loader
        self._lock = threading.Lock()
        self._stop_event = None
        self._light_failures = {}
        self._observing = {}
        self.ledger = LongevityLedger(self.state_path)
        self.standby = WarmStandbyPool(max_per_country=standby_per_country)
        with sqlite3.connect(self.state_path) as db:
            db.execute('CREATE TABLE IF NOT EXISTS health (exit_id TEXT PRIMARY KEY, server TEXT NOT NULL, '
                       'exit_ip TEXT NOT NULL, failures INTEGER NOT NULL, pending INTEGER NOT NULL, '
                       'strikes INTEGER NOT NULL DEFAULT 0, strike_since INTEGER NOT NULL DEFAULT 0, '
                       'replaced_at INTEGER NOT NULL DEFAULT 0)')
            columns = [row[1] for row in db.execute('PRAGMA table_info(health)')]
            if 'country' in columns and 'exit_id' not in columns:
                # Pre-multi-exit state: one row per country code, which is also the exit id.
                db.execute('ALTER TABLE health RENAME COLUMN country TO exit_id')
                columns = [row[1] for row in db.execute('PRAGMA table_info(health)')]
            for column in ('strikes', 'strike_since', 'replaced_at'):
                if column not in columns:
                    db.execute(f'ALTER TABLE health ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0')

    def _observe(self, route, healthy, confirmed=False):
        with sqlite3.connect(self.state_path) as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT server, exit_ip, failures, pending, strikes, strike_since, replaced_at '
                             'FROM health WHERE exit_id = ?', (route.exit_id,)).fetchone()
            if row is None or row[:2] != (route.server_ip, route.exit_ip):
                failures, pending = 0, 0
            else:
                failures, pending = row[2:4]
            # Strikes survive route changes under the same slot; only a
            # healthy replacement cycle clears failures, never strikes.
            strikes, strike_since, replaced_at = row[4:] if row is not None else (0, 0, 0)
            if not pending:
                failures = 0 if healthy else (max(failures + 1, self.failure_limit) if confirmed else failures + 1)
                pending = int(failures >= self.failure_limit)
            db.execute('INSERT OR REPLACE INTO health VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                       (route.exit_id, route.server_ip, route.exit_ip, failures, pending,
                        strikes, strike_since, replaced_at))

    def _pending(self):
        with sqlite3.connect(self.state_path) as db:
            return db.execute('SELECT exit_id, server, exit_ip FROM health WHERE pending = 1 ORDER BY exit_id').fetchall()

    def _reset(self, route, now=None):
        if now is None:
            now = time.time()
        with sqlite3.connect(self.state_path) as db:
            row = db.execute('SELECT strikes, strike_since FROM health WHERE exit_id = ?', (route.exit_id,)).fetchone()
            strikes, strike_since = row if row is not None else (0, 0)
            db.execute('INSERT OR REPLACE INTO health VALUES (?, ?, ?, 0, 0, ?, ?, ?)',
                       (route.exit_id, route.server_ip, route.exit_ip, strikes, strike_since, int(now)))

    def _note_death(self, exit_id, now):
        """Count this death against the rolling 24h strike window; return the blacklist TTL."""
        with sqlite3.connect(self.state_path) as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT strikes, strike_since FROM health WHERE exit_id = ?', (exit_id,)).fetchone()
            strikes, strike_since = row if row is not None else (0, 0)
            if strike_since == 0 or now - strike_since >= DAY:
                strikes, strike_since = 1, int(now)
            else:
                strikes += 1
            db.execute('UPDATE health SET strikes = ?, strike_since = ? WHERE exit_id = ?',
                       (strikes, strike_since, exit_id))
        return WEEK if strikes >= 3 else DAY

    def _cooling_down(self, exit_id, now):
        with sqlite3.connect(self.state_path) as db:
            row = db.execute('SELECT replaced_at FROM health WHERE exit_id = ?', (exit_id,)).fetchone()
        # replaced_at 0 means the slot was never replaced; it is not cooling down.
        return row is not None and row[0] != 0 and 0 <= now - row[0] < COOLDOWN

    def _blacklist_ip(self, address, reason, now, ttl=DAY):
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return
        if not ip.is_global:
            return
        self.blacklist.add(address, reason, now, ttl=ttl)

    @staticmethod
    def _country_of(exit_id):
        return vpngate_slot_country(exit_id) or exit_id.split('-', 1)[0].upper()

    def _replace_socks5(self, exit_id, country, dead, blocked, other_exits, now):
        standby_exit = self.standby.pop_best(country, exclude_exits=other_exits, ledger=self.ledger)
        if standby_exit is not None:
            try:
                route = self.pool.replace(standby_exit, blocked, expected_absent=True, exit_id=exit_id)
                self._reset(route, now)
                return
            except ProbeError as exc:
                if not isinstance(exc, ClassificationError):
                    self._blacklist_ip(standby_exit.hint_exit_ip, 'replacement activation failed', now)
            except ValueError:
                pass
        if self.socks5_loader is None:
            logging.warning('no SOCKS5 loader configured; exit %s stays down', exit_id)
            return
        try:
            exits = [exit for exit in self.socks5_loader()
                     if exit.country == country and exit.exit_id != exit_id]
        except Exception:
            logging.exception('SOCKS5 exit reload failed for %s', exit_id)
            return
        ranked = scan_socks5(exits, self.pool.api_key, blocked, exclude_exits=other_exits,
                             blacklist=self.blacklist, now=now, stop_event=self._stop_event,
                             ledger=self.ledger)
        if self._stop_event is not None and self._stop_event.is_set():
            return
        # Prefer proven exits (>= 3 alive rounds), then same region as dead exit, then best score.
        dead_region = dead.region if dead is not None else None
        ranked.sort(key=lambda item: (
            not self.ledger.is_proven(item[0].hint_exit_ip, item[0].exit_id, min_rounds=3),
            dead_region is not None and item[0].region != dead_region,
        ))
        for exit, _ in ranked:
            try:
                route = self.pool.replace(exit, blocked, expected_absent=True, exit_id=exit_id)
                self._reset(route, now)
                return
            except ProbeError as exc:
                if not isinstance(exc, ClassificationError):
                    self._blacklist_ip(exit.hint_exit_ip, 'replacement activation failed', now)
            except ValueError:
                continue
        logging.warning('no SOCKS5 standby qualified for exit %s', exit_id)

    def tick(self, *, now=None):
        if now is None:
            now = time.time()
        with self._lock:
            failed = []
            for route in self.pool.routes().values():
                healthy = self.check(route)
                if self._stop_event is not None and self._stop_event.is_set():
                    return
                if healthy:
                    self.ledger.record_check(route.exit_ip, route.exit_id, True,
                                             kind=getattr(route, 'kind', 'vpngate'),
                                             country=route.country, now=now,
                                             region=getattr(route, 'region', ''),
                                             city=getattr(route, 'city', ''))
                    self._observe(route, True)
                else:
                    failed.append(route)
            if failed and self.recheck_delay:
                if self._stop_event is not None:
                    if self._stop_event.wait(self.recheck_delay):
                        return
                else:
                    time.sleep(self.recheck_delay)
            for route in failed:
                if not self.recheck_delay:
                    self._observe(route, False)
                    continue
                # An OpenVPN tunnel can report "Initialization Sequence
                # Completed" yet pass no traffic; only the end-to-end check
                # sees that. Two failures in a row mean the exit is dead now.
                healthy = self.check(route)
                if self._stop_event is not None and self._stop_event.is_set():
                    return
                self._observe(route, healthy, confirmed=not healthy)
            candidates = None
            for exit_id, server, exit_ip in self._pending():
                current = self.pool.routes().get(exit_id)
                if current is not None:
                    if (current.server_ip, current.exit_ip) != (server, exit_ip):
                        continue
                    # A dead exit is withdrawn at once, even while its slot
                    # is cooling down: the cooldown only delays the rescan,
                    # it must never keep a dead exit in the subscription.
                    ttl = self._note_death(exit_id, now)
                    self.ledger.record_death(exit_ip, exit_id, now=now)
                    if getattr(current, 'kind', 'vpngate') == 'socks5':
                        # SOCKS5 death: only blacklist the single exit_ip for 1 day,
                        # never the shared proxy server_ip or /24.
                        self._blacklist_ip(exit_ip, 'gateway failed twice', now, DAY)
                    else:
                        self._blacklist_ip(server, 'gateway failed twice', now, ttl)
                        self._blacklist_ip(exit_ip, 'gateway failed twice', now, ttl)
                    self.pool.remove(exit_id, expected=current)
                if self._cooling_down(exit_id, now):
                    continue
                if self._stop_event is not None and self._stop_event.is_set():
                    return
                blocked = self.blacklist.active(now)
                other_exits = [route.exit_ip for route in self.pool.routes().values()]
                country = self._country_of(exit_id)
                socks5 = ((getattr(current, 'kind', 'vpngate') == 'socks5') if current is not None
                          else vpngate_slot_country(exit_id) is None)
                if socks5:
                    self._replace_socks5(exit_id, country, current, blocked, other_exits, now)
                    continue
                if candidates is None:
                    candidates = self.fetcher()
                selected = scan({country: candidates.get(country, [])}, self.pool.gateways, self.pool.api_key,
                                blocked, 1, exclude_exits=other_exits, blacklist=self.blacklist, now=now,
                                stop_event=self._stop_event)
                if self._stop_event is not None and self._stop_event.is_set():
                    return
                if country in selected:
                    candidate, _ = selected[country]
                    try:
                        route = self.pool.replace(candidate, blocked, expected_absent=True, exit_id=exit_id)
                        self._reset(route, now)
                    except ProbeError as exc:
                        if not isinstance(exc, ClassificationError):
                            self.blacklist.add(candidate.ip, 'replacement activation failed', now)

    def light_tick(self, *, now=None):
        """Lightweight 2-minute heartbeat with observation state before replacement."""
        if now is None:
            now = time.time()
        with self._lock:
            for route in list(self.pool.routes().values()):
                if self._stop_event is not None and self._stop_event.is_set():
                    return
                exit_id = route.exit_id
                if exit_id in self._observing:
                    obs_route, deadline = self._observing[exit_id]
                    if (obs_route.server_ip, obs_route.exit_ip) != (route.server_ip, route.exit_ip):
                        self._observing.pop(exit_id, None)
                    elif now >= deadline:
                        healthy = self.check(route)
                        self.ledger.record_check(
                            route.exit_ip, exit_id, healthy,
                            kind=getattr(route, 'kind', 'vpngate'),
                            country=route.country, now=now,
                            region=getattr(route, 'region', ''),
                            city=getattr(route, 'city', ''),
                        )
                        self._observing.pop(exit_id, None)
                        if healthy:
                            self._light_failures[exit_id] = 0
                            self._observe(route, True)
                        else:
                            self._observe(route, False, confirmed=True)
                    continue

                healthy = self.check(route)
                self.ledger.record_check(
                    route.exit_ip, exit_id, healthy,
                    kind=getattr(route, 'kind', 'vpngate'),
                    country=route.country, now=now,
                    region=getattr(route, 'region', ''),
                    city=getattr(route, 'city', ''),
                )
                if healthy:
                    self._light_failures[exit_id] = 0
                else:
                    count = self._light_failures.get(exit_id, 0) + 1
                    self._light_failures[exit_id] = count
                    if count >= 2:
                        # 2 consecutive light failures -> trigger full check
                        full_healthy = self.check(route)
                        if full_healthy:
                            self._light_failures[exit_id] = 0
                        elif self.observe_delay > 0:
                            self._observing[exit_id] = (route, now + self.observe_delay)
                        else:
                            self._observe(route, False, confirmed=True)

    def run(self, stop_event):
        self._stop_event = stop_event
        while not stop_event.is_set():
            started = time.monotonic()
            try:
                self.tick()
            except Exception:
                logging.exception('gateway health cycle failed; it will be retried')
            stop_event.wait(max(0, self.interval - (time.monotonic() - started)))
