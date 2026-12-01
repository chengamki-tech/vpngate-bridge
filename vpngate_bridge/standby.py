"""Warm standby pool for pre-validated ur.io SOCKS5 exits."""
import ipaddress
import threading

from .probe import ProbeError, _curl
from .scanner import scan_socks5


def check_socks5_exit(exit_item):
    """Lightweight ipify check for a SocksExit without activating it in sing-box."""
    try:
        proxy_auth = (exit_item.username, exit_item.password)
        kwargs = {}
        scheme = getattr(exit_item, 'proxy_scheme', 'socks5h')
        if scheme != 'socks5h':
            kwargs['proxy_scheme'] = scheme
        body = _curl(
            f'{exit_item.proxy_host}:{exit_item.proxy_port}',
            'https://api.ipify.org/',
            '-',
            '\n%{time_total}',
            proxy_auth=proxy_auth,
            **kwargs,
        )
        address, elapsed = body.splitlines()
        duration = float(elapsed)
        return str(ipaddress.ip_address(address)) == exit_item.hint_exit_ip and 0 <= duration <= 10
    except (ProbeError, ValueError, TypeError):
        return False


class WarmStandbyPool:
    """Maintain up to max_per_country pre-validated SOCKS5 standby exits per country."""

    def __init__(self, max_per_country=2, *, check=check_socks5_exit):
        if type(max_per_country) is not int or max_per_country < 0:
            raise ValueError('max_per_country must be >= 0')
        self.max_per_country = max_per_country
        self.check = check
        self._lock = threading.Lock()
        self._standby = {}  # country -> list[SocksExit]

    def list_standby(self, country=None):
        """Return a snapshot list of standby exits for a country or all countries."""
        with self._lock:
            if country is not None:
                return list(self._standby.get(country, ()))
            return {code: list(items) for code, items in self._standby.items()}

    def pop_best(self, country, *, exclude_exits=None, ledger=None):
        """Pop the best standby exit for country, preferring proven exits in ledger."""
        excluded = set(exclude_exits or ())
        with self._lock:
            items = [item for item in self._standby.get(country, ()) if item.hint_exit_ip not in excluded]
            if not items:
                self._standby[country] = []
                return None
            if ledger is not None:
                def _key(item):
                    row = ledger.get(item.hint_exit_ip, item.exit_id)
                    alive = row['alive_rounds'] if row is not None else 0
                    proven = 1 if alive >= 3 else 0
                    return (-proven, -alive)
                items.sort(key=_key)
            chosen = items.pop(0)
            self._standby[country] = items
            return chosen

    def refresh(self, country, exits, api_key, blocked, *, exclude_exits=None,
                blacklist=None, now=None, stop_event=None, ledger=None):
        """Fill standby slots for country up to max_per_country from candidate exits."""
        if self.max_per_country == 0:
            return []
        excluded = set(exclude_exits or ())
        with self._lock:
            current = [item for item in self._standby.get(country, ())
                       if item.hint_exit_ip not in excluded and item.hint_exit_ip not in blocked]
            current_ids = {item.exit_id for item in current}
        needed = self.max_per_country - len(current)
        if needed <= 0:
            with self._lock:
                self._standby[country] = current[:self.max_per_country]
            return list(self._standby[country])

        candidates = [
            item for item in exits
            if item.country == country
            and item.exit_id not in current_ids
            and item.hint_exit_ip not in excluded
            and item.hint_exit_ip not in blocked
        ]
        if ledger is not None:
            # Record that these candidates were seen alive in this restock/refresh round.
            for item in candidates:
                ledger.record_alive(
                    item.hint_exit_ip, item.exit_id, kind='socks5', country=country,
                    now=now, region=item.region, city=item.city, increment_round=True,
                )
        ranked = scan_socks5(
            candidates, api_key, blocked, exclude_exits=list(excluded),
            blacklist=blacklist, now=now, stop_event=stop_event,
        )
        for item, _ in ranked:
            if len(current) >= self.max_per_country:
                break
            current.append(item)
        with self._lock:
            self._standby[country] = current[:self.max_per_country]
            return list(self._standby[country])

    def check_all(self, *, ledger=None, now=None, stop_event=None):
        """Run lightweight ipify check on all warm standby exits; drop failed ones."""
        with self._lock:
            snapshot = {code: list(items) for code, items in self._standby.items()}
        for country, items in snapshot.items():
            kept = []
            for item in items:
                if stop_event is not None and stop_event.is_set():
                    return
                healthy = self.check(item)
                if ledger is not None:
                    ledger.record_check(
                        item.hint_exit_ip, item.exit_id, healthy,
                        kind='socks5', country=country, now=now,
                        region=item.region, city=item.city,
                    )
                if healthy:
                    kept.append(item)
            with self._lock:
                self._standby[country] = kept
