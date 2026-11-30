"""Local VPNGate server list: refreshed in the background, kept on disk.

Every gateway create, swap and healer replacement used to download the whole
VPNGate list (API, website rows, per-server configs). This keeps the last good
list in SQLite, refreshes it on an interval, serves reads from it, and reports
how fresh and healthy the source is.
"""
import json
import logging
import sqlite3
import threading
import time
from dataclasses import asdict
from pathlib import Path

from .fetcher import Candidate, fetch as fetch_vpngate


class VPNGateList:
    def __init__(self, path, *, fetch=fetch_vpngate, max_age=900, clock=time.time):
        self.path, self._fetch, self.max_age, self._clock = Path(path), fetch, max_age, clock
        self._lock = threading.RLock()
        self._grouped, self._fetched_at = None, None
        self._failures, self._last_error, self._last_exception = 0, None, None
        self._load()

    def _connect(self):
        db = sqlite3.connect(self.path)
        db.execute('CREATE TABLE IF NOT EXISTS snapshot (id INTEGER PRIMARY KEY CHECK (id = 1), '
                   'fetched_at REAL NOT NULL, servers TEXT NOT NULL)')
        return db

    def _load(self):
        db = self._connect()
        try:
            row = db.execute('SELECT fetched_at, servers FROM snapshot WHERE id = 1').fetchone()
        finally:
            db.close()
        if row is None:
            return
        try:
            raw = json.loads(row[1])
            self._grouped = {country: [Candidate(**{**item, 'alt_configs': tuple(item.get('alt_configs', ()))})
                                       for item in items] for country, items in raw.items()}
            self._fetched_at = row[0]
        except (ValueError, TypeError) as exc:
            logging.warning('stored VPNGate list ignored: %s', type(exc).__name__)

    def _store(self, grouped, fetched_at):
        payload = json.dumps({country: [asdict(item) for item in items] for country, items in grouped.items()})
        db = self._connect()
        try:
            with db:
                db.execute('INSERT OR REPLACE INTO snapshot (id, fetched_at, servers) VALUES (1, ?, ?)',
                           (fetched_at, payload))
        finally:
            db.close()

    def refresh(self):
        """Fetch now; on failure keep the previous list. Returns whether it succeeded."""
        try:
            grouped = self._fetch()
        except Exception as exc:
            with self._lock:
                self._failures += 1
                self._last_error = type(exc).__name__
                self._last_exception = exc
            logging.warning('VPNGate list refresh failed (%s); keeping the previous list', type(exc).__name__)
            return False
        now = self._clock()
        self._store(grouped, now)
        with self._lock:
            self._grouped, self._fetched_at = grouped, now
            self._failures, self._last_error = 0, None
        return True

    def get(self):
        """The current list; refreshes when older than max_age, else serves the cache."""
        with self._lock:
            fresh = self._grouped is not None and self._clock() - self._fetched_at <= self.max_age
            if fresh:
                return self._grouped
        if not self.refresh():
            with self._lock:
                if self._grouped is None:
                    raise self._last_exception
        with self._lock:
            return self._grouped

    def status(self):
        with self._lock:
            if self._grouped is None:
                return {'state': 'empty', 'fetchedAt': None, 'ageSeconds': None, 'servers': 0, 'countries': 0,
                        'consecutiveFailures': self._failures, 'lastError': self._last_error}
            age = int(self._clock() - self._fetched_at)
            state = 'ok' if self._failures == 0 and age <= self.max_age else 'stale'
            return {'state': state, 'fetchedAt': int(self._fetched_at), 'ageSeconds': age,
                    'servers': sum(len(items) for items in self._grouped.values()),
                    'countries': len(self._grouped), 'consecutiveFailures': self._failures,
                    'lastError': self._last_error}

    def run(self, stop_event, interval=300):
        """Refresh every interval seconds until stop_event is set."""
        while not stop_event.wait(interval):
            self.refresh()
