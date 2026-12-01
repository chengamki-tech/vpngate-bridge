"""Longevity ledger for tracking exit IP + proxy client survival history."""
import sqlite3
import time

DAY = 86400
ARCHIVE_AGE = 30 * DAY


class LongevityLedger:
    """Persist survival and check statistics keyed by (exit_ip, proxy_client)."""

    def __init__(self, state_path):
        self.state_path = state_path
        with sqlite3.connect(self.state_path) as db:
            db.execute(
                'CREATE TABLE IF NOT EXISTS longevity ('
                'exit_ip TEXT NOT NULL, '
                'proxy_client TEXT NOT NULL, '
                'kind TEXT NOT NULL DEFAULT \'vpngate\', '
                'country TEXT NOT NULL DEFAULT \'\', '
                'first_seen INTEGER NOT NULL, '
                'last_seen INTEGER NOT NULL, '
                'alive_rounds INTEGER NOT NULL DEFAULT 0, '
                'total_checks INTEGER NOT NULL DEFAULT 0, '
                'failures INTEGER NOT NULL DEFAULT 0, '
                'deaths INTEGER NOT NULL DEFAULT 0, '
                'last_death_at INTEGER NOT NULL DEFAULT 0, '
                'region TEXT NOT NULL DEFAULT \'\', '
                'city TEXT NOT NULL DEFAULT \'\', '
                'asn TEXT NOT NULL DEFAULT \'\', '
                'missed_rounds INTEGER NOT NULL DEFAULT 0, '
                'PRIMARY KEY (exit_ip, proxy_client)'
                ')'
            )
            cols = {row[1] for row in db.execute('PRAGMA table_info(longevity)').fetchall()}
            if 'missed_rounds' not in cols:
                db.execute('ALTER TABLE longevity ADD COLUMN missed_rounds INTEGER NOT NULL DEFAULT 0')

    def record_alive(self, exit_ip, proxy_client, *, kind='vpngate', country='',
                     now=None, region='', city='', asn='', increment_round=True):
        """Record an alive observation for (exit_ip, proxy_client)."""
        if not exit_ip or not proxy_client:
            return
        ts = int(time.time() if now is None else now)
        inc = 1 if increment_round else 0
        with sqlite3.connect(self.state_path) as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute(
                'SELECT first_seen, alive_rounds, region, city, asn FROM longevity '
                'WHERE exit_ip = ? AND proxy_client = ?',
                (exit_ip, proxy_client),
            ).fetchone()
            if row is None:
                db.execute(
                    'INSERT INTO longevity '
                    '(exit_ip, proxy_client, kind, country, first_seen, last_seen, '
                    'alive_rounds, total_checks, failures, deaths, last_death_at, region, city, asn) '
                    'VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, 0, 0, ?, ?, ?)',
                    (exit_ip, proxy_client, kind, country, ts, ts, max(1, inc),
                     region or '', city or '', asn or ''),
                )
            else:
                first_seen, alive_rounds, old_region, old_city, old_asn = row
                db.execute(
                    'UPDATE longevity SET kind = ?, country = ?, first_seen = ?, last_seen = ?, '
                    'alive_rounds = ?, region = ?, city = ?, asn = ?, missed_rounds = 0 '
                    'WHERE exit_ip = ? AND proxy_client = ?',
                    (kind, country or '', min(first_seen, ts), max(ts, 0),
                     alive_rounds + inc, region or old_region, city or old_city,
                     asn or old_asn, exit_ip, proxy_client),
                )

    def record_check(self, exit_ip, proxy_client, healthy, *, kind='vpngate', country='',
                     now=None, region='', city='', asn=''):
        """Record a health check result for (exit_ip, proxy_client)."""
        if not exit_ip or not proxy_client:
            return
        ts = int(time.time() if now is None else now)
        with sqlite3.connect(self.state_path) as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute(
                'SELECT first_seen, last_seen, alive_rounds, total_checks, failures, '
                'region, city, asn FROM longevity WHERE exit_ip = ? AND proxy_client = ?',
                (exit_ip, proxy_client),
            ).fetchone()
            if row is None:
                db.execute(
                    'INSERT INTO longevity '
                    '(exit_ip, proxy_client, kind, country, first_seen, last_seen, '
                    'alive_rounds, total_checks, failures, deaths, last_death_at, region, city, asn) '
                    'VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, 0, 0, ?, ?, ?)',
                    (exit_ip, proxy_client, kind, country, ts, ts,
                     1 if healthy else 0, 0 if healthy else 1,
                     region or '', city or '', asn or ''),
                )
            else:
                first_seen, last_seen, alive_rounds, total_checks, failures, old_region, old_city, old_asn = row
                db.execute(
                    'UPDATE longevity SET kind = ?, country = ?, last_seen = ?, '
                    'alive_rounds = ?, total_checks = ?, failures = ?, '
                    'region = ?, city = ?, asn = ? '
                    'WHERE exit_ip = ? AND proxy_client = ?',
                    (kind, country or '', ts if healthy else last_seen,
                     alive_rounds + (1 if healthy else 0),
                     total_checks + 1,
                     failures + (0 if healthy else 1),
                     region or old_region, city or old_city, asn or old_asn,
                     exit_ip, proxy_client),
                )

    def record_death(self, exit_ip, proxy_client, *, now=None):
        """Record a confirmed death for (exit_ip, proxy_client) only."""
        if not exit_ip or not proxy_client:
            return
        ts = int(time.time() if now is None else now)
        with sqlite3.connect(self.state_path) as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute(
                'SELECT deaths FROM longevity WHERE exit_ip = ? AND proxy_client = ?',
                (exit_ip, proxy_client),
            ).fetchone()
            if row is None:
                db.execute(
                    'INSERT INTO longevity '
                    '(exit_ip, proxy_client, kind, country, first_seen, last_seen, '
                    'alive_rounds, total_checks, failures, deaths, last_death_at, region, city, asn) '
                    'VALUES (?, ?, \'vpngate\', \'\', ?, ?, 0, 1, 1, 1, ?, \'\', \'\', \'\')',
                    (exit_ip, proxy_client, ts, ts, ts),
                )
            else:
                db.execute(
                    'UPDATE longevity SET deaths = ?, last_death_at = ?, alive_rounds = 0 '
                    'WHERE exit_ip = ? AND proxy_client = ?',
                    (row[0] + 1, ts, exit_ip, proxy_client),
                )

    def get(self, exit_ip, proxy_client):
        """Return the ledger row as a dict, or None if not found."""
        with sqlite3.connect(self.state_path) as db:
            db.row_factory = sqlite3.Row
            row = db.execute(
                'SELECT * FROM longevity WHERE exit_ip = ? AND proxy_client = ?',
                (exit_ip, proxy_client),
            ).fetchone()
            return dict(row) if row is not None else None

    def is_proven(self, exit_ip, proxy_client, min_rounds=3):
        """Return True when (exit_ip, proxy_client) has >= min_rounds alive rounds."""
        row = self.get(exit_ip, proxy_client)
        return row is not None and row['alive_rounds'] >= min_rounds

    def record_missed_round(self, seen_keys, *, kind='socks5', country=''):
        """Increment missed_rounds for entries of kind/country absent from seen_keys."""
        seen = set(seen_keys)
        with sqlite3.connect(self.state_path) as db:
            db.execute('BEGIN IMMEDIATE')
            query = 'SELECT exit_ip, proxy_client, missed_rounds FROM longevity WHERE kind = ?'
            params = [kind]
            if country:
                query += ' AND country = ?'
                params.append(country)
            for exit_ip, proxy_client, missed in db.execute(query, params).fetchall():
                if (exit_ip, proxy_client) not in seen:
                    db.execute(
                        'UPDATE longevity SET missed_rounds = ? WHERE exit_ip = ? AND proxy_client = ?',
                        (missed + 1, exit_ip, proxy_client),
                    )

    def is_stale_cold_candidate(self, exit_ip, proxy_client, *, max_missed=3):
        """Return True when a cold candidate missed >= max_missed consecutive restock rounds."""
        row = self.get(exit_ip, proxy_client)
        return row is not None and row.get('missed_rounds', 0) >= max_missed

    def active_entries(self, *, now=None, max_age=ARCHIVE_AGE):
        """Return non-archived ledger entries seen within max_age seconds."""
        ts = int(time.time() if now is None else now)
        cutoff = ts - max_age
        with sqlite3.connect(self.state_path) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                'SELECT * FROM longevity WHERE last_seen >= ? ORDER BY alive_rounds DESC, last_seen DESC',
                (cutoff,),
            ).fetchall()
            return [dict(row) for row in rows]
