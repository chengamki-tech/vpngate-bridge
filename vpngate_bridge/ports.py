"""Persist exit listener ports so replacements retain subscription endpoints."""
import sqlite3

from .socks5 import is_exit_id


class PortRegistry:
    def __init__(self, path, first, last, reserved):
        if type(first) is not int or type(last) is not int or not 1 <= first <= last <= 65535:
            raise ValueError('invalid port range')
        self.path, self.first, self.last, self.reserved = path, first, last, set(reserved)
        if any(type(p) is not int or not 1 <= p <= 65535 for p in self.reserved):
            raise ValueError('invalid reserved port')
        with sqlite3.connect(self.path) as db:
            # The column stays named country so existing state databases keep
            # working; it now holds exit ids (a VPNGate exit id is its code).
            db.execute('CREATE TABLE IF NOT EXISTS ports (country TEXT PRIMARY KEY, vless INTEGER NOT NULL UNIQUE, hy2 INTEGER NOT NULL UNIQUE)')

    def assign(self, exit_id):
        if not is_exit_id(exit_id):
            raise ValueError('invalid exit id')
        with sqlite3.connect(self.path, timeout=10) as db:
            db.execute('BEGIN IMMEDIATE')
            existing = db.execute('SELECT vless, hy2 FROM ports WHERE country = ?', (exit_id,)).fetchone()
            if existing:
                if any(p in self.reserved or not self.first <= p <= self.last for p in existing):
                    raise ValueError('existing exit ports conflict with configured range or reservations')
                return existing
            used = set(self.reserved)
            for vless, hy2 in db.execute('SELECT vless, hy2 FROM ports'):
                used.update((vless, hy2))
            free = (p for p in range(self.first, self.last + 1) if p not in used)
            pair = (next(free, None), next(free, None))
            if None in pair:
                raise RuntimeError('not enough unreserved listener ports')
            db.execute('INSERT INTO ports VALUES (?, ?, ?)', (exit_id, *pair))
            return pair
