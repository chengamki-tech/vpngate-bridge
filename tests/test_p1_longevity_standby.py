"""Tests for P1 longevity ledger, warm standby pool, and tiered heartbeat."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from vpngate_bridge.healer import DAY, Healer
from vpngate_bridge.longevity import LongevityLedger
from vpngate_bridge.pool import ActiveRoute
from vpngate_bridge.socks5 import SocksExit
from vpngate_bridge.standby import WarmStandbyPool


def _make_socks_exit(exit_id, ip, region='ca'):
    return SocksExit(
        exit_id=exit_id,
        country='US',
        region=region,
        city='San Jose',
        proxy_host='127.0.0.1',
        proxy_port=1080,
        username='u',
        password='p',
        hint_exit_ip=ip,
    )


def _make_socks_route(exit_id, exit_ip, server_ip='10.0.0.1'):
    return ActiveRoute(
        country='US',
        server_ip=server_ip,
        exit_ip=exit_ip,
        socks_host='127.0.0.1',
        socks_port=1080,
        vless_port=20001,
        hy2_port=20002,
        exit_id=exit_id,
        kind='socks5',
        region='ca',
        city='San Jose',
        socks_user='u',
        socks_pass='p',
    )


class TestLongevityLedger(unittest.TestCase):
    def test_composite_key_isolates_shared_exit_ip(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / 'health.sqlite3'
            ledger = LongevityLedger(db_path)

            for i in range(3):
                ledger.record_alive('160.3.56.19', 'us-id-boise-01', kind='socks5', country='US', now=1000 + i)
            ledger.record_alive('160.3.56.19', 'us-ks-hutchinson-01', kind='socks5', country='US', now=1000)

            self.assertTrue(ledger.is_proven('160.3.56.19', 'us-id-boise-01', min_rounds=3))
            self.assertFalse(ledger.is_proven('160.3.56.19', 'us-ks-hutchinson-01', min_rounds=3))

            # Death on one client must not affect the other client sharing the same exit_ip.
            ledger.record_death('160.3.56.19', 'us-ks-hutchinson-01', now=2000)
            boise = ledger.get('160.3.56.19', 'us-id-boise-01')
            hutch = ledger.get('160.3.56.19', 'us-ks-hutchinson-01')
            self.assertEqual(boise['deaths'], 0)
            self.assertEqual(boise['alive_rounds'], 3)
            self.assertEqual(hutch['deaths'], 1)
            self.assertEqual(hutch['alive_rounds'], 0)

    def test_archive_cutoff_30_days(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / 'health.sqlite3'
            ledger = LongevityLedger(db_path)
            now = 10_000_000
            ledger.record_alive('1.1.1.1', 'c1', now=now - 31 * DAY)
            ledger.record_alive('2.2.2.2', 'c2', now=now - 100)
            active = ledger.active_entries(now=now)
            self.assertEqual([row['exit_ip'] for row in active], ['2.2.2.2'])


class TestWarmStandbyPool(unittest.TestCase):
    def test_pop_best_prefers_proven_exit_and_check_all_drops_dead(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / 'health.sqlite3'
            ledger = LongevityLedger(db_path)
            e1 = _make_socks_exit('us-new-01', '1.1.1.1')
            e2 = _make_socks_exit('us-proven-02', '2.2.2.2')
            for i in range(3):
                ledger.record_alive('2.2.2.2', 'us-proven-02', kind='socks5', country='US', now=100 + i)

            standby = WarmStandbyPool(max_per_country=2, check=lambda item: item.hint_exit_ip != '1.1.1.1')
            standby._standby['US'] = [e1, e2]

            best = standby.pop_best('US', ledger=ledger)
            self.assertEqual(best.exit_id, 'us-proven-02')

            # Re-add e1 and run check_all -> e1 should be dropped.
            standby._standby['US'] = [e1]
            standby.check_all(ledger=ledger, now=500)
            self.assertEqual(standby.list_standby('US'), [])


class TestHealerP1TieredHeartbeat(unittest.TestCase):
    def test_light_tick_observation_state_before_pending(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / 'health.sqlite3'
            route = _make_socks_route('us-ca-01', '45.59.236.90')
            pool = MagicMock()
            pool.routes.return_value = {'us-ca-01': route}
            blacklist = MagicMock()

            healer = Healer(pool, blacklist, db_path, check=lambda r: False, observe_delay=300)

            # 1st light failure -> no observation yet
            healer.light_tick(now=1000)
            self.assertEqual(healer._pending(), [])
            self.assertNotIn('us-ca-01', healer._observing)

            # 2nd light failure -> full check fails -> enters 5-min observation state
            healer.light_tick(now=1120)
            self.assertEqual(healer._pending(), [])
            self.assertIn('us-ca-01', healer._observing)

            # Before 5-min deadline -> still observing, not pending
            healer.light_tick(now=1300)
            self.assertEqual(healer._pending(), [])

            # At/after 5-min deadline -> retest fails -> marked pending
            healer.light_tick(now=1420)
            pending = healer._pending()
            self.assertEqual(len(pending), 1)
            self.assertEqual(pending[0][0], 'us-ca-01')

    def test_socks5_death_blacklists_only_exit_ip_for_one_day(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / 'health.sqlite3'
            route = _make_socks_route('us-ca-01', '45.59.236.90', server_ip='10.20.30.40')
            pool = MagicMock()
            pool.routes.return_value = {'us-ca-01': route}
            blacklist = MagicMock()
            blacklist.active.return_value = set()

            healer = Healer(pool, blacklist, db_path, check=lambda r: False, recheck_delay=1)
            healer.tick(now=1000)

            # Only exit_ip (45.59.236.90) is blacklisted for DAY, never server_ip (10.20.30.40).
            blacklist.add.assert_called_once_with('45.59.236.90', 'gateway failed twice', 1000, ttl=DAY)

    def test_replace_socks5_uses_warm_standby_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / 'health.sqlite3'
            pool = MagicMock()
            new_route = _make_socks_route('us-ca-01', '2.2.2.2')
            pool.replace.return_value = new_route
            blacklist = MagicMock()
            loader = MagicMock()

            healer = Healer(pool, blacklist, db_path, socks5_loader=loader)
            standby_exit = _make_socks_exit('us-standby-01', '2.2.2.2')
            healer.standby._standby['US'] = [standby_exit]

            healer._replace_socks5('us-ca-01', 'US', None, set(), [], 2000)
            pool.replace.assert_called_once_with(standby_exit, set(), expected_absent=True, exit_id='us-ca-01')
            loader.assert_not_called()
