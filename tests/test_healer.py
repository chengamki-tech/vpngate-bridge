import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from vpngate_bridge.fetcher import Candidate
from vpngate_bridge.healer import DAY, WEEK, Healer, check_route
from vpngate_bridge.pool import ActiveRoute
from vpngate_bridge.selection import Blacklist, Measurement
from vpngate_bridge.probe import ClassificationError, ProbeError
from vpngate_bridge.socks5 import SocksExit


class FakeSocksPool:
    def __init__(self, route):
        self.live = {route.exit_id: route}
        self.api_key = None
        self.events = []
    def routes(self): return dict(self.live)
    def remove(self, exit_id, *, expected=None):
        assert self.live[exit_id] == expected
        self.events.append(('remove', exit_id))
        del self.live[exit_id]
    def replace(self, exit, blocked, *, expected_absent=False, exit_id=None):
        assert expected_absent
        slot = exit_id or exit.exit_id
        assert slot not in self.live
        self.events.append(('replace', slot, exit.exit_id))
        route = ActiveRoute(exit.country, '', '1.0.0.1', exit.proxy_host, exit.proxy_port,
                            20000, 20001, exit_id=slot, kind='socks5', region=exit.region, city=exit.city,
                            socks_user=exit.username, socks_pass=exit.password)
        self.live[slot] = route
        return route


def socks_route(exit_id='us-wa-tukwila-01', host='proxy.example.com', exit_ip='8.8.4.4'):
    return ActiveRoute('US', '', exit_ip, host, 1080, 20000, 20001, exit_id=exit_id, kind='socks5',
                       region='Washington', city='Tukwila', socks_user='user', socks_pass='pass')


class FakePool:
    def __init__(self, route):
        self.live = {route.exit_id: route}
        self.gateways = object()
        self.api_key = None
        self.events = []
    def routes(self): return dict(self.live)
    def remove(self, exit_id, *, expected=None):
        assert self.live[exit_id] == expected
        self.events.append(('remove', exit_id))
        del self.live[exit_id]
    def replace(self, candidate, blocked, *, expected_absent=False, exit_id=None):
        slot = exit_id or candidate.country
        assert expected_absent and slot not in self.live
        self.events.append(('replace', slot))
        route = ActiveRoute(candidate.country, candidate.ip, '1.0.0.1', '172.18.0.3', 1080, 20000, 20001,
                            exit_id=slot)
        self.live[slot] = route
        return route


class HealerTests(unittest.TestCase):
    def test_failed_replacement_stays_pending_and_only_bad_relays_are_blacklisted(self):
        for failure, blocked in ((ProbeError('tunnel failed'), True), (ClassificationError('metadata unavailable'), False)):
            with self.subTest(failure=type(failure).__name__), tempfile.TemporaryDirectory() as directory:
                pool = FakePool(ActiveRoute('JP', '8.8.8.8', '8.8.4.4', '172.18.0.2', 1080, 20000, 20001))
                blacklist = Blacklist(Path(directory) / 'blacklist.sqlite')
                candidate = Candidate('1.1.1.1', 'JP', 1, 1, 'x')
                measurement = Measurement('JP', 'JP', '1.0.0.1', False, (100,)*3, 100, 1)
                healer = Healer(pool, blacklist, Path(directory) / 'health.sqlite',
                                fetcher=lambda: {'JP': [candidate]}, check=lambda _: False, recheck_delay=0)
                with patch('vpngate_bridge.healer.scan', return_value={'JP': (candidate, measurement)}), \
                        patch.object(pool, 'replace', side_effect=failure):
                    healer.tick(now=100)
                    healer.tick(now=700)
                self.assertEqual(pool.routes(), {})
                self.assertEqual(len(healer._pending()), 1)
                self.assertEqual('1.1.1.0/24' in blacklist.active(700), blocked)

    def test_two_failures_rescan_same_country_and_preserve_ports(self):
        with tempfile.TemporaryDirectory() as directory:
            pool = FakePool(ActiveRoute('JP', '8.8.8.8', '8.8.4.4', '172.18.0.2', 1080, 20000, 20001))
            blacklist = Blacklist(Path(directory) / 'blacklist.sqlite')
            candidate = Candidate('1.1.1.1', 'JP', 1, 1, 'x')
            result = Measurement('JP', 'JP', '1.0.0.1', False, (100,)*3, 1, 1)
            healer = Healer(pool, blacklist, Path(directory) / 'health.sqlite', fetcher=lambda: {'JP': [candidate]}, check=lambda _: False, recheck_delay=0)
            with patch('vpngate_bridge.healer.scan', return_value={'JP': (candidate, result)}) as scanner:
                healer.tick(now=100)
                self.assertEqual(pool.events, [])
                healer.tick(now=700)
            self.assertEqual(pool.events, [('remove', 'JP'), ('replace', 'JP')])
            self.assertEqual((pool.live['JP'].vless_port, pool.live['JP'].hy2_port), (20000, 20001))
            self.assertEqual(set(blacklist.active(700)), {'8.8.4.0/24', '8.8.8.0/24'})
            self.assertEqual(set(scanner.call_args.args[0]), {'JP'})

    def test_a_second_vpngate_slot_is_refilled_as_vpngate_under_its_own_id(self):
        with tempfile.TemporaryDirectory() as directory:
            pool = FakePool(ActiveRoute('JP', '8.8.8.8', '8.8.4.4', '172.18.0.2', 1080, 20002, 20003,
                                        exit_id='jp-vg-02'))
            blacklist = Blacklist(Path(directory) / 'blacklist.sqlite')
            candidate = Candidate('1.1.1.1', 'JP', 1, 1, 'x')
            result = Measurement('JP', 'JP', '1.0.0.1', False, (100,)*3, 1, 1)
            healer = Healer(pool, blacklist, Path(directory) / 'health.sqlite',
                            fetcher=lambda: {'JP': [candidate]}, check=lambda _: False, recheck_delay=0)
            with patch('vpngate_bridge.healer.scan', return_value={'JP': (candidate, result)}) as scanner:
                healer.tick(now=100)
                healer.tick(now=700)
            self.assertEqual(pool.events, [('remove', 'jp-vg-02'), ('replace', 'jp-vg-02')])
            self.assertEqual(set(scanner.call_args.args[0]), {'JP'})

    def test_failures_threshold_is_configurable_so_one_failed_check_can_replace(self):
        with tempfile.TemporaryDirectory() as directory:
            pool = FakePool(ActiveRoute('JP', '8.8.8.8', '8.8.4.4', '172.18.0.2', 1080, 20000, 20001))
            blacklist = Blacklist(Path(directory) / 'blacklist.sqlite')
            candidate = Candidate('1.1.1.1', 'JP', 1, 1, 'x')
            result = Measurement('JP', 'JP', '1.0.0.1', False, (100,)*3, 1, 1)
            healer = Healer(pool, blacklist, Path(directory) / 'health.sqlite', failures=1,
                            fetcher=lambda: {'JP': [candidate]}, check=lambda _: False, recheck_delay=0)
            with patch('vpngate_bridge.healer.scan', return_value={'JP': (candidate, result)}):
                healer.tick(now=100)
            self.assertEqual(pool.events, [('remove', 'JP'), ('replace', 'JP')])

    def test_invalid_health_settings_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            for kwargs in ({'failures': 0}, {'interval': 5}, {'failures': True}, {'recheck_delay': -1},
                           {'recheck_delay': 600}):
                with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                    Healer(FakePool(ActiveRoute('JP', '8.8.8.8', '8.8.4.4', '172.18.0.2', 1080, 20000, 20001)),
                           Blacklist(Path(directory) / 'b.sqlite'), Path(directory) / 'h.sqlite', **kwargs)

    def test_success_resets_failures_and_pending_country_retries(self):
        with tempfile.TemporaryDirectory() as directory:
            pool = FakePool(ActiveRoute('JP', '8.8.8.8', '8.8.4.4', '172.18.0.2', 1080, 20000, 20001))
            blacklist = Blacklist(Path(directory) / 'blacklist.sqlite')
            outcomes = iter([False, True, False, False])
            candidate = Candidate('1.1.1.1', 'JP', 1, 1, 'x')
            result = Measurement('JP', 'JP', '1.0.0.1', False, (100,)*3, 1, 1)
            healer = Healer(pool, blacklist, Path(directory) / 'health.sqlite', fetcher=lambda: {'JP': [candidate]}, check=lambda _: next(outcomes), recheck_delay=0)
            with patch('vpngate_bridge.healer.scan', side_effect=[{}, {'JP': (candidate, result)}]):
                for now in (100, 700, 1300): healer.tick(now=now)
                self.assertEqual(pool.events, [])
                healer.tick(now=1900)
                self.assertEqual(pool.events, [('remove', 'JP')])
                healer.tick(now=2500)
            self.assertEqual(pool.events, [('remove', 'JP'), ('replace', 'JP')])

    def test_check_route_passes_proxy_auth_for_socks5_only(self):
        with patch('vpngate_bridge.healer._curl', return_value='8.8.4.4\n0.200') as curl:
            self.assertTrue(check_route(socks_route()))
            self.assertEqual(curl.call_args.args[0], 'proxy.example.com:1080')
            self.assertEqual(curl.call_args.kwargs, {'proxy_auth': ('user', 'pass')})
            vpngate = ActiveRoute('JP', '8.8.8.8', '8.8.4.4', '172.18.0.2', 1080, 20000, 20001)
            self.assertTrue(check_route(vpngate))
            self.assertEqual(curl.call_args.kwargs, {'proxy_auth': None})
        with patch('vpngate_bridge.healer._curl', return_value='1.0.0.1\n0.200'):
            self.assertFalse(check_route(socks_route()))

    def test_socks5_replacement_prefers_same_region_and_keeps_slot_and_ports(self):
        with tempfile.TemporaryDirectory() as directory:
            pool = FakeSocksPool(socks_route())
            blacklist = Blacklist(Path(directory) / 'blacklist.sqlite')
            tacoma = SocksExit('us-wa-tukwila-02', 'US', 'Washington', 'Tacoma', 'proxy2.example.com', 1080, 'user', 'pass', '1.0.0.2')
            portland = SocksExit('us-or-portland-01', 'US', 'Oregon', 'Portland', 'proxy3.example.com', 1080, 'user', 'pass', '1.0.0.3')
            loader = lambda: [tacoma, portland]
            healer = Healer(pool, blacklist, Path(directory) / 'health.sqlite', check=lambda _: False, socks5_loader=loader, recheck_delay=0)
            ranked = [(portland, Measurement('US', 'US', '1.0.0.3', False, (100,)*3, 100, 0)),
                      (tacoma, Measurement('US', 'US', '1.0.0.2', False, (900,)*3, 1, 0))]
            with patch('vpngate_bridge.healer.scan_socks5', return_value=ranked) as scanner:
                healer.tick(now=100)
                healer.tick(now=700)
            # Same-region Tacoma wins even though Portland scored higher.
            self.assertEqual(pool.events, [('remove', 'us-wa-tukwila-01'), ('replace', 'us-wa-tukwila-01', 'us-wa-tukwila-02')])
            self.assertEqual((pool.live['us-wa-tukwila-01'].vless_port, pool.live['us-wa-tukwila-01'].hy2_port), (20000, 20001))
            self.assertEqual(healer._pending(), [])
            self.assertEqual(set(blacklist.active(700)), {'8.8.4.0/24'})
            scanned = scanner.call_args.args[0]
            self.assertEqual([exit.exit_id for exit in scanned], ['us-wa-tukwila-02', 'us-or-portland-01'])

    def test_three_strikes_in_24h_escalate_to_week_blacklist_with_cooldown(self):
        with tempfile.TemporaryDirectory() as directory:
            pool = FakePool(ActiveRoute('JP', '8.8.8.8', '8.8.4.4', '172.18.0.2', 1080, 20000, 20001))
            blacklist = Blacklist(Path(directory) / 'blacklist.sqlite')
            c2, c3 = Candidate('1.1.1.1', 'JP', 1, 1, 'x'), Candidate('2.2.2.2', 'JP', 1, 1, 'x')
            m2 = Measurement('JP', 'JP', '1.0.0.1', False, (100,)*3, 100, 1)
            healer = Healer(pool, blacklist, Path(directory) / 'health.sqlite',
                            fetcher=lambda: {'JP': [c2, c3]}, check=lambda _: False, recheck_delay=0)
            scans = [{'JP': (c2, m2)}, {'JP': (c3, m2)}, {}]
            with patch('vpngate_bridge.healer.scan', side_effect=scans):
                healer.tick(now=100)   # death 1 brewing: failure 1
                healer.tick(now=700)   # failure 2 -> remove, replace with c2 (strikes 1, DAY)
                self.assertEqual(pool.events, [('remove', 'JP'), ('replace', 'JP')])
                healer.tick(now=1300)  # new route fails once
                healer.tick(now=1900)  # fails twice while cooling down: withdrawn now (strikes 2, DAY), no rescan yet
                self.assertEqual(pool.events, [('remove', 'JP'), ('replace', 'JP'), ('remove', 'JP')])
                self.assertEqual(pool.routes(), {})
                healer.tick(now=2600)  # cooldown over -> replace with c3
                self.assertEqual(pool.events, [('remove', 'JP'), ('replace', 'JP'), ('remove', 'JP'), ('replace', 'JP')])
                healer.tick(now=3200)
                healer.tick(now=3800)  # third death in 24h -> withdrawn, WEEK blacklist, still cooling down
                self.assertEqual(pool.events, [('remove', 'JP'), ('replace', 'JP'), ('remove', 'JP'), ('replace', 'JP'),
                                               ('remove', 'JP')])
                healer.tick(now=4500)  # cooldown over, no standby left
            self.assertEqual(pool.routes(), {})
            self.assertEqual(set(blacklist.active(4500 + 3 * DAY)), {'1.0.0.0/24', '2.2.2.0/24'})
            self.assertNotIn('1.0.0.0/24', blacklist.active(4500 + 8 * DAY))
            self.assertEqual(healer._note_death('JP', 4500 + 9 * DAY), DAY)

    def test_tunnel_up_but_dead_exit_leaves_active_set_in_one_cycle_even_while_cooling_down(self):
        # Live JP 2026-12-01: OpenVPN said "Initialization Sequence Completed" but SOCKS :1080
        # timed out (relay errno=107). The exit must stop being advertised, then be replaced.
        from contextlib import contextmanager
        from vpngate_bridge.pool import GatewayPool
        from vpngate_bridge.ports import PortRegistry
        class Gateways:
            @contextmanager
            def open(self, candidate):
                yield ('172.18.0.2' if candidate.ip == '8.8.8.8' else '172.18.0.3') + ':1080'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            published = []
            pool = GatewayPool(Gateways(), PortRegistry(path / 'ports.sqlite', 20000, 20010, set()), None, 1,
                               lambda routes: published.append(dict(routes)))
            old = Candidate('8.8.8.8', 'JP', 1, 1, 'x')
            new = Candidate('1.1.1.1', 'JP', 1, 1, 'x')
            old_result = Measurement('JP', 'JP', '8.8.4.4', False, (100,)*3, 1, 1)
            new_result = Measurement('JP', 'JP', '1.0.0.1', False, (100,)*3, 1, 1)
            checks = []
            def dead_tunnel(route):
                checks.append(route.exit_id)
                return route.server_ip != '8.8.8.8'
            healer = Healer(pool, Blacklist(path / 'blacklist.sqlite'), path / 'health.sqlite',
                            fetcher=lambda: {'JP': [new]}, check=dead_tunnel, recheck_delay=0.01)
            with patch('vpngate_bridge.pool.probe', side_effect=[old_result, new_result]), \
                    patch('vpngate_bridge.healer.scan', return_value={'JP': (new, new_result)}):
                pool.replace(old, ())
                healer._reset(pool.routes()['JP'], now=50)   # slot was just refilled: cooling down
                healer.tick(now=100)
                # One cycle: failed, rechecked, failed -> no longer active nor in the subscription.
                self.assertEqual(checks, ['JP', 'JP'])
                self.assertEqual(pool.routes(), {})
                self.assertEqual(published[-1], {})
                healer.tick(now=50 + 1800)                     # cooldown over -> replaced
            self.assertEqual(pool.routes()['JP'].server_ip, '1.1.1.1')
            self.assertEqual(healer._pending(), [])

    def test_a_single_blip_that_passes_the_recheck_is_not_counted(self):
        with tempfile.TemporaryDirectory() as directory:
            pool = FakePool(ActiveRoute('JP', '8.8.8.8', '8.8.4.4', '172.18.0.2', 1080, 20000, 20001))
            outcomes = iter([False, True] * 3)
            healer = Healer(pool, Blacklist(Path(directory) / 'b.sqlite'), Path(directory) / 'h.sqlite',
                            fetcher=lambda: {'JP': []}, check=lambda _: next(outcomes), recheck_delay=0.01)
            for now in (100, 700, 1300):
                healer.tick(now=now)
            self.assertEqual(pool.events, [])
            self.assertEqual(healer._pending(), [])

    def test_old_health_schema_migrates_to_exit_ids_and_keeps_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'health.sqlite'
            with sqlite3.connect(path) as db:
                db.execute('CREATE TABLE health (country TEXT PRIMARY KEY, server TEXT NOT NULL, exit_ip TEXT NOT NULL, failures INTEGER NOT NULL, pending INTEGER NOT NULL)')
                db.execute("INSERT INTO health VALUES ('JP', '8.8.8.8', '8.8.4.4', 1, 0)")
            pool = FakePool(ActiveRoute('JP', '8.8.8.8', '8.8.4.4', '172.18.0.2', 1080, 20000, 20001))
            blacklist = Blacklist(Path(directory) / 'blacklist.sqlite')
            healer = Healer(pool, blacklist, path, fetcher=lambda: {'JP': []}, check=lambda _: False, recheck_delay=0)
            with sqlite3.connect(path) as db:
                columns = [row[1] for row in db.execute('PRAGMA table_info(health)')]
                self.assertIn('exit_id', columns)
                self.assertIn('strikes', columns)
                self.assertIn('replaced_at', columns)
                self.assertEqual(db.execute('SELECT exit_id, failures FROM health').fetchall(), [('JP', 1)])
            healer.tick(now=100)
            self.assertEqual(len(healer._pending()), 1)

    def test_real_pool_and_healer_switch_route_after_two_failures(self):
        from contextlib import contextmanager
        from vpngate_bridge.pool import GatewayPool
        from vpngate_bridge.ports import PortRegistry
        class Gateways:
            def __init__(self): self.closed = []
            @contextmanager
            def open(self, candidate):
                try: yield ('172.18.0.2' if candidate.ip == '8.8.8.8' else '172.18.0.3') + ':1080'
                finally: self.closed.append(candidate.ip)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            gates = Gateways()
            published = []
            pool = GatewayPool(gates, PortRegistry(path / 'ports.sqlite', 20000, 20010, set()), None, 1, lambda routes: published.append(dict(routes)))
            old = Candidate('8.8.8.8', 'JP', 1, 1, 'x')
            new = Candidate('1.1.1.1', 'JP', 1, 1, 'x')
            old_result = Measurement('JP', 'JP', '8.8.4.4', False, (100,)*3, 1, 1)
            new_result = Measurement('JP', 'JP', '1.0.0.1', False, (100,)*3, 1, 1)
            healer = Healer(pool, Blacklist(path / 'blacklist.sqlite'), path / 'health.sqlite', fetcher=lambda: {'JP': [new]}, check=lambda _: False, recheck_delay=0)
            with patch('vpngate_bridge.pool.probe', side_effect=[old_result, new_result]), patch('vpngate_bridge.healer.scan', return_value={'JP': (new, new_result)}):
                first = pool.replace(old, ())
                healer.tick(now=100)
                healer.tick(now=700)
            self.assertEqual([set(item) for item in published], [{'JP'}, set(), {'JP'}])
            self.assertEqual((pool.routes()['JP'].vless_port, pool.routes()['JP'].hy2_port), (first.vless_port, first.hy2_port))
            self.assertEqual(gates.closed, ['8.8.8.8'])
            self.assertEqual(healer._pending(), [])
            pool.remove('JP')
