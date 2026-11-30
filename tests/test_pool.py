import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch
from vpngate_bridge.fetcher import Candidate
from vpngate_bridge.pool import ActiveRoute, GatewayPool
from vpngate_bridge.ports import PortRegistry
from vpngate_bridge.selection import Measurement
from vpngate_bridge.socks5 import SocksExit


def socks_exit(exit_id='us-wa-tukwila-01', host='proxy.example.com', hint='8.8.4.4'):
    return SocksExit(exit_id, 'US', 'Washington', 'Tukwila', host, 1080, 'user', 'pass', hint)


class Gateways:
    def __init__(self): self.closed = []
    @contextmanager
    def open(self, candidate):
        try: yield ('172.18.0.2' if candidate.ip == '8.8.8.8' else '172.18.0.3') + ':1080'
        finally: self.closed.append(candidate.ip)


class PoolTests(unittest.TestCase):
    def test_replacement_preserves_ports_and_closes_old_only_after_publish(self):
        with tempfile.TemporaryDirectory() as directory:
            gateways = Gateways()
            ports = PortRegistry(Path(directory) / 'ports.sqlite', 20000, 20010, set())
            published = []
            def publish(routes):
                published.append((dict(routes), list(gateways.closed)))
            pool = GatewayPool(gateways, ports, None, 1, publish)
            first = Candidate('8.8.8.8', 'JP', 1, 1, 'x')
            second = Candidate('1.1.1.1', 'JP', 1, 1, 'x')
            result1 = Measurement('JP', 'JP', '8.8.4.4', False, (100,)*3, 1, 1)
            result2 = Measurement('JP', 'JP', '1.0.0.1', False, (100,)*3, 1, 1)
            with patch('vpngate_bridge.pool.probe', side_effect=[result1, result2]):
                pool.replace(first, ())
                pool.replace(second, ())
            self.assertEqual(published[0][0]['JP'].vless_port, published[1][0]['JP'].vless_port)
            self.assertEqual(published[0][0]['JP'].hy2_port, published[1][0]['JP'].hy2_port)
            self.assertEqual(published[1][1], [])
            self.assertEqual(gateways.closed, ['8.8.8.8'])
            pool.remove('JP')
            self.assertEqual(published[-1][0], {})
            self.assertEqual(gateways.closed, ['8.8.8.8', '1.1.1.1'])

    def test_failed_replacement_keeps_old_gateway_and_cleans_staged(self):
        with tempfile.TemporaryDirectory() as directory:
            gateways = Gateways()
            ports = PortRegistry(Path(directory) / 'ports.sqlite', 20000, 20010, set())
            def publish(routes):
                if routes['JP'].server_ip == '1.1.1.1': raise RuntimeError('publish failed')
            pool = GatewayPool(gateways, ports, None, 1, publish)
            a = Candidate('8.8.8.8', 'JP', 1, 1, 'x')
            b = Candidate('1.1.1.1', 'JP', 1, 1, 'x')
            m = Measurement('JP', 'JP', '8.8.4.4', False, (100,)*3, 1, 1)
            with patch('vpngate_bridge.pool.probe', return_value=m):
                pool.replace(a, ())
                with self.assertRaisesRegex(RuntimeError, 'publish failed'): pool.replace(b, ())
            self.assertEqual(pool.routes()['JP'].server_ip, '8.8.8.8')
            self.assertEqual(gateways.closed, ['1.1.1.1'])

    def test_rejects_duplicate_exit_blacklist_and_country_cap(self):
        with tempfile.TemporaryDirectory() as directory:
            gateways = Gateways()
            ports = PortRegistry(Path(directory) / 'ports.sqlite', 20000, 20010, set())
            pool = GatewayPool(gateways, ports, None, 2, lambda _: None)
            jp = Candidate('8.8.8.8', 'JP', 1, 1, 'x')
            us = Candidate('1.1.1.1', 'US', 1, 1, 'x')
            measurement = Measurement('JP', 'JP', '8.8.4.4', False, (100,)*3, 1, 1)
            with patch('vpngate_bridge.pool.probe', side_effect=[measurement, Measurement('US', 'US', '8.8.4.4', False, (100,)*3, 1, 1)]):
                pool.replace(jp, ())
                with self.assertRaises(ValueError): pool.replace(us, ())
            self.assertEqual(set(pool.routes()), {'JP'})
            with self.assertRaises(ValueError): pool.replace(us, ('1.1.1.0/24',))
            with patch('vpngate_bridge.pool.probe', return_value=Measurement('US', 'US', '9.9.9.9', False, (100,)*3, 1, 1)):
                pool.replace(us, ())
                with self.assertRaises(ValueError): pool.replace(Candidate('4.2.2.2', 'GB', 1, 1, 'x'), ())

    def test_socks5_route_activates_with_auth_and_keeps_ports_on_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            ports = PortRegistry(Path(directory) / 'ports.sqlite', 20000, 20010, set())
            published = []
            pool = GatewayPool(None, ports, None, 2, published.append, max_exits=2, max_exits_per_country=2)
            first = socks_exit()
            second = socks_exit('us-wa-tukwila-02', 'proxy2.example.com', '1.0.0.1')
            results = [Measurement('US', 'US', '8.8.4.4', False, (100,)*3, 1, 0),
                       Measurement('US', 'US', '1.0.0.1', False, (100,)*3, 1, 0)]
            with patch('vpngate_bridge.pool.probe', side_effect=results) as probe:
                route = pool.replace(first, ())
                self.assertEqual(route.exit_id, 'us-wa-tukwila-01')
                self.assertEqual(route.kind, 'socks5')
                self.assertEqual(route.label, 'US-WA-Tukwila-01')
                self.assertEqual(route.server_ip, '')
                self.assertEqual(route.socks_host, 'proxy.example.com')
                self.assertEqual((route.socks_user, route.socks_pass), ('user', 'pass'))
                self.assertEqual(probe.call_args.kwargs, {'proxy_auth': ('user', 'pass')})
                # Same slot, new proxy: ports stay, old route replaced in place.
                route2 = pool.replace(second, (), exit_id='us-wa-tukwila-01')
                self.assertEqual(route2.exit_id, 'us-wa-tukwila-01')
                self.assertEqual((route2.vless_port, route2.hy2_port), (route.vless_port, route.hy2_port))
                self.assertEqual(route2.socks_host, 'proxy2.example.com')
            # The router fronts SOCKS5 exits too, so a swap reaches it as the new proxy on the same ports.
            self.assertEqual([{k: (r.socks_host, r.vless_port, r.hy2_port) for k, r in routes.items()}
                              for routes in published],
                             [{'us-wa-tukwila-01': ('proxy.example.com', 20000, 20001)},
                              {'us-wa-tukwila-01': ('proxy2.example.com', 20000, 20001)}])
            self.assertEqual(set(pool.routes()), {'us-wa-tukwila-01'})
            self.assertTrue(pool.remove('us-wa-tukwila-01'))
            self.assertEqual(published[-1], {})
            self.assertFalse(pool.remove('us-wa-tukwila-01'))

    def test_socks5_rejects_private_host_missing_credentials_and_duplicate_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            ports = PortRegistry(Path(directory) / 'ports.sqlite', 20000, 20010, set())
            pool = GatewayPool(None, ports, None, 2, lambda _: None, max_exits=2, max_exits_per_country=2)
            good = Measurement('US', 'US', '8.8.4.4', False, (100,)*3, 1, 0)
            with patch('vpngate_bridge.pool.probe', return_value=good):
                pool.replace(socks_exit(), ())
                with self.assertRaises(ValueError):
                    pool.replace(socks_exit('us-or-portland-01', 'proxy2.example.com', '8.8.4.4'), ())
            for bad in (socks_exit('us-or-portland-01', '10.0.0.1'),
                        SocksExit('us-or-portland-01', 'US', 'Oregon', 'Portland', 'proxy2.example.com', 1080, '', 'pass', '1.0.0.1'),
                        socks_exit('us-or-portland-01', 'bad host')):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    pool.replace(bad, ())

    def test_mixed_caps_count_exits_countries_and_per_country_separately(self):
        with tempfile.TemporaryDirectory() as directory:
            gateways = Gateways()
            ports = PortRegistry(Path(directory) / 'ports.sqlite', 20000, 20010, set())
            pool = GatewayPool(gateways, ports, None, 1, lambda _: None, max_exits=4, max_exits_per_country=2)
            jp = Measurement('JP', 'JP', '8.8.4.4', False, (100,)*3, 1, 1)
            us1 = Measurement('US', 'US', '1.0.0.1', False, (100,)*3, 1, 0)
            us2 = Measurement('US', 'US', '1.0.0.2', False, (100,)*3, 1, 0)
            with patch('vpngate_bridge.pool.probe', side_effect=[jp, us1, us2]):
                pool.replace(Candidate('8.8.8.8', 'JP', 1, 1, 'x'), ())
                pool.replace(socks_exit(), ())
                pool.replace(socks_exit('us-or-portland-01', 'proxy2.example.com', '1.0.0.2'), ())
            # Per-country cap: a third US exit is refused even though max_exits allows it.
            with patch('vpngate_bridge.pool.probe', return_value=us1):
                with self.assertRaisesRegex(ValueError, 'per-country'):
                    pool.replace(socks_exit('us-ca-sf-01', 'proxy3.example.com', '1.0.0.3'), ())
            # A second VPNGate country is refused by the country cap.
            with patch('vpngate_bridge.pool.probe', return_value=Measurement('GB', 'GB', '9.9.9.9', False, (100,)*3, 1, 1)):
                with self.assertRaisesRegex(ValueError, 'country limit'):
                    pool.replace(Candidate('4.2.2.2', 'GB', 1, 1, 'x'), ())

    def test_active_route_derives_exit_id_and_label(self):
        route = ActiveRoute('JP', '8.8.8.8', '8.8.4.4', '172.18.0.2', 1080, 20000, 20001)
        self.assertEqual(route.exit_id, 'JP')
        self.assertEqual(route.label, 'JP')
        self.assertEqual(route.kind, 'vpngate')
        with self.assertRaises(ValueError):
            ActiveRoute('US', '', '8.8.4.4', 'proxy.example.com', 1080, 20000, 20001, exit_id='USA')
        from unittest.mock import Mock
        first, second = Mock(), Mock()
        first.__exit__ = Mock(side_effect=OSError('cleanup failed'))
        second.__exit__ = Mock()
        published = Mock()
        pool = GatewayPool(None, None, None, 2, published)
        pool._active = {'JP': (None, first), 'US': (None, second)}
        with self.assertRaisesRegex(OSError, 'cleanup failed'):
            pool.close()
        published.assert_called_once_with({})
        second.__exit__.assert_called_once_with(None, None, None)
        self.assertEqual(pool.routes(), {})
        with self.assertRaisesRegex(OSError, "cleanup failed"):
            pool.close()
        published.assert_called_once()
        with self.assertRaisesRegex(RuntimeError, 'closed'):
            pool.replace(None, ())

    def test_failed_withdrawal_keeps_gateways_for_retry(self):
        from unittest.mock import Mock
        context = Mock()
        context.__exit__ = Mock()
        published = Mock(side_effect=[RuntimeError('publisher unavailable'), None])
        pool = GatewayPool(None, None, None, 1, published)
        pool._active = {'JP': (None, context)}
        with self.assertRaisesRegex(RuntimeError, 'publisher unavailable'):
            pool.close()
        context.__exit__.assert_not_called()
        self.assertIn('JP', pool.routes())
        pool.close()
        context.__exit__.assert_called_once()

    def test_change_notification_fires_on_replace_and_remove_but_not_on_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            ports = PortRegistry(Path(directory) / 'ports.sqlite', 20000, 20010, set())
            pool = GatewayPool(None, ports, None, 2, lambda _: None,
                               max_exits=2, max_exits_per_country=2)
            calls = []
            pool.on_change = lambda: calls.append(1)
            first = socks_exit()
            result = Measurement('US', 'US', '8.8.4.4', False, (100,) * 3, 1, 0)
            with patch('vpngate_bridge.pool.probe', return_value=result):
                pool.replace(first, ())
            self.assertEqual(calls, [1])
            # A failed replacement changes nothing, so it must not notify.
            with patch('vpngate_bridge.pool.probe',
                       side_effect=ValueError('not eligible')):
                with self.assertRaises(ValueError):
                    pool.replace(socks_exit('us-wa-tukwila-02', 'proxy2.example.com', '1.0.0.1'), ())
            self.assertEqual(calls, [1])
            self.assertTrue(pool.remove('us-wa-tukwila-01'))
            self.assertEqual(calls, [1, 1])
            # Removing an unknown exit changes nothing.
            self.assertFalse(pool.remove('us-wa-tukwila-01'))
            self.assertEqual(calls, [1, 1])

    def test_batch_changes_coalesces_notifications_into_one(self):
        with tempfile.TemporaryDirectory() as directory:
            ports = PortRegistry(Path(directory) / 'ports.sqlite', 20000, 20010, set())
            pool = GatewayPool(None, ports, None, 2, lambda _: None,
                               max_exits=2, max_exits_per_country=2)
            calls = []
            pool.on_change = lambda: calls.append(1)
            first = socks_exit()
            second = socks_exit('us-or-portland-01', 'proxy2.example.com', '1.0.0.1')
            results = [Measurement('US', 'US', '8.8.4.4', False, (100,) * 3, 1, 0),
                       Measurement('US', 'US', '1.0.0.1', False, (100,) * 3, 1, 0)]
            with patch('vpngate_bridge.pool.probe', side_effect=results):
                with pool.batch_changes():
                    pool.replace(first, ())
                    pool.replace(second, ())
                    self.assertEqual(calls, [])
                self.assertEqual(calls, [1])
            # A batch with no change notifies nothing.
            with pool.batch_changes():
                pass
            self.assertEqual(calls, [1])
            # close() is a shutdown, not a route change: no notification.
            pool.close()
            self.assertEqual(calls, [1])
