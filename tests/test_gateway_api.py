import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from vpngate_bridge.fetcher import Candidate
from vpngate_bridge.gateway_api import GatewayManager, gateway_api_server, load_or_create_token
from vpngate_bridge.pool import GatewayPool
from vpngate_bridge.ports import PortRegistry
from vpngate_bridge.selection import Blacklist, Measurement
from vpngate_bridge.socks5 import SocksExit


def measurement(exit_ip, speed=1000000):
    return Measurement('US', 'US', exit_ip, False, (100.0,) * 3, speed, 0)


def socks_exit(exit_id='us-wa-tukwila-01', host='proxy.example.com', hint='8.8.4.4',
               region='Washington', city='Tukwila'):
    return SocksExit(exit_id, 'US', region, city, host, 1080, 'user', 'pass', hint)


class FakeGateways:
    """Disposable-gateway stub in the style of tests/test_pool.py."""

    def __init__(self):
        self.closed = []

    @contextmanager
    def open(self, candidate):
        try:
            yield ('172.18.0.2' if candidate.ip == '8.8.8.8' else '172.18.0.3') + ':1080'
        finally:
            self.closed.append(candidate.ip)


class GatewayApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        directory = Path(self.tmp.name)
        self.gateways = FakeGateways()
        self.ports = PortRegistry(directory / 'ports.sqlite', 20000, 20010, set())
        self.published = []
        self.pool = GatewayPool(self.gateways, self.ports, None, 8, self.published.append,
                                max_exits=10, max_exits_per_country=8)
        self.blacklist = Blacklist(directory / 'blacklist.sqlite')
        self.exits = [socks_exit(),
                      socks_exit('us-or-portland-01', 'proxy2.example.com', '1.0.0.1',
                                 'Oregon', 'Portland'),
                      socks_exit('us-wa-spokane-01', 'proxy3.example.com', '1.0.0.2',
                                 'Washington', 'Spokane')]
        self.candidates = [Candidate('8.8.8.8', 'US', 1, 1, 'x')]
        self.manager = GatewayManager(
            self.pool, self.blacklist,
            fetcher=lambda: {'US': list(self.candidates)},
            socks5_loader=lambda: list(self.exits),
            subscription_provider=lambda: {'alice@example.com': 'base64-links'})
        self.token = load_or_create_token(directory / 'gateway-api.token')
        self.server = None

    def start_server(self):
        self.server = gateway_api_server(0, self.token, self.manager)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()

        def stop():
            self.server.shutdown()
            thread.join()
            self.server.server_close()

        self.addCleanup(stop)
        return f'http://127.0.0.1:{self.server.server_port}'

    def request(self, base, path, method='GET', body=None, token=True):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(base + path, data=data, method=method)
        if token:
            request.add_header('Authorization', 'Bearer ' + self.token)
        if data is not None:
            request.add_header('Content-Type', 'application/json')
        try:
            with urllib.request.urlopen(request) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_health_needs_no_auth_but_gateways_require_a_valid_token(self):
        base = self.start_server()
        status, body = self.request(base, '/health', token=False)
        self.assertEqual((status, body), (200, {'status': 'ok'}))
        status, body = self.request(base, '/gateways', token=False)
        self.assertEqual(status, 401)
        self.assertEqual(body, {'error': 'unauthorized'})
        request = urllib.request.Request(base + '/gateways')
        request.add_header('Authorization', 'Bearer wrong-token')
        with self.assertRaises(urllib.error.HTTPError) as denied:
            urllib.request.urlopen(request)
        self.assertEqual(denied.exception.code, 401)
        status, body = self.request(base, '/gateways')
        self.assertEqual((status, body), (200, {'gateways': []}))

    def test_create_returns_409_and_creates_nothing_when_nothing_qualifies(self):
        base = self.start_server()
        with patch('vpngate_bridge.gateway_api.scan_ranked', return_value=[]), \
                patch('vpngate_bridge.gateway_api.scan_socks5', return_value=[]):
            status, body = self.request(base, '/gateways', 'POST',
                                        {'country': 'US', 'sources': 'both', 'count': 4})
        self.assertEqual(status, 409)
        self.assertEqual(body['error'], 'no_qualified_exit')
        self.assertEqual(self.pool.routes(), {})
        self.assertEqual(self.manager.list_gateways(), {'gateways': []})

    def test_create_activates_qualifying_socks5_exits(self):
        base = self.start_server()
        ranked = [(self.exits[0], measurement('8.8.4.4')),
                  (self.exits[1], measurement('1.0.0.1'))]
        with patch('vpngate_bridge.gateway_api.scan_ranked', return_value=[]), \
                patch('vpngate_bridge.gateway_api.scan_socks5', return_value=ranked), \
                patch('vpngate_bridge.pool.probe',
                      side_effect=[measurement('8.8.4.4'), measurement('1.0.0.1')]):
            status, body = self.request(base, '/gateways', 'POST',
                                        {'country': 'US', 'sources': 'socks5', 'count': 2})
        self.assertEqual(status, 201)
        self.assertEqual(body['country'], 'US')
        self.assertEqual([exit['exitId'] for exit in body['exits']],
                         ['us-or-portland-01', 'us-wa-tukwila-01'])
        for exit in body['exits']:
            self.assertEqual(exit['status'], 'active')
            self.assertEqual(exit['hosting'], False)
            self.assertEqual(exit['latencyMs'], 100.0)
        status, body = self.request(base, '/gateways/US')
        self.assertEqual(status, 200)
        self.assertEqual(len(body['exits']), 2)

    def test_create_activates_a_vpngate_candidate(self):
        base = self.start_server()
        ranked = [(self.candidates[0], Measurement('US', 'US', '8.8.4.4', False,
                                                   (100.0,) * 3, 1000000, 1))]
        with patch('vpngate_bridge.gateway_api.scan_ranked', return_value=ranked), \
                patch('vpngate_bridge.gateway_api.scan_socks5', return_value=[]), \
                patch('vpngate_bridge.pool.probe', return_value=ranked[0][1]):
            status, body = self.request(base, '/gateways', 'POST',
                                        {'country': 'US', 'sources': 'vpngate', 'count': 1})
        self.assertEqual(status, 201)
        self.assertEqual(body['exits'][0]['exitId'], 'US')
        self.assertEqual(body['exits'][0]['kind'], 'vpngate')

    def test_create_puts_each_vpngate_relay_in_its_own_slot(self):
        base = self.start_server()
        second = Candidate('9.9.9.9', 'US', 1, 1, 'x')
        ranked = [(self.candidates[0], Measurement('US', 'US', '8.8.4.4', False,
                                                   (100.0,) * 3, 2000000, 1)),
                  (second, Measurement('US', 'US', '1.1.1.1', False,
                                       (100.0,) * 3, 1000000, 1))]
        with patch('vpngate_bridge.gateway_api.scan_ranked', return_value=ranked), \
                patch('vpngate_bridge.gateway_api.scan_socks5', return_value=[]), \
                patch('vpngate_bridge.pool.probe', side_effect=[ranked[0][1], ranked[1][1]]):
            status, body = self.request(base, '/gateways', 'POST',
                                        {'country': 'US', 'sources': 'vpngate', 'count': 3})
        self.assertEqual(status, 201)
        self.assertEqual([exit['exitId'] for exit in body['exits']], ['US', 'us-vg-02'])
        self.assertEqual(self.pool.routes()['US'].server_ip, '8.8.8.8')
        self.assertEqual(self.pool.routes()['us-vg-02'].server_ip, '9.9.9.9')
        self.assertEqual(self.gateways.closed, [])

    def test_default_count_respects_the_per_country_limit(self):
        self.pool.max_exits_per_country = 2
        base = self.start_server()
        ranked = [(self.exits[0], measurement('8.8.4.4'))]
        with patch('vpngate_bridge.gateway_api.scan_ranked', return_value=[]), \
                patch('vpngate_bridge.gateway_api.scan_socks5', return_value=ranked), \
                patch('vpngate_bridge.pool.probe', return_value=measurement('8.8.4.4')):
            status, body = self.request(base, '/gateways', 'POST', {'country': 'US'})
        self.assertEqual(status, 201)
        self.assertEqual(body['targetCount'], 2)

    def test_reads_are_not_blocked_by_a_running_scan(self):
        base = self.start_server()
        started, release = threading.Event(), threading.Event()

        def slow_scan(*args, **kwargs):
            started.set()
            release.wait(10)
            return []

        result = {}
        with patch('vpngate_bridge.gateway_api.scan_ranked', return_value=[]), \
                patch('vpngate_bridge.gateway_api.scan_socks5', side_effect=slow_scan):
            worker = threading.Thread(target=lambda: result.update(create=self.request(
                base, '/gateways', 'POST', {'country': 'US', 'sources': 'socks5', 'count': 1})))
            worker.start()
            self.assertTrue(started.wait(5))
            try:
                status, body = self.request(base, '/gateways?fresh=1')
                self.assertEqual((status, body), (200, {'gateways': []}))
            finally:
                release.set()
                worker.join(10)
        self.assertEqual(result['create'][0], 409)

    def test_create_uses_the_real_socks5_scan_path(self):
        base = self.start_server()
        with patch('vpngate_bridge.scanner.probe',
                   side_effect=[measurement('8.8.4.4'), measurement('1.0.0.1'),
                                measurement('1.0.0.2')]), \
                patch('vpngate_bridge.pool.probe',
                      side_effect=[measurement('8.8.4.4'), measurement('1.0.0.1')]):
            status, body = self.request(base, '/gateways', 'POST',
                                        {'country': 'US', 'sources': 'socks5', 'count': 2})
        self.assertEqual(status, 201)
        self.assertEqual(len(body['exits']), 2)

    def test_create_duplicate_country_returns_409(self):
        base = self.start_server()
        ranked = [(self.exits[0], measurement('8.8.4.4'))]
        patches = (patch('vpngate_bridge.gateway_api.scan_ranked', return_value=[]),
                   patch('vpngate_bridge.gateway_api.scan_socks5', return_value=ranked),
                   patch('vpngate_bridge.pool.probe', return_value=measurement('8.8.4.4')))
        with patches[0], patches[1], patches[2]:
            status, _ = self.request(base, '/gateways', 'POST',
                                     {'country': 'US', 'sources': 'socks5', 'count': 1})
        self.assertEqual(status, 201)
        status, body = self.request(base, '/gateways', 'POST',
                                    {'country': 'US', 'sources': 'socks5', 'count': 1})
        self.assertEqual(status, 409)
        self.assertEqual(body['error'], 'gateway_exists')

    def test_create_rejects_invalid_country_sources_and_count(self):
        base = self.start_server()
        for body, error in (({'country': 'USA'}, 'invalid_country'),
                            ({'country': 'US', 'sources': 'tor'}, 'invalid_sources'),
                            ({'country': 'US', 'count': 0}, 'invalid_count'),
                            ({'country': 'US', 'count': 99}, 'invalid_count')):
            status, payload = self.request(base, '/gateways', 'POST', body)
            self.assertEqual((status, payload['error']), (400, error), body)

    def _create_one_socks5(self, base):
        ranked = [(self.exits[0], measurement('8.8.4.4'))]
        with patch('vpngate_bridge.gateway_api.scan_ranked', return_value=[]), \
                patch('vpngate_bridge.gateway_api.scan_socks5', return_value=ranked), \
                patch('vpngate_bridge.pool.probe', return_value=measurement('8.8.4.4')):
            status, body = self.request(base, '/gateways', 'POST',
                                        {'country': 'US', 'sources': 'socks5', 'count': 1})
        self.assertEqual(status, 201)
        return body['exits'][0]

    def test_delete_removes_the_country(self):
        base = self.start_server()
        self._create_one_socks5(base)
        status, body = self.request(base, '/gateways/US', 'DELETE')
        self.assertEqual(status, 200)
        self.assertEqual(body, {'country': 'US', 'removed': ['us-wa-tukwila-01']})
        self.assertEqual(self.pool.routes(), {})
        status, body = self.request(base, '/gateways/US')
        self.assertEqual(status, 404)
        self.assertEqual(body['error'], 'gateway_not_found')
        status, _ = self.request(base, '/gateways/US', 'DELETE')
        self.assertEqual(status, 404)

    def test_swap_keeps_exit_id_and_ports(self):
        base = self.start_server()
        created = self._create_one_socks5(base)
        standby = [(self.exits[2], measurement('1.0.0.2'))]
        with patch('vpngate_bridge.gateway_api.scan_socks5', return_value=standby), \
                patch('vpngate_bridge.pool.probe', return_value=measurement('1.0.0.2')):
            status, body = self.request(
                base, '/gateways/US/exits/us-wa-tukwila-01/swap', 'POST', {})
        self.assertEqual(status, 200)
        self.assertEqual(body['exitId'], 'us-wa-tukwila-01')
        self.assertEqual((body['vlessPort'], body['hy2Port']),
                         (created['vlessPort'], created['hy2Port']))
        self.assertEqual(body['exitIp'], '1.0.0.2')
        self.assertEqual(body['status'], 'active')
        route = self.pool.routes()['us-wa-tukwila-01']
        self.assertEqual(route.socks_host, 'proxy3.example.com')

    def test_swap_returns_409_when_no_standby_qualifies(self):
        base = self.start_server()
        self._create_one_socks5(base)
        with patch('vpngate_bridge.gateway_api.scan_socks5', return_value=[]):
            status, body = self.request(
                base, '/gateways/US/exits/us-wa-tukwila-01/swap', 'POST', {})
        self.assertEqual(status, 409)
        self.assertEqual(body['error'], 'no_standby')
        self.assertEqual(self.pool.routes()['us-wa-tukwila-01'].exit_ip, '8.8.4.4')

    def test_swap_and_enable_on_unknown_exit_return_404(self):
        base = self.start_server()
        status, body = self.request(base, '/gateways/US/exits/nope/swap', 'POST', {})
        self.assertEqual(status, 404)
        self.assertEqual(body['error'], 'exit_not_found')
        status, body = self.request(base, '/gateways/US/exits/nope/enable', 'POST',
                                    {'enable': False})
        self.assertEqual(status, 404)

    def test_disable_then_enable_toggles_the_exit(self):
        base = self.start_server()
        created = self._create_one_socks5(base)
        status, body = self.request(base, '/gateways/US/exits/us-wa-tukwila-01/enable',
                                    'POST', {'enable': False})
        self.assertEqual(status, 200)
        self.assertEqual(body['status'], 'disabled')
        self.assertEqual(self.pool.routes(), {})
        status, body = self.request(base, '/gateways/US')
        self.assertEqual(body['exits'][0]['status'], 'disabled')
        with patch('vpngate_bridge.pool.probe', return_value=measurement('8.8.4.4')):
            status, body = self.request(base, '/gateways/US/exits/us-wa-tukwila-01/enable',
                                        'POST', {'enable': True})
        self.assertEqual(status, 200)
        self.assertEqual(body['status'], 'active')
        self.assertEqual((body['vlessPort'], body['hy2Port']),
                         (created['vlessPort'], created['hy2Port']))
        self.assertIn('us-wa-tukwila-01', self.pool.routes())

    def test_subscription_returns_the_rendered_content(self):
        base = self.start_server()
        status, body = self.request(base, '/subscription')
        self.assertEqual(status, 200)
        self.assertEqual(body, {'subscriptions': {'alice@example.com': 'base64-links'}})
        self.manager.subscription_provider = None
        status, body = self.request(base, '/subscription')
        self.assertEqual(status, 503)
        self.assertEqual(body['error'], 'subscription_unavailable')

    def test_token_file_is_created_0600_and_reused(self):
        path = Path(self.tmp.name) / 'fresh.token'
        first = load_or_create_token(path)
        self.assertTrue(first)
        mode = path.stat().st_mode & 0o777
        self.assertEqual(mode, 0o600)
        self.assertEqual(load_or_create_token(path), first)
        with self.assertRaises(OSError):
            load_or_create_token(path.parent / 'missing-dir' / 'token')


if __name__ == '__main__':
    unittest.main()
