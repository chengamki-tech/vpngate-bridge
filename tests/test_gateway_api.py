import json
import os
import stat
import tempfile
import threading
import time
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
from vpngate_bridge.socks5 import SocksExit, load_exits
from vpngate_bridge.vpngate_list import VPNGateList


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

    def request_job(self, base, path, method='POST', body=None, success_status=201, timeout=10):
        """Follow a slow mutation: POST returns 202 with a job; poll until
        it finishes, then report the outcome as the old synchronous reply
        would have (success_status + result, or the failure status + error)."""
        status, payload = self.request(base, path, method, body)
        self.assertEqual(status, 202, payload)
        job_id = payload['jobId']
        self.assertIn(payload['status'], ('pending', 'running'))
        deadline = time.monotonic() + timeout
        while True:
            status, job = self.request(base, '/jobs/' + job_id)
            self.assertEqual(status, 200, job)
            if job['status'] == 'done':
                return success_status, job['result']
            if job['status'] == 'failed':
                return job.get('statusCode') or 409, {'error': job['error']}
            if time.monotonic() > deadline:
                self.fail('job %s still %s after %ss' % (job_id, job['status'], timeout))
            time.sleep(0.05)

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
            status, body = self.request_job(base, '/gateways', 'POST',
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
            status, body = self.request_job(base, '/gateways', 'POST',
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

    def test_speed_bps_is_serialized_as_a_whole_number(self):
        # Regression: the probe's raw speed is a float (e.g. 2450976.0);
        # the panel decodes speedBps into an int64, so a fractional value
        # broke its sync decode and left the gateway stuck at "creating".
        base = self.start_server()
        ranked = [(self.exits[0], measurement('8.8.4.4', speed=2450976.7))]
        with patch('vpngate_bridge.gateway_api.scan_ranked', return_value=[]), \
                patch('vpngate_bridge.gateway_api.scan_socks5', return_value=ranked), \
                patch('vpngate_bridge.pool.probe', return_value=ranked[0][1]):
            status, body = self.request_job(base, '/gateways', 'POST',
                                            {'country': 'US', 'sources': 'socks5', 'count': 1})
        self.assertEqual(status, 201)
        exit = body['exits'][0]
        self.assertEqual(exit['speedBps'], 2450977)
        self.assertIsInstance(exit['speedBps'], int)

    def test_create_activates_a_vpngate_candidate(self):
        base = self.start_server()
        ranked = [(self.candidates[0], Measurement('US', 'US', '8.8.4.4', False,
                                                   (100.0,) * 3, 1000000, 1))]
        with patch('vpngate_bridge.gateway_api.scan_ranked', return_value=ranked), \
                patch('vpngate_bridge.gateway_api.scan_socks5', return_value=[]), \
                patch('vpngate_bridge.pool.probe', return_value=ranked[0][1]):
            status, body = self.request_job(base, '/gateways', 'POST',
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
            status, body = self.request_job(base, '/gateways', 'POST',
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
            status, body = self.request_job(base, '/gateways', 'POST', {'country': 'US'})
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
        # The POST answers 202 at once; the scan failure surfaces on the job.
        self.assertEqual(result['create'][0], 202)
        job_id = result['create'][1]['jobId']
        deadline = time.monotonic() + 10
        while True:
            status, job = self.request(base, '/jobs/' + job_id)
            self.assertEqual(status, 200, job)
            if job['status'] == 'failed':
                break
            self.assertNotEqual(job['status'], 'done')
            if time.monotonic() > deadline:
                self.fail('job %s still %s after 10s' % (job_id, job['status']))
            time.sleep(0.05)
        self.assertEqual((job['statusCode'], job['error']), (409, 'no_qualified_exit'))

    def test_create_uses_the_real_socks5_scan_path(self):
        base = self.start_server()
        with patch('vpngate_bridge.scanner.probe',
                   side_effect=[measurement('8.8.4.4'), measurement('1.0.0.1'),
                                measurement('1.0.0.2')]), \
                patch('vpngate_bridge.pool.probe',
                      side_effect=[measurement('8.8.4.4'), measurement('1.0.0.1')]):
            status, body = self.request_job(base, '/gateways', 'POST',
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
            status, _ = self.request_job(base, '/gateways', 'POST',
                                         {'country': 'US', 'sources': 'socks5', 'count': 1})
        self.assertEqual(status, 201)
        status, body = self.request(base, '/gateways', 'POST',
                                    {'country': 'US', 'sources': 'socks5', 'count': 1})
        self.assertEqual(status, 409)
        self.assertEqual(body['error'], 'gateway_exists')

    def test_existing_gateway_answers_409_even_when_the_count_exceeds_the_cap(self):
        self.pool.max_exits_per_country = 2
        base = self.start_server()
        ranked = [(self.exits[0], measurement('8.8.4.4'))]
        with patch('vpngate_bridge.gateway_api.scan_ranked', return_value=[]), \
                patch('vpngate_bridge.gateway_api.scan_socks5', return_value=ranked), \
                patch('vpngate_bridge.pool.probe', return_value=measurement('8.8.4.4')):
            status, _ = self.request_job(base, '/gateways', 'POST',
                                         {'country': 'US', 'sources': 'socks5', 'count': 1})
        self.assertEqual(status, 201)
        status, body = self.request(base, '/gateways', 'POST',
                                    {'country': 'US', 'sources': 'socks5', 'count': 5})
        self.assertEqual((status, body['error']), (409, 'gateway_exists'))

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
            status, body = self.request_job(base, '/gateways', 'POST',
                                            {'country': 'US', 'sources': 'socks5', 'count': 1})
        self.assertEqual(status, 201)
        return body['exits'][0]

    def test_exits_report_their_local_relay_for_the_panel_xray(self):
        base = self.start_server()
        self._create_one_socks5(base)
        self.manager.relay_provider = lambda: {'us-wa-tukwila-01': ('172.18.0.1', 31080)}
        status, body = self.request(base, '/gateways/US')
        self.assertEqual(status, 200)
        exit_ = body['exits'][0]
        self.assertEqual((exit_['relayHost'], exit_['relayPort']), ('172.18.0.1', 31080))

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

    def _start_slow_jp_scan(self, base):
        """POST a JP create whose VPNGate scan blocks until released."""
        started, release = threading.Event(), threading.Event()

        def slow_scan(*args, **kwargs):
            started.set()
            release.wait(10)
            return []

        patcher = patch('vpngate_bridge.gateway_api.scan_ranked', side_effect=slow_scan)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(release.set)
        self.candidates = [Candidate('8.8.8.8', 'JP', 1, 1, 'x')]
        self.manager.fetcher = lambda: {'JP': list(self.candidates)}
        status, _ = self.request(base, '/gateways', 'POST',
                                 {'country': 'JP', 'sources': 'vpngate', 'count': 1})
        self.assertEqual(status, 202)
        self.assertTrue(started.wait(5))
        return release

    def test_delete_is_not_blocked_by_another_countrys_scan(self):
        # Regression: a JP create probing for minutes held the lock DELETE needs,
        # so the panel's 10 s request timed out (Client.Timeout ... DELETE /gateways/TW).
        base = self.start_server()
        self._create_one_socks5(base)
        self._start_slow_jp_scan(base)
        started = time.monotonic()
        status, body = self.request(base, '/gateways/US', 'DELETE')
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual((status, body), (200, {'country': 'US', 'removed': ['us-wa-tukwila-01']}))

    def test_swap_is_not_blocked_by_another_countrys_scan(self):
        base = self.start_server()
        self._create_one_socks5(base)
        self._start_slow_jp_scan(base)
        standby = [(self.exits[2], measurement('1.0.0.2'))]
        with patch('vpngate_bridge.gateway_api.scan_socks5', return_value=standby), \
                patch('vpngate_bridge.pool.probe', return_value=measurement('1.0.0.2')):
            status, body = self.request_job(
                base, '/gateways/US/exits/us-wa-tukwila-01/swap', 'POST', {},
                success_status=200, timeout=3)
        self.assertEqual((status, body['exitIp']), (200, '1.0.0.2'))

    def test_delete_cancels_a_running_create_of_that_country(self):
        base = self.start_server()
        started, wound_down = threading.Event(), threading.Event()

        def scan_until_cancelled(*args, stop_event=None, **kwargs):
            started.set()
            self.assertIsNotNone(stop_event)
            stop_event.wait(10)
            wound_down.wait(10)  # a real probe in flight finishes before the scan returns
            return [(self.exits[0], measurement('8.8.4.4'))]

        with patch('vpngate_bridge.gateway_api.scan_socks5', side_effect=scan_until_cancelled), \
                patch('vpngate_bridge.pool.probe', return_value=measurement('8.8.4.4')):
            status, job = self.request(base, '/gateways', 'POST',
                                       {'country': 'US', 'sources': 'socks5', 'count': 1})
            self.assertEqual(status, 202)
            self.assertTrue(started.wait(5))
            status, body = self.request(base, '/gateways/US', 'DELETE')
            self.assertEqual((status, body), (200, {'country': 'US', 'removed': []}))
            # The panel's edit re-creates at once, before the old scan has returned.
            self.assertFalse(self.manager.has_gateway('US'))
            wound_down.set()
            deadline = time.monotonic() + 5
            while self.manager.get_job(job['jobId'])['status'] in ('pending', 'running'):
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.05)
        self.assertEqual(self.manager.get_job(job['jobId'])['error'], 'cancelled')
        self.assertEqual(self.pool.routes(), {})
        self.assertEqual(self.manager.list_gateways(), {'gateways': []})

    def test_create_while_the_same_country_is_creating_returns_409(self):
        base = self.start_server()
        self._start_slow_jp_scan(base)
        status, body = self.request(base, '/gateways', 'POST',
                                    {'country': 'JP', 'sources': 'vpngate', 'count': 1})
        self.assertEqual((status, body['error']), (409, 'gateway_exists'))

    def test_swap_keeps_exit_id_and_ports(self):
        base = self.start_server()
        created = self._create_one_socks5(base)
        standby = [(self.exits[2], measurement('1.0.0.2'))]
        with patch('vpngate_bridge.gateway_api.scan_socks5', return_value=standby), \
                patch('vpngate_bridge.pool.probe', return_value=measurement('1.0.0.2')):
            status, body = self.request_job(
                base, '/gateways/US/exits/us-wa-tukwila-01/swap', 'POST', {},
                success_status=200)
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
            status, body = self.request_job(
                base, '/gateways/US/exits/us-wa-tukwila-01/swap', 'POST', {},
                success_status=200)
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
            status, body = self.request_job(base, '/gateways/US/exits/us-wa-tukwila-01/enable',
                                            'POST', {'enable': True}, success_status=200)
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

    def test_vpngate_servers_reports_realtime_fetcher_results(self):
        self.candidates = [
            Candidate('8.8.8.8', 'JP', 100, 50_000_000, 'proto udp\nremote 8.8.8.8 1645\n',
                      alt_configs=('proto tcp\nremote 8.8.8.8 1442\n',)),
        ]
        self.manager.fetcher = lambda: {'JP': list(self.candidates)}
        base = self.start_server()
        status, body = self.request(base, '/vpngate/servers')
        self.assertEqual(status, 200)
        self.assertEqual(body['totalServers'], 1)
        self.assertEqual(body['totalCountries'], 1)
        self.assertEqual(body['countries']['JP'], [{
            'ip': '8.8.8.8',
            'uptimeMs': 100,
            'speedBps': 50_000_000,
            'protocols': ['udp', 'tcp'],
        }])

    def test_vpngate_servers_reports_how_fresh_the_stored_list_is(self):
        servers = VPNGateList(Path(self.tmp.name) / 'vpngate-list.sqlite3',
                              fetch=lambda: {'JP': list(self.candidates)})
        self.manager.fetcher, self.manager.source_status = servers.get, servers.status
        base = self.start_server()
        status, body = self.request(base, '/vpngate/servers')
        self.assertEqual(status, 200)
        source = body['source']
        self.assertEqual((source['state'], source['servers'], source['countries'], source['consecutiveFailures']),
                         ('ok', 1, 1, 0))

    def test_create_answers_202_and_the_job_reports_completion(self):
        base = self.start_server()
        ranked = [(self.exits[0], measurement('8.8.4.4'))]
        # The job runs in a background thread, so the scan/probe patches
        # must stay active until the job finishes, not just until the
        # POST answers 202.
        with patch('vpngate_bridge.gateway_api.scan_ranked', return_value=[]), \
                patch('vpngate_bridge.gateway_api.scan_socks5', return_value=ranked), \
                patch('vpngate_bridge.pool.probe', return_value=measurement('8.8.4.4')):
            status, body = self.request(base, '/gateways', 'POST',
                                        {'country': 'US', 'sources': 'socks5', 'count': 1})
            self.assertEqual(status, 202)
            self.assertEqual(body['kind'], 'create')
            self.assertEqual(body['country'], 'US')
            self.assertIn(body['status'], ('pending', 'running', 'done'))
            job_id = body['jobId']
            deadline = time.monotonic() + 10
            while True:
                status, job = self.request(base, '/jobs/' + job_id)
                self.assertEqual(status, 200, job)
                if job['status'] == 'done':
                    break
                if job['status'] == 'failed':
                    self.fail('job failed: %s' % job['error'])
                if time.monotonic() > deadline:
                    self.fail('job %s still %s after 10s' % (job_id, job['status']))
                time.sleep(0.05)
        self.assertEqual(job['result']['country'], 'US')
        self.assertEqual(len(job['result']['exits']), 1)
        status, body = self.request(base, '/jobs')
        self.assertEqual(status, 200)
        self.assertEqual([item['jobId'] for item in body['jobs']], [job_id])

    def test_unknown_job_returns_404(self):
        base = self.start_server()
        status, body = self.request(base, '/jobs/' + '0' * 32)
        self.assertEqual(status, 404)
        self.assertEqual(body['error'], 'job_not_found')

    def test_token_file_is_created_0600_and_reused(self):
        path = Path(self.tmp.name) / 'fresh.token'
        first = load_or_create_token(path)
        self.assertTrue(first)
        mode = path.stat().st_mode & 0o777
        self.assertEqual(mode, 0o600)
        self.assertEqual(load_or_create_token(path), first)
        with self.assertRaises(OSError):
            load_or_create_token(path.parent / 'missing-dir' / 'token')


class Socks5PoolApiTests(unittest.TestCase):
    """The panel adds and removes SOCKS5 exits through the API, not by hand-editing the file."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        directory = Path(self.tmp.name)
        self.path = directory / 'socks5-exits.json'
        self.path.write_text('[]')
        os.chmod(self.path, 0o600)
        ports = PortRegistry(directory / 'ports.sqlite', 20000, 20010, set())
        self.pool = GatewayPool(FakeGateways(), ports, None, 8, lambda *_: None,
                                max_exits=10, max_exits_per_country=8)
        self.manager = GatewayManager(
            self.pool, Blacklist(directory / 'blacklist.sqlite'),
            fetcher=lambda: {}, socks5_loader=lambda: load_exits(self.path),
            socks5_path=self.path)
        self.token = load_or_create_token(directory / 'gateway-api.token')
        self.server = None

    start_server = GatewayApiTests.start_server
    request = GatewayApiTests.request

    def test_add_validates_each_line_and_never_returns_credentials(self):
        base = self.start_server()
        status, body = self.request(base, '/socks5-exits', 'POST', {'exits': [
            {'proxyUrl': 'socks5://tok:x@crisp.example.com:7159', 'country': 'us',
             'region': 'ca', 'city': 'San Diego'},
            {'proxyUrl': 'http://tok:x@crisp.example.com:7160', 'country': 'US'},
            {'proxyUrl': 'socks5h://tok2:x@crisp.example.com:7161', 'country': 'JP'},
            {'proxyUrl': 'socks5h://tok:x@crisp.example.com:7159', 'country': 'US'},
            {'proxyUrl': 'socks5h://tok3:x@crisp.example.com:7162', 'country': 'US',
             'region': 'CA', 'city': 'san-diego'},
        ]})
        self.assertEqual(status, 200, body)
        # Any country joins the pool: a JP gateway made in the panel draws from it.
        self.assertEqual(body['added'], ['us-ca-san-diego-01', 'jp-01', 'us-ca-san-diego-02'])
        self.assertEqual(body['rejected'], [
            {'index': 1, 'error': 'invalid_proxy_url'},
            {'index': 3, 'error': 'duplicate_endpoint'}])
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        saved = load_exits(self.path)
        self.assertEqual([(e.exit_id, e.proxy_port, e.region, e.city) for e in saved],
                         [('us-ca-san-diego-01', 7159, 'CA', 'san-diego'),
                          ('jp-01', 7161, '', ''),
                          ('us-ca-san-diego-02', 7162, 'CA', 'san-diego')])
        status, listed = self.request(base, '/socks5-exits')
        self.assertEqual(status, 200)
        self.assertNotIn('tok', json.dumps(listed))
        self.assertEqual(listed['exits'][0], {
            'id': 'us-ca-san-diego-01', 'country': 'US', 'region': 'CA', 'city': 'san-diego',
            'host': 'crisp.example.com', 'port': 7159, 'hintExitIp': '', 'inUse': False})

    def test_delete_refuses_an_exit_serving_a_route_and_removes_an_idle_one(self):
        base = self.start_server()
        self.request(base, '/socks5-exits', 'POST', {'exits': [
            {'proxyUrl': 'socks5h://a:x@proxy.example.com:1080', 'country': 'US'},
            {'proxyUrl': 'socks5h://b:x@proxy.example.com:1081', 'country': 'US'}]})
        busy = load_exits(self.path)[0]
        with patch('vpngate_bridge.pool.probe', return_value=measurement('8.8.4.4')):
            self.pool.replace(busy, [])
        status, body = self.request(base, '/socks5-exits/us-01', 'DELETE')
        self.assertEqual((status, body['error']), (409, 'exit_in_use'))
        status, body = self.request(base, '/socks5-exits/us-02', 'DELETE')
        self.assertEqual((status, body), (200, {'removed': 'us-02'}))
        self.assertEqual([e.exit_id for e in load_exits(self.path)], ['us-01'])
        status, body = self.request(base, '/socks5-exits/us-02', 'DELETE')
        self.assertEqual(status, 404)

    def test_pool_endpoints_answer_503_without_a_socks5_file(self):
        self.manager.socks5_path = None
        base = self.start_server()
        status, body = self.request(base, '/socks5-exits')
        self.assertEqual((status, body['error']), (503, 'socks5_unconfigured'))

    def test_add_and_list_https_proxy_exits(self):
        base = self.start_server()
        status, body = self.request(base, '/socks5-exits', 'POST', {'exits': [
            {'proxyUrl': 'https://tok:secret@proxy.example.com:8443', 'country': 'US',
             'region': 'WA', 'city': 'Seattle'},
        ]})
        self.assertEqual(status, 200, body)
        self.assertEqual(body['added'], ['us-wa-seattle-01'])
        status, listed = self.request(base, '/socks5-exits')
        self.assertEqual(status, 200)
        self.assertNotIn('secret', json.dumps(listed))
        self.assertEqual(listed['exits'][0]['scheme'], 'https')
        self.assertEqual(listed['exits'][0]['port'], 8443)


if __name__ == '__main__':
    unittest.main()
