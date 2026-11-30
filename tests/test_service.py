import base64
import fcntl
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.request
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from vpngate_bridge.bridge import Client, Country, build_config
from vpngate_bridge.fetcher import Candidate
from vpngate_bridge.coordinator import AccessRevoked
from vpngate_bridge.meter import MeterError
from vpngate_bridge.panel import PanelClient, PanelError
from vpngate_bridge.selection import Measurement
from vpngate_bridge.probe import ProbeError
from vpngate_bridge.service import parser, serve
from vpngate_bridge.socks5 import SocksExit


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.state = self.root / 'state'
        for name in ('cert.pem', 'key.pem'):
            (self.root / name).write_text('fixture')
        self.args = parser().parse_args(['--state-dir', str(self.state), '--network', 'vgb-private',
                                        '--hostname', 'bridge.test', '--certificate', str(self.root / 'cert.pem'),
                                        '--key', str(self.root / 'key.pem'), '--subscription-port', '0'])
        self.client = PanelClient('alice', 'bf000d23-0752-40b4-affe-68f7707a9661', 'sub', True, 0, 1000000, 0)
        self.candidate = Candidate('8.8.8.8', 'JP', 100, 100, 'fixture')
        self.measurement = Measurement('JP', 'JP', '8.8.4.4', False, (100,)*3, 100, 100)
        self.stack = ExitStack()
        self.stack.enter_context(patch('vpngate_bridge.service.sys.platform', 'linux'))
        self.stack.enter_context(patch.dict(os.environ, {'PANEL_URL': 'http://127.0.0.1:2053/',
                                                       'PANEL_USERNAME': 'fixture', 'PANEL_PASSWORD': 'secret',
                                                       'DOCKER_HOST': 'unix:///var/run/docker.sock'}))
        self.stack.enter_context(patch('vpngate_bridge.service._docker', side_effect=lambda operation, *args:
                                      'unix:///var/run/docker.sock' if operation == 'context' else '172.18.0.1'))
        self.stack.enter_context(patch('vpngate_bridge.service.Panel'))
        self.gateway = self.stack.enter_context(patch('vpngate_bridge.service.DockerGateway')).return_value
        self.gateway.open.side_effect = self.gateway_context
        self.router = self.stack.enter_context(patch('vpngate_bridge.service.GatewayRouter')).return_value
        self.router.countries.return_value = [Country('JP', '172.18.0.1', 31080, 20000, 20001)]
        self.fetch = self.stack.enter_context(patch('vpngate_bridge.service.fetch', return_value={'JP': [self.candidate]}))
        self.scan = self.stack.enter_context(patch('vpngate_bridge.service.scan_ranked', return_value=[(self.candidate, self.measurement)]))
        self.stack.enter_context(patch('vpngate_bridge.pool.probe', return_value=self.measurement))
        self.runtime = self.stack.enter_context(patch('vpngate_bridge.service.open_bridge', side_effect=self.bridge_context))
        self.healer_cls = self.stack.enter_context(patch('vpngate_bridge.service.Healer'))
        self.healer = self.healer_cls.return_value
        self.healer.run.side_effect = lambda stop: stop.wait()
        self.controller = Mock()
        self.controller.tick.return_value = [self.client]
        self.active, self.stopped, self.sources = False, False, []
        self.generation, self.generation_clients = 0, []

    def tearDown(self):
        self.stack.close()
        self.directory.cleanup()

    @contextmanager
    def gateway_context(self, candidate):
        yield '172.18.0.2:1080'

    @contextmanager
    def bridge_context(self, panel, ledger, source, countries, secret, *args, **kwargs):
        self.sources.append((source, secret))
        self.generation += 1
        self.active = True
        clients = self.generation_clients[self.generation - 1] if self.generation_clients else [self.client]
        config = build_config(countries, [Client(client.email, client.uuid, 'long-private-password-' + client.email)
                                          for client in clients],
                              '/cert.pem', '/key.pem')
        try:
            yield SimpleNamespace(config=config, coordinator=self.controller)
        finally:
            self.active, self.stopped = False, True

    def test_serves_authenticated_subscription_and_cleans_workers_and_resources_on_stop(self):
        owner = threading.current_thread()
        for _ in range(2):
            stop = threading.Event()
            content = []
            def tick():
                access = self.state / 'access.json'
                if threading.current_thread() is owner and access.exists():
                    state = json.loads(access.read_text())
                    url = 'http://' + state['listen'] + state['subscriptions']['alice']
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    with opener.open(url, timeout=3) as response:
                        content.append(base64.b64decode(response.read()).decode())
                    stop.set()
                return [self.client]
            self.controller.tick.side_effect = tick
            serve(self.args, stop)
            self.assertIn('vless://', content[0])
            self.assertIn('hysteria2://', content[0])
            self.assertTrue(self.stopped)
            self.assertFalse((self.state / 'access.json').exists())
        self.assertEqual(self.sources[0], self.sources[1], 'source identity and signing key must survive restarts')
        self.assertEqual((self.state / 'subscription.key').stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)
        self.router.publish.assert_any_call({})
        self.assertEqual(self.router.close.call_count, 2)

    def test_no_qualified_country_and_accounting_failure_never_leave_ready_access(self):
        self.scan.return_value = []
        with self.assertRaisesRegex(RuntimeError, 'no qualified'):
            serve(self.args, threading.Event())
        self.runtime.assert_not_called()
        self.gateway.cleanup_orphans.assert_called()
        self.scan.return_value = [(self.candidate, self.measurement)]
        self.controller.tick.side_effect = MeterError('uncertain ledger')
        with self.assertRaises(MeterError):
            serve(self.args, threading.Event())
        self.assertFalse((self.state / 'access.json').exists())
        self.assertTrue(self.stopped)
        self.controller.revoke.assert_called()
        self.router.publish.assert_any_call({})
        self.router.close.assert_called_once()

    def test_reconciles_added_or_expired_clients_by_finalizing_and_reopening_a_generation(self):
        added = PanelClient('bob', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'bob-sub', True, 0, 1000000, 0)
        self.generation_clients = [[self.client], [self.client, added]]
        calls = []
        def tick():
            calls.append(self.generation)
            if len(calls) == 1:
                return [self.client]
            if len(calls) == 2:
                raise AccessRevoked('panel roster changed')
            if len(calls) == 3:
                return [self.client, added]
            self.stop.set()
            return [self.client, added]
        self.controller.tick.side_effect = tick
        self.stop = threading.Event()
        serve(self.args, self.stop)
        self.assertEqual(self.generation, 2)
        self.assertEqual(self.runtime.call_count, 2)
        self.assertEqual(self.sources[0], self.sources[1])
        self.assertFalse((self.state / 'access.json').exists())

    def test_pool_change_rebuilds_sing_box_only_when_the_exit_set_changes(self):
        stop = threading.Event()
        grown = Country('JP', '172.18.0.1', 31080, 20000, 20001), Country('us-tx-houston-01', '172.18.0.1', 32000, 20002, 20003, 'US', tcp_only=True)
        failures = []

        def drive():
            try:
                self.wait_for(lambda: self.healer_cls.call_args is not None)
                pool = self.healer_cls.call_args.args[0]
                self.wait_for(lambda: self.runtime.call_count == 1 and (self.state / 'access.json').exists())
                pool.on_change()  # a swap: the exit set sing-box serves is identical
                time.sleep(1.5)
                if self.runtime.call_count != 1:
                    failures.append('a swap that leaves the exit set unchanged rebuilt sing-box')
                self.router.countries.return_value = list(grown)
                pool.on_change()  # an exit was added: sing-box must be rebuilt
                self.wait_for(lambda: self.runtime.call_count == 2)
            except Exception as exc:
                failures.append(repr(exc))
            finally:
                stop.set()

        threading.Thread(target=drive, daemon=True).start()
        serve(self.args, stop)
        self.assertEqual(failures, [])
        self.assertEqual(self.runtime.call_count, 2)

    @staticmethod
    def wait_for(condition, timeout=10):
        deadline = time.monotonic() + timeout
        while not condition():
            if time.monotonic() > deadline:
                raise AssertionError('condition not reached in %ss' % timeout)
            time.sleep(0.05)

    def fake_router_follows_publish(self):
        """Like the real router: whatever the pool publishes is what countries() serves."""
        served = {}

        def publish(routes):
            served.clear()
            served.update(routes)
            return countries()

        def countries():
            return [Country('JP', '172.18.0.1', 31080, 20000, 20001)] + [
                Country(code, '172.18.0.1', 32000 + index, route.vless_port, route.hy2_port, route.country,
                        tcp_only=route.kind == 'socks5')
                for index, (code, route) in enumerate(sorted(served.items()), 1) if route.kind == 'socks5']

        self.router.publish.side_effect = publish
        self.router.countries.side_effect = countries
        return served

    def test_socks5_exits_activate_alongside_vpngate_with_location_labels(self):
        config_path = self.root / 'socks5-exits.json'
        config_path.write_text(json.dumps([{'id': 'us-wa-tukwila-01', 'country': 'US', 'region': 'Washington',
                                            'city': 'Tukwila',
                                            'proxy_url': 'socks5h://user:pass@proxy.example.com:1080',
                                            'hint_exit_ip': '1.0.0.1'}]))
        os.chmod(config_path, 0o600)
        self.args = parser().parse_args(['--state-dir', str(self.state), '--network', 'vgb-private',
                                        '--hostname', 'bridge.test', '--certificate', str(self.root / 'cert.pem'),
                                        '--key', str(self.root / 'key.pem'), '--subscription-port', '0',
                                        '--socks5-exits', str(config_path)])
        self.fake_router_follows_publish()
        us_measurement = Measurement('US', 'US', '1.0.0.1', False, (100,)*3, 100, 0)
        socks_exit = SocksExit('us-wa-tukwila-01', 'US', 'Washington', 'Tukwila', 'proxy.example.com', 1080,
                               'user', 'pass', '1.0.0.1')
        stop = threading.Event()
        content = []
        owner = threading.current_thread()
        def tick():
            access = self.state / 'access.json'
            if threading.current_thread() is owner and access.exists():
                state = json.loads(access.read_text())
                url = 'http://' + state['listen'] + state['subscriptions']['alice']
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(url, timeout=3) as response:
                    content.append(base64.b64decode(response.read()).decode())
                stop.set()
            return [self.client]
        self.controller.tick.side_effect = tick
        with patch('vpngate_bridge.service.scan_socks5', return_value=[(socks_exit, us_measurement)]), \
                patch('vpngate_bridge.pool.probe', side_effect=[self.measurement, us_measurement]):
            serve(self.args, stop)
        self.assertIn('US-WA-Tukwila-01-VLESS', content[0])
        self.assertIn('US-WA-Tukwila-01-Hysteria2', content[0])
        self.assertIn('#JP-VLESS', content[0])
        loader = self.healer_cls.call_args.kwargs['socks5_loader']
        self.assertEqual([exit.exit_id for exit in loader()], ['us-wa-tukwila-01'])

    def test_a_saved_gateway_does_not_drop_the_flag_configured_socks5_countries(self):
        # Regression: one saved gateway made startup skip the --socks5-exits scan,
        # so a restart dropped every flag-configured country.
        config_path = self.root / 'socks5-exits.json'
        config_path.write_text(json.dumps([{'id': 'us-wa-tukwila-01', 'country': 'US', 'region': 'WA',
                                            'city': 'tukwila',
                                            'proxy_url': 'socks5h://user:pass@proxy.example.com:1080',
                                            'hint_exit_ip': '1.0.0.1'}]))
        os.chmod(config_path, 0o600)
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        (self.state / 'gateways.json').write_text(json.dumps(
            {'JP': {'sources': ['vpngate'], 'target_count': 1}}))
        self.args = parser().parse_args(['--state-dir', str(self.state), '--network', 'vgb-private',
                                        '--hostname', 'bridge.test', '--certificate', str(self.root / 'cert.pem'),
                                        '--key', str(self.root / 'key.pem'), '--subscription-port', '0',
                                        '--countries', 'US', '--socks5-exits', str(config_path)])
        self.fake_router_follows_publish()
        us_measurement = Measurement('US', 'US', '1.0.0.1', False, (100,)*3, 100, 0)
        socks_exit = SocksExit('us-wa-tukwila-01', 'US', 'WA', 'tukwila', 'proxy.example.com', 1080,
                               'user', 'pass', '1.0.0.1')
        stop = threading.Event()
        content = []
        owner = threading.current_thread()
        def tick():
            access = self.state / 'access.json'
            if threading.current_thread() is owner and access.exists():
                state = json.loads(access.read_text())
                url = 'http://' + state['listen'] + state['subscriptions']['alice']
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(url, timeout=3) as response:
                    content.append(base64.b64decode(response.read()).decode())
                stop.set()
            return [self.client]
        self.controller.tick.side_effect = tick
        with patch('vpngate_bridge.service.scan_socks5', return_value=[(socks_exit, us_measurement)]), \
                patch('vpngate_bridge.gateway_api.scan_ranked', return_value=[]), \
                patch('vpngate_bridge.pool.probe', return_value=us_measurement):
            serve(self.args, stop)
        self.assertIn('US-WA-Tukwila-01-VLESS', content[0])

    def test_a_saved_gateway_that_cannot_qualify_does_not_hold_back_the_other_exits(self):
        # Regression: restoring a saved gateway ran before the service came up, so a
        # country whose candidates all fail slowly kept every other exit offline.
        config_path = self.root / 'socks5-exits.json'
        config_path.write_text(json.dumps([{'id': 'us-wa-tukwila-01', 'country': 'US', 'region': 'WA',
                                            'city': 'tukwila',
                                            'proxy_url': 'socks5h://user:pass@proxy.example.com:1080',
                                            'hint_exit_ip': '1.0.0.1'}]))
        os.chmod(config_path, 0o600)
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        (self.state / 'gateways.json').write_text(json.dumps(
            {'JP': {'sources': ['vpngate'], 'target_count': 1}}))
        self.args = parser().parse_args(['--state-dir', str(self.state), '--network', 'vgb-private',
                                        '--hostname', 'bridge.test', '--certificate', str(self.root / 'cert.pem'),
                                        '--key', str(self.root / 'key.pem'), '--subscription-port', '0',
                                        '--countries', 'US', '--socks5-exits', str(config_path)])
        self.fake_router_follows_publish()
        us_measurement = Measurement('US', 'US', '1.0.0.1', False, (100,)*3, 100, 0)
        socks_exit = SocksExit('us-wa-tukwila-01', 'US', 'WA', 'tukwila', 'proxy.example.com', 1080,
                               'user', 'pass', '1.0.0.1')
        stop, jp_scanning, served = threading.Event(), threading.Event(), []
        owner = threading.current_thread()

        def jp_scan(*args, **kwargs):
            jp_scanning.set()
            kwargs['stop_event'].wait(60)  # every JP candidate fails slowly
            return []

        def tick():
            access = self.state / 'access.json'
            if threading.current_thread() is owner and access.exists():
                served.append(jp_scanning.is_set())
                stop.set()
            return [self.client]
        self.controller.tick.side_effect = tick
        started = time.monotonic()
        with patch('vpngate_bridge.service.scan_socks5', return_value=[(socks_exit, us_measurement)]), \
                patch('vpngate_bridge.gateway_api.scan_ranked', side_effect=jp_scan), \
                patch('vpngate_bridge.pool.probe', return_value=us_measurement):
            serve(self.args, stop)
        self.assertEqual(served, [True])  # the US exit was served while JP was still scanning
        self.assertLess(time.monotonic() - started, 30)  # and shutdown cancelled the JP scan
        self.assertEqual(json.loads((self.state / 'gateways.json').read_text()),
                         {'JP': {'sources': ['vpngate'], 'target_count': 1}})

    def test_countries_flag_limits_startup_but_the_pool_keeps_every_country(self):
        # --countries picks what starts automatically; a JP gateway created later in
        # the panel (and the healer) must still find JP exits in the pool.
        config_path = self.root / 'socks5-exits.json'
        config_path.write_text(json.dumps([
            {'id': 'us-wa-tukwila-01', 'country': 'US', 'proxy_url': 'socks5h://a:x@proxy.example.com:1080',
             'hint_exit_ip': '1.0.0.1'},
            {'id': 'jp-01', 'country': 'JP', 'proxy_url': 'socks5h://b:x@proxy.example.com:1081'}]))
        os.chmod(config_path, 0o600)
        self.args = parser().parse_args(['--state-dir', str(self.state), '--network', 'vgb-private',
                                        '--hostname', 'bridge.test', '--certificate', str(self.root / 'cert.pem'),
                                        '--key', str(self.root / 'key.pem'), '--subscription-port', '0',
                                        '--countries', 'US', '--socks5-exits', str(config_path)])
        self.fake_router_follows_publish()
        us_measurement = Measurement('US', 'US', '1.0.0.1', False, (100,)*3, 100, 0)
        scanned = []

        def scan_socks5(exits, *args, **kwargs):
            scanned.append([exit.exit_id for exit in exits])
            return [(exit, us_measurement) for exit in exits if exit.country == 'US']

        stop = threading.Event()
        self.controller.tick.side_effect = lambda: (stop.set() if (self.state / 'access.json').exists() else None) or [self.client]
        with patch('vpngate_bridge.service.scan_socks5', side_effect=scan_socks5), \
                patch('vpngate_bridge.pool.probe', side_effect=[self.measurement, us_measurement]):
            serve(self.args, stop)
        self.assertEqual(scanned, [['us-wa-tukwila-01']])
        loader = self.healer_cls.call_args.kwargs['socks5_loader']
        self.assertEqual(sorted(exit.exit_id for exit in loader()), ['jp-01', 'us-wa-tukwila-01'])

    def test_startup_healer_and_api_share_one_stored_vpngate_list(self):
        # Each healer replacement and gateway job used to download the whole list again.
        stop = threading.Event()
        self.controller.tick.side_effect = lambda: (stop.set() if (self.state / 'access.json').exists() else None) or [self.client]
        serve(self.args, stop)
        self.assertEqual(self.fetch.call_count, 1)
        healer_source = self.healer_cls.call_args.kwargs['fetcher']
        self.assertEqual(healer_source(), {'JP': [self.candidate]})
        self.assertEqual(self.fetch.call_count, 1)
        self.assertTrue((self.state / 'vpngate-list.sqlite3').exists())

    def test_negative_exit_limits_are_rejected_before_startup(self):
        for flag in ('--max-exits', '--max-exits-per-country', '--max-countries'):
            args = parser().parse_args(['--state-dir', str(self.state), '--network', 'vgb-private',
                                        '--hostname', 'bridge.test', '--certificate', str(self.root / 'cert.pem'),
                                        '--key', str(self.root / 'key.pem'), flag, '-1'])
            with self.subTest(flag=flag), self.assertRaisesRegex(ValueError, 'exit limits'):
                serve(args, threading.Event())

    def test_zero_exit_limits_mean_unlimited(self):
        args = parser().parse_args(['--state-dir', str(self.state), '--network', 'vgb-private',
                                    '--hostname', 'bridge.test', '--certificate', str(self.root / 'cert.pem'),
                                    '--key', str(self.root / 'key.pem'), '--subscription-port', '0',
                                    '--max-exits', '0', '--max-exits-per-country', '0', '--max-countries', '0'])
        stop = threading.Event()
        def tick():
            if (self.state / 'access.json').exists():
                stop.set()
            return [self.client]
        self.controller.tick.side_effect = tick
        serve(args, stop)
        self.assertTrue(self.stopped)

    def test_countries_filter_limits_scan_to_requested_countries(self):
        self.args = parser().parse_args(['--state-dir', str(self.state), '--network', 'vgb-private',
                                        '--hostname', 'bridge.test', '--certificate', str(self.root / 'cert.pem'),
                                        '--key', str(self.root / 'key.pem'), '--subscription-port', '0',
                                        '--countries', 'US'])
        self.scan.return_value = []
        with self.assertRaisesRegex(RuntimeError, 'no qualified'):
            serve(self.args, threading.Event())
        self.scan.assert_called_once()
        self.assertEqual(self.scan.call_args.args[0], {})

    def test_state_lock_prevents_concurrent_service_and_canceled_activation_never_launches(self):
        self.state.mkdir(mode=0o700)
        with (self.state / 'scan.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(RuntimeError, 'another scan or service'):
                serve(self.args, threading.Event())
        self.assertFalse((self.state / 'subscription.key').exists())
        stop = threading.Event()
        def probe(*args):
            stop.set()
            return self.measurement
        with patch('vpngate_bridge.pool.probe', side_effect=probe):
            serve(self.args, stop)
        self.runtime.assert_not_called()
        self.router.publish.assert_any_call({})
        self.router.close.assert_called_once()

        stop = threading.Event()
        good = replace(self.candidate, ip='1.1.1.1')
        self.scan.return_value = [(self.candidate, self.measurement),
                                  (replace(self.candidate, ip='8.8.8.9'), self.measurement),
                                  (good, replace(self.measurement, exit_ip='1.0.0.1'))]
        def finish():
            if (self.state / 'access.json').exists():
                stop.set()
            return [self.client]
        self.controller.tick.side_effect = finish
        with patch('vpngate_bridge.pool.probe', side_effect=[ProbeError('stale winner'),
                                                            replace(self.measurement, exit_ip='1.0.0.1')]) as probe:
            serve(self.args, stop)
            self.assertEqual(probe.call_count, 2, 'blacklisted neighbors must not be probed again')
        self.runtime.assert_called_once()
        self.assertEqual(self.router.close.call_count, 2)

    def test_recovers_from_brief_panel_restart_without_dropping_gateways(self):
        stop = threading.Event()
        calls = []

        def tick():
            calls.append(self.generation)
            if len(calls) == 1:
                return [self.client]
            if len(calls) == 2:
                raise PanelError('panel network error')
            if len(calls) == 3:
                stop.set()
            return [self.client]

        self.controller.tick.side_effect = tick
        with patch('vpngate_bridge.service._login') as relogin:
            serve(self.args, stop)
        self.assertEqual(self.generation, 2)
        self.assertGreaterEqual(relogin.call_count, 2)
        self.gateway.open.assert_called_once()
