import json
import os
import socket
import socketserver
import tempfile
import threading
import time
import unittest
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from vpngate_bridge.bridge import build_config, Client
from vpngate_bridge.fetcher import Candidate
from vpngate_bridge.gateway_api import GatewayManager, gateway_api_server, load_or_create_token
from vpngate_bridge.pool import ActiveRoute, GatewayPool
from vpngate_bridge.probe import ExitRejected, ProbeError
from vpngate_bridge.ports import PortRegistry
from vpngate_bridge.router import GatewayRouter
from vpngate_bridge.selection import Blacklist, Measurement
from vpngate_bridge.socks5 import vpngate_slot_country, vpngate_slot_id


def measured(exit_ip, speed=1_000_000):
    return Measurement('JP', 'JP', exit_ip, False, (100.0,) * 3, speed, 1)


class Gateways:
    def __init__(self):
        self.closed = []

    @contextmanager
    def open(self, candidate):
        try:
            yield '172.18.0.%d:1080' % (int(candidate.ip.rsplit('.', 1)[1]) % 200 + 2)
        finally:
            self.closed.append(candidate.ip)


class SlotIdTests(unittest.TestCase):
    def test_first_slot_keeps_the_country_code_and_later_slots_are_slugs(self):
        self.assertEqual([vpngate_slot_id('JP', n) for n in (1, 2, 12)], ['JP', 'jp-vg-02', 'jp-vg-12'])
        self.assertEqual([vpngate_slot_country(i) for i in ('JP', 'jp-vg-02', 'us-wa-tukwila-01', 'jp')],
                         ['JP', 'JP', None, None])


class MultiVpngateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.gateways = Gateways()
        self.published = []
        self.pool = GatewayPool(self.gateways, PortRegistry(root / 'ports.sqlite', 20000, 20100, set()),
                                None, 0, self.published.append, max_exits=0, max_exits_per_country=0)
        self.blacklist = Blacklist(root / 'blacklist.sqlite')
        self.candidates = [Candidate('9.0.0.%d' % n, 'JP', 1, 1, 'x') for n in range(1, 5)]
        self.manager = GatewayManager(self.pool, self.blacklist, fetcher=lambda: {'JP': self.candidates},
                                      state_path=root / 'gateways.json')

    def create(self, count):
        ranked = [(candidate, measured('8.8.%d.4' % n)) for n, candidate in enumerate(self.candidates)]
        probes = [measured('8.8.%d.4' % n) for n in range(len(self.candidates))]
        with patch('vpngate_bridge.gateway_api.scan_ranked', return_value=ranked), \
                patch('vpngate_bridge.pool.probe', side_effect=probes):
            return self.manager.create_gateway('JP', 'vpngate', count)

    def test_one_country_gets_as_many_vpngate_exits_as_requested(self):
        body = self.create(3)
        self.assertEqual([exit['exitId'] for exit in body['exits']], ['JP', 'jp-vg-02', 'jp-vg-03'])
        self.assertEqual(sorted(self.published[-1]), ['JP', 'jp-vg-02', 'jp-vg-03'])
        ports = [(exit['vlessPort'], exit['hy2Port']) for exit in body['exits']]
        self.assertEqual(len(set(ports)), 3)
        self.assertEqual(self.gateways.closed, [])

    def test_swap_keeps_the_slot_id_and_ports(self):
        before = {exit['exitId']: exit for exit in self.create(2)['exits']}
        spare = Candidate('9.0.0.9', 'JP', 1, 1, 'x')
        with patch('vpngate_bridge.gateway_api.scan_ranked', return_value=[(spare, measured('8.8.9.4'))]), \
                patch('vpngate_bridge.pool.probe', return_value=measured('8.8.9.4')):
            swapped = self.manager.swap_exit('JP', 'jp-vg-02')
        self.assertEqual(swapped['exitId'], 'jp-vg-02')
        self.assertEqual((swapped['vlessPort'], swapped['hy2Port']),
                         (before['jp-vg-02']['vlessPort'], before['jp-vg-02']['hy2Port']))
        self.assertEqual(swapped['exitIp'], '8.8.9.4')
        self.assertEqual(self.pool.routes()['JP'].exit_ip, before['JP']['exitIp'])

    def test_intents_are_persisted_for_restart(self):
        self.create(2)
        saved = json.loads((Path(self.tmp.name) / 'gateways.json').read_text())
        self.assertEqual(saved, {'JP': {'sources': ['vpngate'], 'target_count': 2}})
        self.manager.delete_gateway('JP')
        self.assertEqual(json.loads((Path(self.tmp.name) / 'gateways.json').read_text()), {})

    def test_restore_rebuilds_a_persisted_gateway_on_a_fresh_pool_and_manager(self):
        self.create(2)
        intent_path = Path(self.tmp.name) / 'gateways.json'
        intents = GatewayManager.load_intents(intent_path)
        self.assertEqual(intents, {'JP': {'sources': ['vpngate'], 'target_count': 2}})

        fresh_gateways, fresh_published = Gateways(), []
        fresh_pool = GatewayPool(fresh_gateways, PortRegistry(Path(self.tmp.name) / 'ports2.sqlite', 21000, 21100, set()),
                                 None, 0, fresh_published.append, max_exits=0, max_exits_per_country=0)
        fresh_manager = GatewayManager(fresh_pool, self.blacklist, fetcher=lambda: {'JP': self.candidates},
                                       state_path=intent_path)
        ranked = [(candidate, measured('8.8.%d.4' % n)) for n, candidate in enumerate(self.candidates)]
        probes = [measured('8.8.%d.4' % n) for n in range(len(self.candidates))]
        with patch('vpngate_bridge.gateway_api.scan_ranked', return_value=ranked), \
                patch('vpngate_bridge.pool.probe', side_effect=probes):
            fresh_manager.restore(intents)
        self.assertEqual(sorted(fresh_pool.routes()), ['JP', 'jp-vg-02'])
        self.assertEqual(fresh_manager.get_gateway('JP')['targetCount'], 2)

    def test_restore_keeps_the_intent_when_nothing_qualifies_yet(self):
        intent_path = Path(self.tmp.name) / 'gateways.json'
        intent_path.write_text(json.dumps({'JP': {'sources': ['vpngate'], 'target_count': 1}}))
        intents = GatewayManager.load_intents(intent_path)
        with patch('vpngate_bridge.gateway_api.scan_ranked', return_value=[]):
            self.manager.restore(intents)
        self.assertEqual(self.pool.routes(), {})
        self.assertEqual(json.loads(intent_path.read_text()), intents)

    def test_background_restore_does_not_block_and_shutdown_cancels_it(self):
        intent_path = Path(self.tmp.name) / 'gateways.json'
        intent_path.write_text(json.dumps({'JP': {'sources': ['vpngate'], 'target_count': 1}}))
        intents = GatewayManager.load_intents(intent_path)
        scanning, stop = threading.Event(), threading.Event()

        def slow_scan(*args, **kwargs):
            scanning.set()
            kwargs['stop_event'].wait(30)  # every candidate fails slowly
            return []

        with patch('vpngate_bridge.gateway_api.scan_ranked', side_effect=slow_scan):
            thread = self.manager.restore_in_background(intents, stop_event=stop)
            self.assertTrue(scanning.wait(5))
            self.assertTrue(thread.is_alive())  # the caller got control back while JP is still scanning
            self.assertEqual(self.pool.routes(), {})
            self.manager.cancel_pending()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(json.loads(intent_path.read_text()), intents)  # the intent survives for the next start

    def test_a_socks5_connection_failure_does_not_blacklist_its_subnet_but_an_ineligible_exit_does(self):
        exit_ = SimpleNamespace(hint_exit_ip='8.8.4.4', exit_id='us-wa-tukwila-01', country='US')
        for error, expected in ((ProbeError('gateway request failed'), []),
                                (ExitRejected('hosting'), ['8.8.4.0/24'])):
            with self.subTest(error=type(error).__name__):
                blacklist = Blacklist(Path(self.tmp.name) / ('bl-%s.sqlite' % type(error).__name__))
                manager = GatewayManager(self.pool, blacklist, fetcher=lambda: {})
                with patch.object(self.pool, 'replace', side_effect=error):
                    self.assertIsNone(manager._try_activate(exit_, 'socks5', ()))
                self.assertEqual(blacklist.active(time.time()), expected)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(self.server.prefix + self.request.recv(100))


class RouterSlotTests(unittest.TestCase):
    def test_router_and_config_serve_several_slots_of_one_country(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        router = GatewayRouter(os.environ.get('VGB_ROUTER_TEST_HOST', '127.0.0.1'), Path(directory.name) / 'r.json')
        self.addCleanup(router.close)
        routes = {}
        for index, (exit_id, prefix) in enumerate((('JP', b'a'), ('jp-vg-02', b'b'))):
            backend = socketserver.TCPServer(('127.0.0.1', 0), Echo)
            backend.prefix = prefix
            threading.Thread(target=backend.serve_forever, daemon=True).start()
            self.addCleanup(backend.server_close)
            self.addCleanup(backend.shutdown)
            routes[exit_id] = ActiveRoute('JP', '8.8.8.%d' % index, '8.8.4.%d' % index, '127.0.0.1',
                                          backend.server_address[1], 21000 + 2 * index, 21001 + 2 * index,
                                          exit_id=exit_id)
        exits = [country.as_exit() for country in router.publish(routes)]
        self.assertEqual([(e.exit_id, e.country, e.label) for e in exits],
                         [('JP', 'JP', 'JP'), ('jp-vg-02', 'JP', 'JP-VG-02')])
        for exit, prefix in zip(exits, (b'a', b'b')):
            with socket.create_connection((exit.socks_host, exit.socks_port), timeout=2) as connection:
                connection.sendall(b'x')
                self.assertEqual(connection.recv(10), prefix + b'x')
        from dataclasses import replace as with_host
        config = build_config([with_host(exit, socks_host='172.18.0.1') for exit in exits], [Client('alice', 'bf000d23-0752-40b4-affe-68f7707a9661', 'p' * 16)],
                              '/c.pem', '/k.pem')
        self.assertEqual(sorted(row['tag'] for row in config['inbounds']),
                         ['hy2-JP', 'hy2-jp-vg-02', 'vless-JP', 'vless-jp-vg-02'])


if __name__ == '__main__':
    unittest.main()
