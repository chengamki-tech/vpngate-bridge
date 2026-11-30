import unittest
import tempfile
import threading
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from vpngate_bridge.fetcher import Candidate
from vpngate_bridge.probe import ClassificationError, ExitRejected, ProbeError
from vpngate_bridge.scanner import filter_countries, prescreen_tcp, scan, scan_ranked, scan_socks5
from vpngate_bridge.selection import Blacklist, Measurement
from vpngate_bridge.socks5 import SocksExit


def socks_exit(exit_id='us-wa-tukwila-01', host='proxy.example.com', hint='8.8.4.4'):
    return SocksExit(exit_id, 'US', 'Washington', 'Tukwila', host, 1080, 'user', 'pass', hint)


class Gateway:
    def __init__(self): self.closed = []
    @contextmanager
    def open(self, candidate):
        try: yield candidate.ip + ':1080'
        finally: self.closed.append(candidate.ip)


class ScannerTests(unittest.TestCase):
    def test_probes_candidates_selects_best_unique_exits_and_limits_countries(self):
        gateway = Gateway()
        candidates = [Candidate('8.8.8.8', 'JP', 100, 1, 'x'), Candidate('1.1.1.1', 'JP', 100, 1, 'x'), Candidate('9.9.9.9', 'US', 100, 1, 'x')]
        results = [Measurement('JP', 'JP', '8.8.4.4', False, (100,)*3, 100_000_000, 100), Measurement('JP', 'JP', '1.0.0.1', False, (900,)*3, 1, 100), Measurement('US', 'US', '8.8.4.4', False, (200,)*3, 100_000_000, 100)]
        with patch('vpngate_bridge.scanner.probe', side_effect=results):
            selected = scan({'JP': candidates[:2], 'US': candidates[2:]}, gateway, 'key', (), 2)
        self.assertEqual(selected['JP'][0], candidates[0])
        self.assertNotIn('US', selected)
        self.assertEqual(len(gateway.closed), 3)
        with patch('vpngate_bridge.scanner.probe', side_effect=results):
            ranked = scan_ranked({'JP': candidates[:2], 'US': candidates[2:]}, Gateway(), 'key', ())
        self.assertEqual([candidate.ip for candidate, _ in ranked], ['8.8.8.8', '9.9.9.9', '1.1.1.1'])

    def test_filter_countries_keeps_only_requested_groups(self):
        grouped = {'JP': [Candidate('8.8.8.8', 'JP', 100, 1, 'x')],
                   'US': [Candidate('9.9.9.9', 'US', 100, 1, 'x')]}
        self.assertEqual(filter_countries(grouped, ('us',)), {'US': grouped['US']})
        self.assertEqual(filter_countries(grouped, ()), grouped)
        self.assertEqual(filter_countries(grouped, ('US', 'JP')), grouped)
        with self.assertRaises(ValueError):
            filter_countries(grouped, ('USA',))
        with self.assertRaises(ValueError):
            filter_countries(grouped, ('',))

    def test_failure_is_not_advertised_and_gateway_is_closed(self):
        gateway = Gateway()
        candidate = Candidate('8.8.8.8', 'JP', 1, 1, 'x')
        with patch('vpngate_bridge.scanner.probe', side_effect=ProbeError('failed')):
            self.assertEqual(scan({'JP': [candidate]}, gateway, 'key', (), 1), {})
        self.assertEqual(gateway.closed, ['8.8.8.8'])
        with self.assertRaises(ValueError): scan({}, gateway, 'key', (), 0)
        stop = threading.Event()
        def finishing_probe(*args):
            stop.set()
            return Measurement('JP', 'JP', '1.1.1.1', False, (100,)*3, 100, 1)
        with patch('vpngate_bridge.scanner.probe', side_effect=finishing_probe):
            self.assertEqual(scan({'JP': [candidate]}, Gateway(), None, (), 1, stop_event=stop), {})

    def test_failed_subnet_skips_other_ports_and_survives_next_scan_until_expiry(self):
        with tempfile.TemporaryDirectory() as directory:
            blacklist = Blacklist(Path(directory) / 'blacklist.sqlite')
            candidates = [Candidate('8.8.8.8', 'JP', 1, 1, 'port-one'),
                          Candidate('8.8.8.9', 'JP', 1, 1, 'port-two')]
            with patch('vpngate_bridge.scanner.probe', side_effect=ProbeError('unreachable')) as probe:
                scan({'JP': candidates}, Gateway(), None, (), 1, blacklist=blacklist, now=100)
                self.assertEqual(probe.call_count, 1)
                scan({'JP': candidates}, Gateway(), None, (), 1, blacklist=blacklist, now=101)
                self.assertEqual(probe.call_count, 1)
                scan({'JP': candidates}, Gateway(), None, (), 1, blacklist=blacklist, now=86501)
                self.assertEqual(probe.call_count, 2)
            self.assertEqual(blacklist.active(86501), ['8.8.8.0/24'])

    def test_bad_later_measurement_removes_an_earlier_winner_from_same_subnet(self):
        candidates = [Candidate('8.8.8.8', 'JP', 1, 1, 'x'), Candidate('8.8.8.9', 'JP', 1, 1, 'y')]
        result = Measurement('JP', 'JP', '1.1.1.1', False, (100,)*3, 100, 1)
        with patch('vpngate_bridge.scanner.probe', side_effect=[result, replace(result, hosting=True)]):
            self.assertEqual(scan({'JP': candidates}, Gateway(), None, (), 1), {})

    def test_socks5_exits_probe_with_zero_uptime_and_auth(self):
        exits = [socks_exit(), socks_exit('us-or-portland-01', 'proxy2.example.com', '1.0.0.1')]
        results = [Measurement('US', 'US', '8.8.4.4', False, (900,)*3, 1, 0),
                   Measurement('US', 'US', '1.0.0.1', False, (100,)*3, 100_000_000, 0)]
        with patch('vpngate_bridge.scanner.probe', side_effect=results) as probe:
            ranked = scan_socks5(exits, 'key', ())
        self.assertEqual([exit.exit_id for exit, _ in ranked], ['us-or-portland-01', 'us-wa-tukwila-01'])
        for call, exit in zip(probe.call_args_list, exits):
            self.assertEqual(call.args, (exit.country, 0, f'{exit.proxy_host}:1080', 'key'))
            self.assertEqual(call.kwargs, {'proxy_auth': ('user', 'pass')})
        self.assertEqual([result.uptime_ms for _, result in ranked], [0, 0])

    def test_socks5_hint_subnet_blocks_and_excludes(self):
        with tempfile.TemporaryDirectory() as directory:
            blacklist = Blacklist(Path(directory) / 'blacklist.sqlite')
            exits = [socks_exit(), socks_exit('us-wa-tukwila-02', 'proxy2.example.com', '8.8.4.9')]
            # An unreachable proxy is retried next scan: no /24 is blacklisted and the
            # exit's neighbours are still probed.
            with patch('vpngate_bridge.scanner.probe', side_effect=ProbeError('unreachable')) as probe:
                self.assertEqual(scan_socks5(exits, None, (), blacklist=blacklist, now=100), [])
                self.assertEqual(probe.call_count, 2)
                self.assertEqual(blacklist.active(100), [])
            # An ineligible exit condemns its /24, so the neighbour is skipped unprobed.
            with patch('vpngate_bridge.scanner.probe', side_effect=ExitRejected('hosting')) as probe:
                self.assertEqual(scan_socks5(exits, None, (), blacklist=blacklist, now=100), [])
                self.assertEqual(probe.call_count, 1)
                self.assertEqual(blacklist.active(100), ['8.8.4.0/24'])
            with patch('vpngate_bridge.scanner.probe', side_effect=ClassificationError('rate limited')):
                self.assertEqual(scan_socks5([socks_exit('us-ca-sf-01', 'proxy3.example.com', '9.9.9.9')],
                                             None, (), blacklist=blacklist, now=100), [])
            self.assertEqual(blacklist.active(100), ['8.8.4.0/24'])
            result = Measurement('US', 'US', '1.0.0.1', False, (100,)*3, 100, 0)
            with patch('vpngate_bridge.scanner.probe', return_value=result):
                self.assertEqual(scan_socks5([socks_exit(hint='1.0.0.1')], None, (), exclude_exits=('1.0.0.1',)), [])
                ranked = scan_socks5([socks_exit(hint='1.0.0.1')], None, ('1.0.0.0/24',))
                self.assertEqual(ranked, [])
        from vpngate_bridge.docker_gateway import GatewayError
        with tempfile.TemporaryDirectory() as directory:
            blacklist = Blacklist(Path(directory) / 'blacklist.sqlite')
            candidate = Candidate('8.8.8.8', 'JP', 1, 1, 'x')
            with patch('vpngate_bridge.scanner.probe', side_effect=ClassificationError('rate limited')):
                self.assertEqual(scan({'JP': [candidate]}, Gateway(), None, (), 1, blacklist=blacklist, now=100), {})
            with patch('vpngate_bridge.scanner.probe', side_effect=GatewayError('docker failed')):
                with self.assertRaises(GatewayError):
                    scan({'JP': [candidate]}, Gateway(), None, (), 1, blacklist=blacklist, now=100)
            stop = threading.Event()
            def canceled_probe(*args):
                stop.set()
                raise ProbeError('process stopped')
            with patch('vpngate_bridge.scanner.probe', side_effect=canceled_probe):
                self.assertEqual(scan({'JP': [candidate]}, Gateway(), None, (), 1,
                                      blacklist=blacklist, now=100, stop_event=stop), {})
            self.assertEqual(blacklist.active(100), [])

    def test_prescreen_tcp_drops_unreachable_tcp_and_promotes_working_alt(self):
        dead_tcp = Candidate('8.8.8.8', 'JP', 100, 1, 'proto tcp\nremote 8.8.8.8 1442\n')
        dead_tcp_with_udp = Candidate(
            '1.1.1.1', 'JP', 100, 1,
            'proto tcp\nremote 1.1.1.1 1442\n',
            alt_configs=('proto udp\nremote 1.1.1.1 1645\n',),
        )
        live_tcp = Candidate('9.9.9.9', 'JP', 100, 1, 'proto tcp\nremote 9.9.9.9 443\n')
        udp_only = Candidate('4.2.2.1', 'JP', 100, 1, 'proto udp\nremote 4.2.2.1 1195\n')

        def fake_connect(host, port, timeout):
            if (host, port) == ('9.9.9.9', 443):
                return True
            raise OSError('connection refused')

        kept = prescreen_tcp(
            [dead_tcp, dead_tcp_with_udp, live_tcp, udp_only],
            connector=fake_connect,
        )
        self.assertEqual([c.ip for c in kept], ['9.9.9.9', '1.1.1.1', '4.2.2.1'])
        self.assertIn('proto udp', kept[1].config)
        self.assertEqual(kept[1].alt_configs, ())

    def test_scan_ranked_falls_back_to_alt_protocol_before_blacklisting(self):
        with tempfile.TemporaryDirectory() as directory:
            blacklist = Blacklist(Path(directory) / 'blacklist.sqlite')
            cand = Candidate(
                '8.8.8.8', 'JP', 100, 1,
                'proto udp\nremote 8.8.8.8 1645\n',
                alt_configs=('proto tcp\nremote 8.8.8.8 1442\n',),
            )
            win = Measurement('JP', 'JP', '8.8.4.4', False, (100,) * 3, 100_000_000, 100)
            with patch('vpngate_bridge.scanner.probe', side_effect=[ProbeError('udp blocked'), win]):
                ranked = scan_ranked({'JP': [cand]}, Gateway(), 'key', (),
                                     blacklist=blacklist, now=100, prescreen=False)
            self.assertEqual(len(ranked), 1)
            self.assertIn('proto tcp', ranked[0][0].config)
            self.assertEqual(ranked[0][0].alt_configs, ())
            self.assertEqual(blacklist.active(100), [])
