import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vpngate_bridge.socks5 import SocksExit
from vpngate_bridge.longevity import LongevityLedger
from vpngate_bridge.scanner import scan_socks5
from vpngate_bridge.selection import Measurement, score_with_longevity


class P2LongevityScoringTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / 'health.sqlite3')
        self.ledger = LongevityLedger(self.db_path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_score_with_longevity_weights_and_death_decay(self):
        m = Measurement('US', 'US', '1.1.1.1', False, (100.0, 100.0, 100.0), 100_000_000, 0)
        now = 1_700_000_000
        # 24 rounds, 0 deaths, 10/10 healthy -> 0.25*0.9 + 0.25*1.0 + 0.30*1.0 + 0.20*1.0 = 0.975
        entry = {'alive_rounds': 24, 'deaths': 0, 'last_death_at': 0, 'total_checks': 10, 'failures': 0}
        self.assertAlmostEqual(score_with_longevity(m, entry, now=now), 0.975, places=6)

        # 1 death within 24h -> longevity * 0.5 => 0.225 + 0.25 + 0.15 + 0.20 = 0.825
        entry_1d = {'alive_rounds': 24, 'deaths': 1, 'last_death_at': now - 3600, 'total_checks': 10, 'failures': 0}
        self.assertAlmostEqual(score_with_longevity(m, entry_1d, now=now), 0.825, places=6)

        # 2 deaths within 24h -> longevity * 0.25 => 0.225 + 0.25 + 0.075 + 0.20 = 0.75
        entry_2d = {'alive_rounds': 24, 'deaths': 2, 'last_death_at': now - 3600, 'total_checks': 10, 'failures': 0}
        self.assertAlmostEqual(score_with_longevity(m, entry_2d, now=now), 0.75, places=6)

    def test_vpngate_uptime_initial_longevity(self):
        m = Measurement('JP', 'JP', '8.8.8.8', False, (100.0, 100.0, 100.0), 100_000_000, 604_800_000)
        # No ledger entry, but uptime_ms = 7 days -> longevity = 1.0
        self.assertAlmostEqual(score_with_longevity(m, None, now=1_700_000_000), 0.975, places=6)

    def test_missed_rounds_and_stale_cold_candidate(self):
        self.ledger.record_alive('1.1.1.1', 'exit-a', kind='socks5', country='US', now=1000)
        self.ledger.record_alive('2.2.2.2', 'exit-b', kind='socks5', country='US', now=1000)
        for _ in range(3):
            self.ledger.record_missed_round({('1.1.1.1', 'exit-a')}, kind='socks5', country='US')
        self.assertFalse(self.ledger.is_stale_cold_candidate('1.1.1.1', 'exit-a'))
        self.assertTrue(self.ledger.is_stale_cold_candidate('2.2.2.2', 'exit-b'))
        # Seeing it alive again resets missed_rounds.
        self.ledger.record_alive('2.2.2.2', 'exit-b', kind='socks5', country='US', now=2000)
        self.assertFalse(self.ledger.is_stale_cold_candidate('2.2.2.2', 'exit-b'))

    def test_scan_socks5_filters_unproven_and_stale_and_ranks_by_longevity(self):
        exits = [
            SocksExit('exit-new', 'US', 'ca', 'San Jose', '127.0.0.1', 1080, 'u', 'p', '1.1.1.1'),
            SocksExit('exit-proven', 'US', 'ca', 'San Jose', '127.0.0.1', 1081, 'u', 'p', '2.2.2.2'),
            SocksExit('exit-stale', 'US', 'ca', 'San Jose', '127.0.0.1', 1082, 'u', 'p', '3.3.3.3'),
        ]
        for r in range(3):
            self.ledger.record_alive('2.2.2.2', 'exit-proven', kind='socks5', country='US', now=1000 + r)
        self.ledger.record_alive('3.3.3.3', 'exit-stale', kind='socks5', country='US', now=1000)
        for _ in range(3):
            self.ledger.record_missed_round({('2.2.2.2', 'exit-proven')}, kind='socks5', country='US')

        def fake_probe(country, uptime_ms, proxy, api_key, **kwargs):
            ip = '1.1.1.1' if proxy.endswith(':1080') else ('2.2.2.2' if proxy.endswith(':1081') else '3.3.3.3')
            return Measurement('US', 'US', ip, False, (50.0, 50.0, 50.0), 50_000_000, 0)

        with patch('vpngate_bridge.scanner.probe', side_effect=fake_probe):
            kept = scan_socks5(
                exits, 'key', (), now=2000, ledger=self.ledger, require_proven=True, min_rounds=3,
            )
        self.assertEqual([e.exit_id for e, _ in kept], ['exit-proven'])


if __name__ == '__main__':
    unittest.main()
