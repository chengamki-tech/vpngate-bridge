import tempfile
import unittest
from pathlib import Path

from vpngate_bridge.fetcher import Candidate
from vpngate_bridge.vpngate_list import VPNGateList

JP = Candidate('8.8.8.8', 'JP', 1000, 2000, 'client\nproto udp\n', ('client\nproto tcp\n',))


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


class VPNGateListTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'vpngate-list.sqlite3'
        self.clock = Clock()
        self.calls = 0
        self.fail = False

    def fetch(self):
        self.calls += 1
        if self.fail:
            raise OSError('mirror down')
        return {'JP': [JP]}

    def make(self):
        return VPNGateList(self.path, fetch=self.fetch, max_age=900, clock=self.clock)

    def test_reads_within_max_age_come_from_the_cache(self):
        servers = self.make()
        self.assertEqual(servers.get(), {'JP': [JP]})
        self.clock.now += 600
        self.assertEqual(servers.get(), {'JP': [JP]})
        self.assertEqual(self.calls, 1)

    def test_a_restart_serves_the_stored_list_without_fetching(self):
        self.make().get()
        self.clock.now += 60
        restarted = self.make()
        self.assertEqual(restarted.get(), {'JP': [JP]})
        self.assertEqual(self.calls, 1)
        self.assertEqual(restarted.status()['ageSeconds'], 60)

    def test_an_unreachable_source_keeps_the_last_list_and_reports_it(self):
        servers = self.make()
        servers.get()
        self.clock.now += 1000
        self.fail = True
        self.assertEqual(servers.get(), {'JP': [JP]})
        self.assertFalse(servers.refresh())
        status = servers.status()
        self.assertEqual((status['state'], status['consecutiveFailures'], status['servers'], status['countries']),
                         ('stale', 2, 1, 1))
        self.assertEqual(status['lastError'], 'OSError')
        self.fail = False
        self.assertTrue(servers.refresh())
        self.assertEqual((servers.status()['state'], servers.status()['consecutiveFailures']), ('ok', 0))

    def test_no_list_at_all_raises_so_callers_report_the_source_unavailable(self):
        self.fail = True
        with self.assertRaises(OSError):
            self.make().get()
        self.assertEqual(self.make().status()['state'], 'empty')


if __name__ == '__main__':
    unittest.main()
