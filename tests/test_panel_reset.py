import tempfile
import unittest
from pathlib import Path

from vpngate_bridge.meter import CounterLedger, MeterError
from vpngate_bridge.panel import PanelClient
from vpngate_bridge.sync import sync_bridge_usage

EPOCH = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
HOUR = 3600


class FakePanel:
    """the GateRoute panel overlay semantics: shows the last push; a reset deletes it."""

    def __init__(self):
        self.shown = {'alice': (0, 0)}
        self.pushes = []

    def _request(self, path):
        return {'obj': [{'enable': False}]}

    def clients(self):
        up, down = self.shown['alice']
        return [PanelClient('alice', 'id', 'sub', True, 0, 10_000, up + down, up, down)]

    def push_global_totals(self, source, totals):
        self.pushes.append(dict(totals))
        self.shown.update(totals)

    def reset(self):
        self.shown['alice'] = (0, 0)


class PanelResetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ledger = CounterLedger(Path(self.tmp.name) / 'meter.sqlite')
        self.ledger.begin(EPOCH, ['alice'])
        self.panel = FakePanel()

    def tick(self, counters, now):
        self.ledger.record(EPOCH, {'alice': counters}, now=now)
        return sync_bridge_usage(self.panel, self.ledger, 'source', {'alice': ('id', 'sub')}, now=now)

    def test_operator_reset_is_kept_and_later_usage_counts_from_it(self):
        self.tick((100, 200), now=1000)
        self.assertEqual(self.panel.shown['alice'], (100, 200))
        self.panel.reset()
        self.tick((150, 260), now=1005)
        self.assertEqual(self.panel.shown['alice'], (0, 0))
        self.tick((170, 300), now=1010)
        self.assertEqual(self.panel.shown['alice'], (20, 40))
        [entry] = [row for row in self.ledger.audit() if row['action'] == 'panel-reset']
        self.assertEqual(entry['totals'], {'alice': [150, 260]})

    def test_a_stale_overlay_after_long_downtime_is_not_a_reset(self):
        self.tick((100, 200), now=1000)
        self.panel.reset()  # what the panel shows once the push is older than its 24h window
        self.tick((100, 200), now=1000 + 25 * HOUR)
        self.assertEqual(self.panel.shown['alice'], (100, 200))
        self.assertEqual([row for row in self.ledger.audit() if row['action'] == 'panel-reset'], [])

    def test_panel_usage_above_the_rebased_ledger_still_fails_closed(self):
        self.tick((100, 200), now=1000)
        self.panel.reset()
        self.tick((100, 200), now=1005)
        self.panel.shown['alice'] = (500, 500)
        with self.assertRaises(MeterError):
            self.tick((110, 210), now=1010)


if __name__ == '__main__':
    unittest.main()
