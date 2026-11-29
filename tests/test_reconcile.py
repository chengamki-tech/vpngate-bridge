import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vpngate_bridge import reconcile
from vpngate_bridge.meter import CounterLedger, MeterError

RUN = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
CONTAINER = 'vgb-bridge-' + 'd' * 32
IDENTITY = ['bf000d23-0752-40b4-affe-68f7707a9661', 'sub']


class LedgerReconcileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ledger = CounterLedger(Path(self.tmp.name) / 'meter.sqlite')

    def test_closes_an_unclean_epoch_at_the_last_sample_and_audits_it(self):
        self.ledger.begin(RUN, ['alice'])
        self.ledger.record(RUN, {'alice': (10, 20)}, now=100)
        self.ledger.record(RUN, {'alice': (15, 30)}, now=105)
        pending = self.ledger.pending()
        self.assertEqual((pending['epoch'], pending['sampled'], pending['totals']),
                         (RUN, 105, {'alice': (15, 30)}))
        self.assertEqual(self.ledger.reconcile(RUN, 'host lost power', now=200), {'alice': (15, 30)})
        self.assertIsNone(self.ledger.pending())
        self.assertEqual(self.ledger.closed_totals(RUN), {'alice': (15, 30)})
        [row] = self.ledger.audit()
        self.assertEqual((row['epoch'], row['reason'], row['sampled'], row['totals']),
                         (RUN, 'host lost power', 105, {'alice': [15, 30]}))
        # The next generation starts from the accepted totals.
        other = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee'
        self.ledger.begin(other, ['alice'])
        self.ledger.record(other, {'alice': (1, 1)}, now=300)
        self.assertEqual(self.ledger.usage('alice', now=300), (16, 31))

    def test_uncertain_epoch_keeps_last_committed_totals(self):
        self.ledger.begin(RUN, ['alice'])
        self.ledger.record(RUN, {'alice': (10, 20)}, now=100)
        with self.assertRaises(MeterError):
            self.ledger.record(RUN, {'alice': (5, 5)}, now=101)  # counter went backwards
        self.assertFalse(self.ledger.pending()['certain'])
        self.assertEqual(self.ledger.reconcile(RUN, 'bridge restarted', now=200), {'alice': (10, 20)})

    def test_requires_a_reason_and_the_matching_unclean_epoch(self):
        self.ledger.begin(RUN, ['alice'])
        with self.assertRaises(ValueError):
            self.ledger.reconcile(RUN, ' ')
        with self.assertRaises(MeterError):
            self.ledger.reconcile('eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee', 'x')
        self.ledger.close(RUN, {'alice': (0, 0)}, quiesced=True)
        with self.assertRaises(MeterError):
            self.ledger.reconcile(RUN, 'x')


class ReconcileCommandTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.root.chmod(0o700)
        (self.root / 'subscription.key').write_bytes(b'k' * 32)
        self.run_dir = self.root / ('run-' + RUN)
        (self.run_dir / 'final').mkdir(parents=True, mode=0o700)
        self.manifest = self.root / ('recovery-' + RUN + '.json')
        self.manifest.write_text(json.dumps({
            'version': 1, 'run_id': RUN, 'container': CONTAINER,
            'source_guid': 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
            'identities': {'alice': IDENTITY}, 'status': 'running',
            'incarnation': 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'}))
        self.ledger = CounterLedger(self.root / 'meter.sqlite3')
        self.ledger.begin(RUN, ['alice'])
        self.ledger.record(RUN, {'alice': (10, 20)}, now=100)

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with patch('sys.stdout', out), patch('sys.stderr', err):
            code = reconcile.main(['--state-dir', str(self.root), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_dry_run_changes_nothing(self):
        with patch.object(reconcile, '_running', return_value=False):
            code, out, _ = self.run_main()
        self.assertEqual(code, 2)
        self.assertIn('up 10\tdown 20', out)
        self.assertTrue(self.manifest.exists())
        self.assertEqual(self.ledger.pending()['epoch'], RUN)

    def test_refuses_while_the_bridge_still_runs(self):
        with patch.object(reconcile, '_running', return_value=True):
            code, _, err = self.run_main('--accept-last-sample', '--reason', 'x')
        self.assertEqual(code, 1)
        self.assertIn('still running', err)
        self.assertTrue(self.manifest.exists())

    def test_accept_closes_syncs_and_cleans_up(self):
        synced = []
        with patch.object(reconcile, '_running', return_value=False), \
                patch.object(reconcile, '_remove_owned') as removed, \
                patch.object(reconcile, 'Panel'), \
                patch.object(reconcile, 'sync_final_usage',
                             side_effect=lambda panel, ledger, source, epoch, ids: synced.append(
                                 (epoch, ledger.closed_totals(epoch), ids))), \
                patch.dict('os.environ', {'PANEL_URL': 'https://p.example.com/',
                                          'PANEL_USERNAME': 'u', 'PANEL_PASSWORD': 'p'}):
            code, out, err = self.run_main('--accept-last-sample', '--reason', 'OOM kill')
        self.assertEqual(code, 0, err)
        removed.assert_called_once_with(CONTAINER, 'org.vpngate-bridge.bridge')
        self.assertEqual(synced, [(RUN, {'alice': (10, 20)}, {'alice': tuple(IDENTITY)})])
        self.assertFalse(self.manifest.exists())
        self.assertFalse(self.run_dir.exists())
        self.assertIsNone(self.ledger.pending())
        self.assertEqual(self.ledger.audit()[0]['reason'], 'OOM kill')

    def test_valid_final_snapshot_is_left_to_the_service(self):
        with patch.object(reconcile, '_running', return_value=False), \
                patch.object(reconcile, '_snapshot_valid', return_value=True):
            code, out, _ = self.run_main('--accept-last-sample', '--reason', 'x')
        self.assertEqual(code, 0)
        self.assertIn('finishes by itself', out)
        self.assertTrue(self.manifest.exists())


if __name__ == '__main__':
    unittest.main()
