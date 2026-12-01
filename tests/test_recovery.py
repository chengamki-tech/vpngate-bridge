import json
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock, patch

from vpngate_bridge.meter import CounterLedger, MeterError
from vpngate_bridge.panel import PanelError
from vpngate_bridge.runtime import recover_bridges


RUN = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
SOURCE = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
INCIDENT = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'
CONTAINER = 'vgb-bridge-' + 'd' * 32


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.proto = self.root / 'stats.proto'
        self.proto.write_text('fixture')
        self.run_dir = self.root / ('run-' + RUN)
        self.run_dir.mkdir(mode=0o700)
        (self.run_dir / 'final').mkdir(mode=0o700)
        (self.run_dir / 'lease.json').write_text('expired')
        self.manifest = self.root / ('recovery-' + RUN + '.json')
        self.write_final()
        self.manifest.write_text(json.dumps({
            'version': 1, 'run_id': RUN, 'container': CONTAINER, 'source_guid': SOURCE,
            'identities': {'alice': ['bf000d23-0752-40b4-affe-68f7707a9661', 'sub']},
            'status': 'running', 'incarnation': INCIDENT,
        }))
        self.ledger = CounterLedger(self.root / 'meter.sqlite')
        self.ledger.begin(RUN, ['alice'])
        self.ledger.record(RUN, {'alice': (10, 20)}, now=100)
        self.panel = Mock()

    def tearDown(self):
        self.directory.cleanup()

    def write_final(self):
        (self.run_dir / 'final' / 'counters.json').write_text(json.dumps({
            'version': 1, 'run_id': RUN,
            'counters': {'alice': [15, 40]},
        }))

    def test_finalizes_an_absent_auto_removed_bridge_from_private_snapshot(self):
        with patch('vpngate_bridge.runtime._docker', return_value=''), \
                patch('vpngate_bridge.runtime._remove_owned') as remove, \
                patch('vpngate_bridge.runtime.sync_final_usage') as sync:
            recover_bridges(self.panel, self.ledger, self.root, self.proto)
        self.assertEqual(self.ledger.closed_totals(RUN), {'alice': (15, 40)})
        sync.assert_called_once_with(self.panel, self.ledger, SOURCE, RUN,
                                     {'alice': ('bf000d23-0752-40b4-affe-68f7707a9661', 'sub')})
        remove.assert_called_once_with(CONTAINER, 'org.vpngate-bridge.bridge')
        self.assertFalse(self.run_dir.exists())
        self.assertFalse(self.manifest.exists())

    def test_expired_live_bridge_removes_lease_and_verifies_same_incarnation(self):
        calls = []
        def docker(*args, **kwargs):
            calls.append(args)
            if args[0] == 'ps':
                return 'e' * 12
            if args[0] == 'inspect':
                return 'e' * 64
            return ''
        with patch('vpngate_bridge.runtime._docker', side_effect=docker), \
                patch('vpngate_bridge.runtime.docker_epoch',
                      side_effect=[MeterError('running'), INCIDENT]) as epoch, \
                patch('vpngate_bridge.runtime._remove_owned'), \
                patch('vpngate_bridge.runtime.sync_final_usage'):
            recover_bridges(self.panel, self.ledger, self.root, self.proto)
        self.assertFalse((self.run_dir / 'lease.json').exists())
        self.assertEqual(calls[0][0], 'ps')
        self.assertEqual(calls[1], ('inspect', '--format', '{{.Id}}', 'e' * 12))
        self.assertEqual(epoch.call_args_list[0].args[0], 'e' * 64)
        self.assertFalse(self.manifest.exists())

    def test_hard_killed_bridge_reconciles_at_last_sample_instead_of_stopping_the_service(self):
        # Regression (live-install hard-crash): a SIGKILLed sing-box (exit 137) made the
        # incarnation check raise, so the service stopped instead of recovering.
        container_id = 'f' * 64
        started = '2026-11-30T12:02:30.123456789Z'
        killed = {'Running': False, 'Paused': False, 'Restarting': False, 'Pid': 0, 'StartedAt': started,
                  'OOMKilled': False, 'Dead': False, 'ExitCode': 137}
        value = json.loads(self.manifest.read_text())
        value['incarnation'] = str(uuid.uuid5(uuid.NAMESPACE_URL, 'docker:' + container_id + ':' + started))
        self.manifest.write_text(json.dumps(value))

        def docker(*args, **kwargs):
            return {'ps': 'f' * 12, 'inspect': container_id}.get(args[0], '')

        inspect = Mock(return_value=Mock(stdout=json.dumps(killed)))
        clock = iter(range(0, 10_000, 5))
        with patch('vpngate_bridge.runtime._docker', side_effect=docker), \
                patch('vpngate_bridge.process.subprocess.run', inspect), \
                patch('vpngate_bridge.runtime.time.monotonic', side_effect=lambda: next(clock)), \
                patch('vpngate_bridge.runtime.time.sleep'), \
                patch('vpngate_bridge.runtime._remove_owned') as remove, \
                patch('vpngate_bridge.runtime.sync_final_usage'), \
                self.assertLogs(level='WARNING'):
            recover_bridges(self.panel, self.ledger, self.root, self.proto)
        # The snapshot of a killed bridge is not trusted: the epoch closes at its last sample.
        self.assertEqual(self.ledger.closed_totals(RUN), {'alice': (10, 20)})
        remove.assert_called_once_with(CONTAINER, 'org.vpngate-bridge.bridge')
        self.assertFalse(self.manifest.exists())

    def test_preflight_manifest_without_incarnation_never_claims_a_final_count(self):
        value = json.loads(self.manifest.read_text())
        value['status'] = 'preflight'
        value.pop('incarnation')
        self.manifest.write_text(json.dumps(value))
        with patch('vpngate_bridge.runtime._docker') as docker:
            with self.assertRaisesRegex(MeterError, 'verified process incarnation'):
                recover_bridges(self.panel, self.ledger, self.root, self.proto)
            docker.assert_not_called()
        self.assertTrue(self.run_dir.exists())
        self.assertTrue(self.manifest.exists())
        with self.assertRaises(MeterError):
            self.ledger.begin(str(uuid.uuid4()), ['alice'])

    def test_missing_final_snapshot_reconciles_at_last_sample_and_starts_fresh(self):
        (self.run_dir / 'final' / 'counters.json').unlink()
        with patch('vpngate_bridge.runtime._docker', return_value=''), \
                patch('vpngate_bridge.runtime._remove_owned') as remove, \
                patch('vpngate_bridge.runtime.sync_final_usage') as sync, \
                self.assertLogs(level='WARNING') as logs:
            recover_bridges(self.panel, self.ledger, self.root, self.proto)
        self.assertTrue(any('missing or invalid' in line for line in logs.output))
        self.assertEqual(self.ledger.closed_totals(RUN), {'alice': (10, 20)})
        sync.assert_called_once_with(self.panel, self.ledger, SOURCE, RUN,
                                     {'alice': ('bf000d23-0752-40b4-affe-68f7707a9661', 'sub')})
        remove.assert_called_once_with(CONTAINER, 'org.vpngate-bridge.bridge')
        self.assertFalse(self.run_dir.exists())
        self.assertFalse(self.manifest.exists())
        self.ledger.begin(str(uuid.uuid4()), ['alice'])

    def test_corrupt_final_snapshot_reconciles_at_last_sample_and_starts_fresh(self):
        (self.run_dir / 'final' / 'counters.json').write_text('{not-json')
        with patch('vpngate_bridge.runtime._docker', return_value=''), \
                patch('vpngate_bridge.runtime._remove_owned') as remove, \
                patch('vpngate_bridge.runtime.sync_final_usage') as sync, \
                self.assertLogs(level='WARNING') as logs:
            recover_bridges(self.panel, self.ledger, self.root, self.proto)
        self.assertTrue(any('missing or invalid' in line for line in logs.output))
        self.assertEqual(self.ledger.closed_totals(RUN), {'alice': (10, 20)})
        sync.assert_called_once()
        remove.assert_called_once_with(CONTAINER, 'org.vpngate-bridge.bridge')
        self.assertFalse(self.run_dir.exists())
        self.assertFalse(self.manifest.exists())
        self.ledger.begin(str(uuid.uuid4()), ['alice'])

    def test_missing_final_snapshot_cleans_up_even_when_panel_sync_fails(self):
        (self.run_dir / 'final' / 'counters.json').unlink()
        with patch('vpngate_bridge.runtime._docker', return_value=''), \
                patch('vpngate_bridge.runtime._remove_owned') as remove, \
                patch('vpngate_bridge.runtime.sync_final_usage', side_effect=PanelError('client removed')), \
                self.assertLogs(level='WARNING') as logs:
            recover_bridges(self.panel, self.ledger, self.root, self.proto)
        self.assertTrue(any('final sync skipped' in line for line in logs.output))
        self.assertEqual(self.ledger.closed_totals(RUN), {'alice': (10, 20)})
        remove.assert_called_once_with(CONTAINER, 'org.vpngate-bridge.bridge')
        self.assertFalse(self.run_dir.exists())
        self.assertFalse(self.manifest.exists())
        self.ledger.begin(str(uuid.uuid4()), ['alice'])

    def test_missing_final_snapshot_already_reconciled_epoch_syncs_and_cleans_up(self):
        self.ledger.reconcile(RUN, 'already reconciled', now=200)
        (self.run_dir / 'final' / 'counters.json').unlink()
        with patch('vpngate_bridge.runtime._docker', return_value=''), \
                patch('vpngate_bridge.runtime._remove_owned') as remove, \
                patch('vpngate_bridge.runtime.sync_final_usage') as sync:
            recover_bridges(self.panel, self.ledger, self.root, self.proto)
        sync.assert_called_once_with(self.panel, self.ledger, SOURCE, RUN,
                                     {'alice': ('bf000d23-0752-40b4-affe-68f7707a9661', 'sub')})
        remove.assert_called_once_with(CONTAINER, 'org.vpngate-bridge.bridge')
        self.assertFalse(self.run_dir.exists())
        self.assertFalse(self.manifest.exists())
        self.ledger.begin(str(uuid.uuid4()), ['alice'])

    def test_missing_final_snapshot_without_pending_epoch_cleans_stale_manifest(self):
        fresh_ledger = CounterLedger(self.root / 'fresh-meter.sqlite')
        (self.run_dir / 'final' / 'counters.json').unlink()
        with patch('vpngate_bridge.runtime._docker', return_value=''), \
                patch('vpngate_bridge.runtime._remove_owned') as remove, \
                patch('vpngate_bridge.runtime.sync_final_usage') as sync, \
                self.assertLogs(level='WARNING'):
            recover_bridges(self.panel, fresh_ledger, self.root, self.proto)
        sync.assert_not_called()
        remove.assert_called_once_with(CONTAINER, 'org.vpngate-bridge.bridge')
        self.assertFalse(self.run_dir.exists())
        self.assertFalse(self.manifest.exists())
        fresh_ledger.begin(str(uuid.uuid4()), ['alice'])

    def test_leftover_run_whose_epoch_was_superseded_does_not_stop_the_service(self):
        # Regression: a manifest and final snapshot left by an old run, while the meter
        # already closed that epoch and moved on, made ledger.close() raise outside
        # the fallback and stopped the whole service at startup.
        other = str(uuid.uuid4())
        later = CounterLedger(self.root / 'later-meter.sqlite')
        later.begin(other, ['alice'])
        later.record(other, {'alice': (1, 2)}, now=100)
        later.close(other, {'alice': (3, 4)}, quiesced=True)
        with patch('vpngate_bridge.runtime._docker', return_value=''), \
                patch('vpngate_bridge.runtime._remove_owned') as remove, \
                patch('vpngate_bridge.runtime.sync_final_usage') as sync, \
                self.assertLogs(level='WARNING') as logs:
            recover_bridges(self.panel, later, self.root, self.proto)
        self.assertTrue(any('already superseded' in line for line in logs.output))
        sync.assert_not_called()
        remove.assert_called_once_with(CONTAINER, 'org.vpngate-bridge.bridge')
        self.assertFalse(self.run_dir.exists())
        self.assertFalse(self.manifest.exists())
        later.begin(str(uuid.uuid4()), ['alice'])  # the meter is still usable

    def test_open_epoch_that_cannot_be_closed_still_stops_the_service(self):
        # The fallback must not hide a real accounting problem: the open epoch's own
        # final snapshot being refused still raises.
        self.write_final()
        with patch('vpngate_bridge.runtime._docker', return_value=''), \
                patch.object(self.ledger, 'close', side_effect=MeterError('invalid or uncertain meter epoch')), \
                patch('vpngate_bridge.runtime._remove_owned') as remove:
            with self.assertRaises(MeterError):
                recover_bridges(self.panel, self.ledger, self.root, self.proto)
        remove.assert_not_called()
        self.assertTrue(self.manifest.exists())
