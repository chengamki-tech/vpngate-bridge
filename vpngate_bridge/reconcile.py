"""Operator reconciliation for bridge epochs that ended without a final snapshot.

A normal stop, or a controller crash where the bridge outlives it and
stops on lease expiry, leaves a validated final snapshot that the service
finishes by itself on its next start. A hard bridge loss (host crash, OOM
kill, power loss) leaves an epoch with no verified final counters; the
service closes it at the last sample on its next start. Run this command
instead while the service is stopped to inspect or close such an epoch.

This command shows that epoch (dry run by default). With
--accept-last-sample it closes the epoch at the last counters the ledger
recorded -- at most a few seconds before the loss, a lower bound of real
usage, never zero -- writes the decision to the ledger's audit table,
pushes the totals to the panel and removes the run's leftovers.
"""
import argparse
import fcntl
import os
import sys
import time
from pathlib import Path

from .docker_gateway import GatewayError, _docker, _remove_owned
from .final_stats import read_final
from .meter import CounterLedger, MeterError
from .panel import Panel, PanelError
from .runtime import _cleanup_run, _read_manifest
from .service import panel_source
from .sync import _panel_clients, _push_verified, sync_final_usage


def _snapshot_valid(value):
    try:
        read_final(value['run_dir'] / 'final' / 'counters.json', value['run_id'], value['identities'])
        return True
    except Exception:  # noqa: BLE001 - any failure means "not verified"
        return False


def _running(name):
    try:
        return _docker('inspect', '--format', '{{.State.Running}}', name) == 'true'
    except GatewayError:
        return False


def inspect(state_dir, ledger):
    """Return (finishable, stuck, pending) without changing anything."""
    finishable, stuck = [], []
    for path in sorted(state_dir.glob('recovery-*.json')):
        value = _read_manifest(path, state_dir)
        value['path'] = path
        if _running(value['container']):
            raise RuntimeError('a bridge is still running; wait about 15 seconds for its lease to '
                               'expire so it writes its final snapshot, then retry')
        if value['status'] == 'running' and _snapshot_valid(value):
            finishable.append(value)
        else:
            stuck.append(value)
    return finishable, stuck, ledger.pending()


def _describe(pending, now, out):
    age = now - pending['sampled'] if pending['sampled'] else None
    print(f"unclean epoch {pending['epoch']}: last counter sample "
          + (f'{age}s before now' if age is not None else 'never taken'), file=out)
    for name, (up, down) in sorted(pending['totals'].items()):
        print(f'  {name}\tup {up}\tdown {down}', file=out)


def reconcile(state_dir, ledger, panel, reason, *, now, out=sys.stdout):
    finishable, stuck, pending = inspect(state_dir, ledger)
    if finishable:
        raise RuntimeError('a run has a valid final snapshot; start the service and it finishes by itself')
    source = panel_source((state_dir / 'subscription.key').read_bytes())
    for value in stuck:
        _remove_owned(value['container'], 'org.vpngate-bridge.bridge')
        if pending is not None and pending['epoch'] == value['run_id']:
            ledger.reconcile(value['run_id'], reason, now=now)
            sync_final_usage(panel, ledger, source, value['run_id'], value['identities'])
            print(f"closed epoch {value['run_id']} at its last sample and synchronized the panel", file=out)
            pending = None
        _cleanup_run(value['run_dir'], value['path'])
    if pending is not None:
        # An epoch without a manifest (e.g. lost during the zero-count bootstrap).
        totals = ledger.reconcile(pending['epoch'], reason, now=now)
        _push_verified(panel, source, _panel_clients(panel), totals, None, ledger, now)
        print(f"closed epoch {pending['epoch']} at its last sample and synchronized the panel", file=out)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Reconcile bridge epochs lost without a final snapshot')
    parser.add_argument('--state-dir', type=Path, default=Path('/var/lib/vpngate-bridge'))
    parser.add_argument('--accept-last-sample', action='store_true',
                        help='close the epoch at its last recorded counters (audited)')
    parser.add_argument('--reason', default='', help='why, recorded in the audit table (required with --accept-last-sample)')
    parser.add_argument('--audit', action='store_true', help='print past reconciliation decisions')
    args = parser.parse_args(argv)
    state_dir = args.state_dir
    ledger_path = state_dir / 'meter.sqlite3'
    if not ledger_path.exists():
        print('no ledger yet; nothing to reconcile')
        return 0
    with (state_dir / 'scan.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print('the service is running; stop it first (vgb stop)', file=sys.stderr)
            return 1
        ledger = CounterLedger(ledger_path)
        if args.audit:
            for row in ledger.audit():
                print(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(row['at']))}Z\t{row['epoch']}\t"
                      f"{row['action']}\t{row['reason']}")
            return 0
        now = int(time.time())
        try:
            finishable, stuck, pending = inspect(state_dir, ledger)
        except (MeterError, RuntimeError) as exc:
            print(str(exc), file=sys.stderr)
            return 1
        if not stuck and pending is None:
            print('nothing to reconcile' + ('; start the service to finish the stopped run' if finishable else ''))
            return 0
        if finishable:
            print('a run has a valid final snapshot; start the service and it finishes by itself')
            return 0
        if pending is not None:
            _describe(pending, now, sys.stdout)
        for value in stuck:
            print(f"run {value['run_id']} ({value['status']}) has no verified final snapshot")
        if not args.accept_last_sample:
            print('\ndry run: re-run with --accept-last-sample --reason "..." to close it at these totals')
            return 2
        if not args.reason.strip():
            print('--reason is required with --accept-last-sample', file=sys.stderr)
            return 2
        try:
            panel = Panel(os.environ['PANEL_URL'], os.environ['PANEL_USERNAME'], os.environ['PANEL_PASSWORD'])
            panel.login(two_factor_code=os.environ.get('PANEL_2FA_CODE') or None)
            reconcile(state_dir, ledger, panel, args.reason, now=now)
        except (KeyError, GatewayError, MeterError, OSError, PanelError, RuntimeError, ValueError) as exc:
            print(f'reconciliation failed: {exc}', file=sys.stderr)
            return 1
    print('done; start the service again (vgb start)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
