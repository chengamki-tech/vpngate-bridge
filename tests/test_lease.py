import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from vpngate_bridge.lease import renew, valid, supervise


class LeaseTests(unittest.TestCase):
    def test_expiry_terminates_real_process_and_invalid_lease_cannot_start(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'lease.json'
            identity = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
            renew(path, identity, duration=.4)
            self.assertTrue(valid(path, identity))
            pidfile = Path(directory) / 'pid'
            code = 'import os,time,pathlib; pathlib.Path(' + repr(str(pidfile)) + ').write_text(str(os.getpid())); time.sleep(30)'
            started = time.monotonic()
            self.assertEqual(supervise(path, identity, [sys.executable, '-c', code]), 1)
            self.assertLess(time.monotonic() - started, 4)
            pid = int(pidfile.read_text())
            with self.assertRaises(ProcessLookupError): os.kill(pid, 0)
            with patch('vpngate_bridge.lease.subprocess.Popen') as launch:
                with self.assertRaises(RuntimeError): supervise(path, identity, ['unused'])
                launch.assert_not_called()

    def test_wrong_generation_and_invalid_duration_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'lease.json'
            renew(path, 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa')
            self.assertFalse(valid(path, 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'))
            with self.assertRaises(ValueError): renew(path, 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', duration=31)

    def test_stop_event_during_shutdown_never_aborts_graceful_child_flush(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'lease.json'
            done = Path(directory) / 'final.json'
            identity = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
            renew(path, identity, duration=10)
            child = (
                'import pathlib, signal, sys, time\n'
                'def handle(*_):\n'
                '    time.sleep(0.25)\n'
                f'    pathlib.Path({str(done)!r}).write_text("ok")\n'
                '    sys.exit(0)\n'
                'signal.signal(signal.SIGTERM, handle)\n'
                'time.sleep(30)\n'
            )
            stop = threading.Event()
            def trigger_race():
                time.sleep(0.2)
                path.unlink(missing_ok=True)
                time.sleep(0.15)
                stop.set()
            thread = threading.Thread(target=trigger_race, daemon=True)
            thread.start()
            rc = supervise(path, identity, [sys.executable, '-c', child], stop_event=stop)
            thread.join(timeout=2)
            self.assertEqual(rc, 1)
            self.assertTrue(done.exists())
