import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from vpngate_bridge import doctor, links, setup_panel
from vpngate_bridge.panel import PanelClient


class FakePanel:
    def __init__(self, inbounds, clients=()):
        self.rows, self.client_rows, self.added = list(inbounds), list(clients), []

    def inbounds(self):
        return self.rows

    def add_management_inbound(self, remark, port):
        self.rows.append({'id': 9, 'remark': remark, 'enable': False, 'port': port})
        self.added.append((remark, port))
        return 9

    def clients(self):
        return self.client_rows


class SetupPanelTests(unittest.TestCase):
    def test_creates_one_disabled_management_inbound_on_a_free_port(self):
        panel = FakePanel([{'id': 1, 'remark': 'old', 'enable': False, 'port': 23456}])
        self.assertEqual(setup_panel.ensure_inbound(panel), (9, True))
        self.assertEqual(panel.added, [('vpngate-bridge', 23457)])
        self.assertEqual(setup_panel.ensure_inbound(panel), (9, False))
        self.assertEqual(len(panel.added), 1)

    def test_refuses_a_panel_with_enabled_inbounds(self):
        panel = FakePanel([{'id': 1, 'remark': 'public-vless', 'enable': True, 'port': 443}])
        with self.assertRaisesRegex(RuntimeError, 'public-vless'):
            setup_panel.ensure_inbound(panel)
        self.assertEqual(panel.added, [])

    def test_allows_enabled_gateway_inbound(self):
        panel = FakePanel([{'id': 1, 'remark': 'vpngate-bridge', 'enable': False, 'port': 23456},
                           {'id': 2, 'remark': 'gw-in-us', 'enable': True, 'port': 30000}])
        self.assertEqual(setup_panel.ensure_inbound(panel), (1, False))
        self.assertEqual(panel.added, [])

    def test_creates_management_inbound_when_only_gateway_inbound_enabled(self):
        panel = FakePanel([{'id': 2, 'remark': 'gw-in-us', 'enable': True, 'port': 30000}])
        self.assertEqual(setup_panel.ensure_inbound(panel), (9, True))
        self.assertEqual(panel.added, [('vpngate-bridge', 23456)])

    def test_lists_client_states(self):
        now = 1_000_000
        clients = [PanelClient('a', 'u1', 's', True, 0, 0, 5),
                   PanelClient('b', 'u2', 's', True, now - 1, 0, 0),
                   PanelClient('c', 'u3', 's', True, 0, 10, 10),
                   PanelClient('d', 'u4', 's', False, 0, 0, 0)]
        rows = setup_panel.list_clients(FakePanel([], clients), now)
        self.assertEqual([row.split('\t')[1] for row in rows],
                         ['active', 'expired', 'quota used', 'disabled'])


class LinksTests(unittest.TestCase):
    def test_joins_bearer_paths_with_the_public_origin(self):
        access = {'status': 'ready', 'hostname': 'bridge.example.com',
                  'subscriptions': {'bob': '/sub/b', 'alice': '/sub/a'}}
        self.assertEqual(links.subscription_urls(access),
                         {'alice': 'https://bridge.example.com/sub/a',
                          'bob': 'https://bridge.example.com/sub/b'})
        self.assertEqual(links.subscription_urls(access, 'https://x.test:8443/')['bob'],
                         'https://x.test:8443/sub/b')

    def test_missing_access_file_means_not_ready(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch('sys.stderr', new_callable=io.StringIO) as err:
            self.assertEqual(links.main(['--state-dir', directory]), 1)
        self.assertIn('not ready', err.getvalue())

    def test_prints_urls_when_ready(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch('sys.stdout', new_callable=io.StringIO) as out:
            Path(directory, 'access.json').write_text(json.dumps(
                {'status': 'ready', 'hostname': 'b.example.com', 'subscriptions': {'a': '/sub/x'}}))
            self.assertEqual(links.main(['--state-dir', directory]), 0)
        self.assertEqual(out.getvalue(), 'a\thttps://b.example.com/sub/x\n')


class DoctorTests(unittest.TestCase):
    def test_reports_every_check_and_counts_failures(self):
        def broken(_args):
            raise RuntimeError('image vpngate-gateway not built')

        out = io.StringIO()
        failed = doctor.run_checks(SimpleNamespace(), [('ok-check', lambda _: 'fine'),
                                                       ('images', broken)], out)
        self.assertEqual(failed, 1)
        self.assertIn('ok    ok-check', out.getvalue())
        self.assertIn('FAIL  images       image vpngate-gateway not built', out.getvalue())

    def test_state_dir_must_be_private(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            path.chmod(0o755)
            with self.assertRaisesRegex(RuntimeError, '0700'):
                doctor.check_state(SimpleNamespace(state_dir=path))
            path.chmod(0o700)
            self.assertEqual(doctor.check_state(SimpleNamespace(state_dir=path)), str(path))


if __name__ == '__main__':
    unittest.main()


class ServiceExitCodeTests(unittest.TestCase):
    def test_startup_without_a_qualified_exit_is_retryable(self):
        from vpngate_bridge import service
        argv = ['--state-dir', '/tmp/x', '--network', 'n', '--hostname', 'b.example.com',
                '--certificate', 'c', '--key', 'k']
        with patch.object(service, 'serve', side_effect=service.NoQualifiedExit('none')), \
                patch('signal.signal'):
            self.assertEqual(service.main(argv), service.EXIT_NO_QUALIFIED_EXIT)
        with patch.object(service, 'serve', side_effect=RuntimeError('boom')), \
                patch('signal.signal'):
            self.assertEqual(service.main(argv), 1)
