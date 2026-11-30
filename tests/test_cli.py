import base64
import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from vpngate_bridge import __version__
from vpngate_bridge.__main__ import main as scan_main
from vpngate_bridge.cli import main as cli_main
from vpngate_bridge.fetcher import Candidate
from vpngate_bridge.selection import Measurement


class _FakeApiHandler(BaseHTTPRequestHandler):
    token = 'test-token-secret'
    calls = []
    job_polls = 0

    def log_message(self, *args):
        pass

    def _reply(self, status, payload):
        body = json.dumps(payload).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self):
        return self.headers.get('Authorization') == 'Bearer ' + self.token

    def do_GET(self):
        if not self._authorized():
            return self._reply(401, {'error': 'unauthorized'})
        self.calls.append(('GET', self.path))
        if self.path == '/gateways':
            return self._reply(200, {'gateways': [{
                'country': 'JP', 'sources': ['vpngate'], 'targetCount': 1,
                'exits': [{'exitId': 'JP', 'status': 'active', 'kind': 'vpngate',
                           'exitIp': '8.8.4.4', 'vlessPort': 20000, 'hy2Port': 20001,
                           'latencyMs': 42.0, 'relayHost': '172.18.0.1', 'relayPort': 31080}],
            }]})
        if self.path == '/socks5-exits':
            return self._reply(200, {'exits': [{
                'id': 'us-wa-seattle-01', 'country': 'US', 'region': 'WA', 'city': 'seattle',
                'host': 'proxy.example.com', 'port': 8443, 'scheme': 'https',
                'hintExitIp': '1.0.0.1', 'inUse': True,
            }]})
        if self.path == '/vpngate/servers':
            return self._reply(200, {
                'totalServers': 3, 'totalCountries': 2,
                'countries': {
                    'JP': [{'ip': '8.8.8.8', 'protocols': ['udp', 'tcp']}],
                    'RU': [{'ip': '1.1.1.1', 'protocols': ['udp']}, {'ip': '9.9.9.9', 'protocols': ['tcp']}],
                },
            })
        if self.path == '/jobs/' + 'a' * 32:
            _FakeApiHandler.job_polls += 1
            if _FakeApiHandler.job_polls < 2:
                return self._reply(200, {'jobId': 'a' * 32, 'status': 'running'})
            return self._reply(200, {
                'jobId': 'a' * 32, 'status': 'done',
                'result': {'country': 'US', 'sources': ['socks5'], 'targetCount': 1, 'exits': []},
            })
        return self._reply(404, {'error': 'not_found'})

    def do_POST(self):
        if not self._authorized():
            return self._reply(401, {'error': 'unauthorized'})
        length = int(self.headers.get('Content-Length') or 0)
        body = json.loads(self.rfile.read(length).decode('utf-8')) if length else {}
        self.calls.append(('POST', self.path, body))
        if self.path == '/gateways':
            return self._reply(202, {'jobId': 'a' * 32, 'status': 'pending'})
        if self.path == '/gateways/US/exits/us-01/enable' and body == {'enable': False}:
            return self._reply(200, {'exitId': 'us-01', 'status': 'disabled'})
        if self.path == '/gateways/JP/exits/JP/swap':
            return self._reply(200, {'exitId': 'JP', 'exitIp': '9.9.9.9'})
        return self._reply(404, {'error': 'not_found'})

    def do_DELETE(self):
        if not self._authorized():
            return self._reply(401, {'error': 'unauthorized'})
        self.calls.append(('DELETE', self.path))
        if self.path == '/gateways/JP':
            return self._reply(200, {'country': 'JP', 'removed': ['JP']})
        return self._reply(404, {'error': 'not_found'})


class CliTests(unittest.TestCase):
    def test_scan_writes_candidate_manifest_without_vpn_config(self):
        candidate = Candidate('8.8.8.8', 'JP', 1, 1, 'secret-inline-vpn-config')
        measurement = Measurement('JP', 'JP', '8.8.4.4', False, (100,) * 3, 1000, 1)
        with tempfile.TemporaryDirectory() as directory, \
                patch('vpngate_bridge.__main__.fetch', return_value={'JP': [candidate]}), \
                patch('vpngate_bridge.__main__.DockerGateway'), \
                patch('vpngate_bridge.__main__.scan', return_value={'JP': (candidate, measurement)}):
            scan_main(['--network', 'private', '--state-dir', directory, '--max-countries', '1'])
            path = Path(directory) / 'scan-results.json'
            result = json.loads(path.read_text())
            self.assertEqual(result['status'], 'candidates-only')
            self.assertEqual(result['countries']['JP']['ports'], {'vless': 20000, 'hysteria2': 20001})
            self.assertNotIn('secret-inline-vpn-config', path.read_text())

    def test_cli_version_and_gateway_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            token_path = Path(directory) / 'api.token'
            token_path.write_text(_FakeApiHandler.token + '\n', encoding='ascii')
            os.chmod(token_path, 0o600)

            server = HTTPServer(('127.0.0.1', 0), _FakeApiHandler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(server.server_close)
            self.addCleanup(thread.join)
            self.addCleanup(server.shutdown)
            port_args = ['--api-port', str(server.server_port), '--token-file', str(token_path)]
            _FakeApiHandler.calls = []
            _FakeApiHandler.job_polls = 0

            out = io.StringIO()
            self.assertEqual(cli_main(['version'], out=out), 0)
            self.assertEqual(out.getvalue().strip(), f'vpngate-bridge {__version__}')

            out = io.StringIO()
            self.assertEqual(cli_main(['gateways', *port_args], out=out), 0)
            self.assertIn('JP  sources=vpngate', out.getvalue())
            self.assertIn('relay 172.18.0.1:31080', out.getvalue())

            out = io.StringIO()
            self.assertEqual(cli_main(['socks5-list', *port_args], out=out), 0)
            self.assertIn('https://proxy.example.com:8443', out.getvalue())

            out = io.StringIO()
            self.assertEqual(cli_main(['vpngate-servers', *port_args], out=out), 0)
            self.assertIn('3 server(s) across 2 country(s):', out.getvalue())
            self.assertIn('RU  count=2  protocols=tcp,udp', out.getvalue())

            out = io.StringIO()
            with patch('vpngate_bridge.cli.time.sleep'):
                self.assertEqual(cli_main(['create-gateway', 'us', '--sources', 'socks5', '--count', '1', *port_args], out=out), 0)
            self.assertIn('US  sources=socks5', out.getvalue())

            out = io.StringIO()
            self.assertEqual(cli_main(['disable-exit', 'us', 'us-01', *port_args], out=out), 0)
            self.assertIn('us-01: disabled', out.getvalue())

            out = io.StringIO()
            self.assertEqual(cli_main(['swap-exit', 'jp', 'JP', *port_args], out=out), 0)
            self.assertIn('swapped JP -> exit 9.9.9.9', out.getvalue())

            out = io.StringIO()
            self.assertEqual(cli_main(['delete-gateway', 'jp', *port_args], out=out), 0)
            self.assertIn('removed gateway JP', out.getvalue())

            err = io.StringIO()
            self.assertEqual(cli_main(['gateways', '--api-port', str(server.server_port),
                                       '--token-file', str(Path(directory) / 'missing.token')],
                                      out=io.StringIO(), err=err), 1)
            self.assertIn('token file not found', err.getvalue())
