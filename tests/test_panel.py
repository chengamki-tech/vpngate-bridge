import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch
from vpngate_bridge.panel import Panel, PanelError


class Handler(BaseHTTPRequestHandler):
    calls = []
    fail_clients_once = False
    clients = [{'id': 1, 'email': 'alice@example.com', 'uuid': 'bf000d23-0752-40b4-affe-68f7707a9661', 'subId': 'sub1', 'totalGB': 1000, 'expiryTime': 200000, 'enable': True, 'traffic': {'up': 100, 'down': 200, 'enable': True}}]
    def log_message(self, *args): pass
    def reply(self, body, status=200, headers=()):
        data = json.dumps(body).encode()
        self.send_response(status)
        for key, value in headers: self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)
    def do_POST(self):
        Handler.calls.append((self.path, json.loads(self.rfile.read(int(self.headers['Content-Length'])))))
        # The panel clears the anonymous session on login, so the CSRF
        # token minted before login is stale afterwards; later POSTs must
        # carry the token minted for the authenticated session.
        if self.path == '/prefix/login':
            # A fresh login uses the pre-login token; a re-login after the
            # session expired carries the token minted for the old session.
            # Either is accepted; the panel issues a fresh session cookie.
            pairs = (('csrf-test', 'session=preauth'), ('csrf-rotated', 'session=abc'))
            if (self.headers.get('X-CSRF-Token'), self.headers.get('Cookie')) not in pairs:
                self.reply({'success': False}, 403)
            else:
                self.reply({'success': True}, headers=[('Set-Cookie', 'session=abc; Path=/prefix/')])
            return
        expected_token, expected_cookie = 'csrf-rotated', 'session=abc'
        if self.headers.get('X-CSRF-Token') != expected_token or self.headers.get('Cookie') != expected_cookie:
            self.reply({'success': False}, 403)
        else:
            self.reply({'success': True}, headers=[('Set-Cookie', 'session=abc; Path=/prefix/')])
    def do_GET(self):
        Handler.calls.append((self.path, self.headers.get('Cookie')))
        if self.path == '/prefix/csrf-token':
            if self.headers.get('Cookie') == 'session=abc':
                self.reply({'success': True, 'obj': 'csrf-rotated'})
            else:
                self.reply({'success': True, 'obj': 'csrf-test'}, headers=[('Set-Cookie', 'session=preauth; Path=/prefix/')])
        elif self.path == '/prefix/panel/api/clients/list' and Handler.fail_clients_once:
            # The session died: the panel answers the first call after
            # expiry with 404, as the real panel does for unauthenticated
            # API calls.
            Handler.fail_clients_once = False
            self.reply({'success': False}, 404)
        elif self.path != '/prefix/panel/api/clients/list' or self.headers.get('Cookie') != 'session=abc':
            self.reply({'success': False}, 403)
        else: self.reply({'success': True, 'obj': Handler.clients})


class PanelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(('127.0.0.1', 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join()
        cls.server.server_close()
    def setUp(self):
        Handler.calls = []
        Handler.fail_clients_once = False
        Handler.clients = [{'id': 1, 'email': 'alice@example.com', 'uuid': 'bf000d23-0752-40b4-affe-68f7707a9661', 'subId': 'sub1', 'totalGB': 1000, 'expiryTime': 200000, 'enable': True, 'traffic': {'up': 100, 'down': 200, 'enable': True}}]
    def panel(self): return Panel(f'http://127.0.0.1:{self.server.server_port}/prefix/', 'admin', 'secret')
    def test_login_and_read_clients_using_session_cookie(self):
        panel = self.panel()
        panel.login(two_factor_code='123456')
        clients = panel.clients()
        self.assertEqual(Handler.calls[1][0], '/prefix/login')
        self.assertEqual(Handler.calls[1][1]['twoFactorCode'], '123456')
        # login() re-fetches the CSRF token for the authenticated session,
        # so the refresh GET lands between login and the client list.
        self.assertEqual(Handler.calls[2][0], '/prefix/csrf-token')
        self.assertEqual(Handler.calls[3][1], 'session=abc')
        self.assertTrue(clients[0].authorized(now_ms=100000, unreported_bridge_bytes=0))
        self.assertFalse(clients[0].authorized(now_ms=200000, unreported_bridge_bytes=0))
        self.assertFalse(clients[0].authorized(now_ms=100000, unreported_bridge_bytes=700))
        self.assertFalse(clients[0].authorized(now_ms=100000, unreported_bridge_bytes=None))

    def test_expired_session_relogs_in_and_retries(self):
        panel = self.panel()
        panel.login()
        Handler.fail_clients_once = True
        clients = panel.clients()
        self.assertEqual(len(clients), 1)
        # The dead session cost one 404, one fresh login, and one retry.
        logins = [call for call in Handler.calls if call[0] == '/prefix/login']
        self.assertEqual(len(logins), 2)
        lists = [call for call in Handler.calls if call[0] == '/prefix/panel/api/clients/list']
        self.assertEqual(len(lists), 2)
    def test_post_after_login_uses_rotated_csrf_token(self):
        panel = self.panel()
        panel.login()
        source = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
        panel.push_global_totals(source, {'alice@example.com': (1, 2)})
        path, body = Handler.calls[-1]
        self.assertEqual(path, '/prefix/panel/api/inbounds/pushClientTraffics')
        self.assertEqual(body['traffics'], [{'email': 'alice@example.com', 'up': 1, 'down': 2}])
    def test_reject_missing_traffic_or_duplicate_identity(self):
        panel = self.panel()
        panel.login()
        del Handler.clients[0]['traffic']
        with self.assertRaises(PanelError): panel.clients()
        Handler.clients[0]['traffic'] = {'up': 0, 'down': 0, 'enable': True}
        Handler.clients.append(dict(Handler.clients[0]))
        with self.assertRaises(PanelError): panel.clients()
    def test_reject_insecure_remote_url_and_unauthenticated_requests(self):
        with self.assertRaises(ValueError): Panel('http://example.com', 'u', 'p')
        with self.assertRaises(PanelError): self.panel().clients()

    def test_pushes_absolute_totals_without_adding_panel_counters(self):
        panel = self.panel()
        panel.login()
        source = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
        panel.push_global_totals(source, {'alice@example.com': (123, 456)})
        panel.push_global_totals(source, {'alice@example.com': (123, 456)})
        self.assertEqual(Handler.calls[-1], Handler.calls[-2])
        self.assertEqual(Handler.calls[-1][1], {'masterGuid': source, 'traffics': [{'email': 'alice@example.com', 'up': 123, 'down': 456}]})
        with self.assertRaises(ValueError): panel.push_global_totals(source, {'alice@example.com': (-1, 0)})
        with self.assertRaises(ValueError): panel.push_global_totals('invalid', {'alice@example.com': (1, 2)})

    def test_transient_503_and_network_errors_retry_before_succeeding(self):
        panel = Panel(f'http://127.0.0.1:{self.server.server_port}/prefix/', 'admin', 'secret',
                      transient_retries=2, retry_delay=0)
        panel.login()
        responses = [
            PanelError('panel network error'),
            PanelError('panel HTTP 503'),
            {'success': True, 'obj': Handler.clients},
        ]
        with patch.object(panel, '_request_once', side_effect=responses):
            clients = panel.clients()
        self.assertEqual([c.email for c in clients], ['alice@example.com'])
        with patch.object(panel, '_request_once', side_effect=PanelError('panel network error')):
            with self.assertRaises(PanelError):
                panel.clients()
