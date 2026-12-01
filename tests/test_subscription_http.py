import threading
import unittest
import urllib.request
import urllib.error
from unittest.mock import Mock, patch
from vpngate_bridge.panel import PanelClient
from vpngate_bridge.subscription_http import client_token, subscription_server, subscription_userinfo


class SubscriptionHttpTests(unittest.TestCase):
    def test_access_is_rechecked_and_failures_do_not_expose_credentials(self):
        client = PanelClient('alice', 'uuid', 'sub', True, 0, 1000, 100)
        secret = b'x' * 32
        authorize = Mock(return_value=[client])
        render = Mock(return_value='encoded-subscription')
        server = subscription_server(0, secret, authorize, render)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f'http://127.0.0.1:{server.server_port}/sub/' + client_token(secret, client)
        try:
            with urllib.request.urlopen(url) as response:
                self.assertEqual(response.read(), b'encoded-subscription')
                self.assertEqual(response.headers['Cache-Control'], 'no-store')
            authorize.return_value = []
            with self.assertRaises(urllib.error.HTTPError) as denied: urllib.request.urlopen(url)
            self.assertEqual(denied.exception.code, 404)
            authorize.side_effect = RuntimeError('meter unavailable')
            with self.assertRaises(urllib.error.HTTPError) as unavailable: urllib.request.urlopen(url)
            self.assertEqual(unavailable.exception.code, 503)
            self.assertEqual(render.call_count, 1)
        finally:
            server.shutdown()
            thread.join()
            server.server_close()

    def test_panel_subscription_path_matches_sub_id_and_sets_userinfo(self):
        client = PanelClient(
            'amki@example.com', 'uuid', 'amki', True,
            expiry_ms=2000000000123,
            total_bytes=107374182400,
            panel_bytes=43600000,
            panel_up=1234567,
            panel_down=42365433,
        )
        secret = b'x' * 32
        server = subscription_server(0, secret, lambda: [client], lambda name: f'nodes-for-{name}')
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f'http://127.0.0.1:{server.server_port}/1ya1w8i1dzn0lbt0/amki?flag=shadowrocket'
        missing_url = f'http://127.0.0.1:{server.server_port}/1ya1w8i1dzn0lbt0/unknown'
        try:
            with urllib.request.urlopen(url) as response:
                self.assertEqual(response.read(), b'nodes-for-amki@example.com')
                self.assertEqual(
                    response.headers['Subscription-Userinfo'],
                    'upload=1234567; download=42365433; total=107374182400; expire=2000000000',
                )
            with self.assertRaises(urllib.error.HTTPError) as missing:
                urllib.request.urlopen(missing_url)
            self.assertEqual(missing.exception.code, 404)
        finally:
            server.shutdown()
            thread.join()
            server.server_close()

    def test_subscription_userinfo_header_matches_panel_totals(self):
        client = PanelClient(
            'alice', 'uuid', 'sub', True,
            expiry_ms=2000000000123,
            total_bytes=107374182400,
            panel_bytes=43600000,
            panel_up=1234567,
            panel_down=42365433,
        )
        self.assertEqual(
            subscription_userinfo(client),
            'upload=1234567; download=42365433; total=107374182400; expire=2000000000',
        )
        secret = b'x' * 32
        server = subscription_server(0, secret, lambda: [client], lambda _: 'nodes')
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f'http://127.0.0.1:{server.server_port}/sub/' + client_token(secret, client)
        try:
            with urllib.request.urlopen(url) as response:
                self.assertEqual(
                    response.headers['Subscription-Userinfo'],
                    'upload=1234567; download=42365433; total=107374182400; expire=2000000000',
                )
        finally:
            server.shutdown()
            thread.join()
            server.server_close()

    def test_panel_subscription_path_matches_sub_id_and_sets_userinfo(self):
        client = PanelClient(
            'amki@example.com', 'uuid', 'amki', True,
            expiry_ms=2000000000123,
            total_bytes=107374182400,
            panel_bytes=43600000,
            panel_up=1234567,
            panel_down=42365433,
        )
        secret = b'x' * 32
        server = subscription_server(0, secret, lambda: [client], lambda name: f'nodes-for-{name}')
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f'http://127.0.0.1:{server.server_port}/1ya1w8i1dzn0lbt0/amki?flag=shadowrocket'
        missing_url = f'http://127.0.0.1:{server.server_port}/1ya1w8i1dzn0lbt0/unknown'
        try:
            with urllib.request.urlopen(url) as response:
                self.assertEqual(response.read(), b'nodes-for-amki@example.com')
                self.assertEqual(
                    response.headers['Subscription-Userinfo'],
                    'upload=1234567; download=42365433; total=107374182400; expire=2000000000',
                )
            with self.assertRaises(urllib.error.HTTPError) as missing:
                urllib.request.urlopen(missing_url)
            self.assertEqual(missing.exception.code, 404)
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
    def test_token_is_stable_for_identity_and_changes_when_subscription_rotates(self):
        a = PanelClient('alice', 'uuid', 'sub1', True, 0, 0, 0)
        b = PanelClient('alice', 'uuid', 'sub2', True, 0, 0, 0)
        self.assertEqual(client_token(b'x'*32, a), client_token(b'x'*32, a))
        self.assertNotEqual(client_token(b'x'*32, a), client_token(b'x'*32, b))
        with self.assertRaises(ValueError): subscription_server(0, b'short', lambda: [], lambda _: '')

    def test_expiry_during_render_does_not_return_credentials(self):
        client = PanelClient('alice', 'uuid', 'sub', True, 1000, 1000, 100)
        secret = b'x' * 32
        def render(_):
            client_clock[0] = 2
            return 'sensitive-credentials'
        client_clock = [.5]
        server = subscription_server(0, secret, lambda: [client], render)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with patch('vpngate_bridge.subscription_http.time.time', side_effect=lambda: client_clock[0]):
                url = f'http://127.0.0.1:{server.server_port}/sub/' + client_token(secret, client)
                with self.assertRaises(urllib.error.HTTPError) as denied: urllib.request.urlopen(url)
                self.assertEqual(denied.exception.code, 404)
                self.assertNotIn(b'sensitive-credentials', denied.exception.read())
        finally:
            server.shutdown()
            thread.join()
            server.server_close()

    def test_panel_subscription_path_matches_sub_id_and_sets_userinfo(self):
        client = PanelClient(
            'amki@example.com', 'uuid', 'amki', True,
            expiry_ms=2000000000123,
            total_bytes=107374182400,
            panel_bytes=43600000,
            panel_up=1234567,
            panel_down=42365433,
        )
        secret = b'x' * 32
        server = subscription_server(0, secret, lambda: [client], lambda name: f'nodes-for-{name}')
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f'http://127.0.0.1:{server.server_port}/1ya1w8i1dzn0lbt0/amki?flag=shadowrocket'
        missing_url = f'http://127.0.0.1:{server.server_port}/1ya1w8i1dzn0lbt0/unknown'
        try:
            with urllib.request.urlopen(url) as response:
                self.assertEqual(response.read(), b'nodes-for-amki@example.com')
                self.assertEqual(
                    response.headers['Subscription-Userinfo'],
                    'upload=1234567; download=42365433; total=107374182400; expire=2000000000',
                )
            with self.assertRaises(urllib.error.HTTPError) as missing:
                urllib.request.urlopen(missing_url)
            self.assertEqual(missing.exception.code, 404)
        finally:
            server.shutdown()
            thread.join()
            server.server_close()

    def test_subscription_userinfo_header_matches_panel_totals(self):
        client = PanelClient(
            'alice', 'uuid', 'sub', True,
            expiry_ms=2000000000123,
            total_bytes=107374182400,
            panel_bytes=43600000,
            panel_up=1234567,
            panel_down=42365433,
        )
        self.assertEqual(
            subscription_userinfo(client),
            'upload=1234567; download=42365433; total=107374182400; expire=2000000000',
        )
        secret = b'x' * 32
        server = subscription_server(0, secret, lambda: [client], lambda _: 'nodes')
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f'http://127.0.0.1:{server.server_port}/sub/' + client_token(secret, client)
        try:
            with urllib.request.urlopen(url) as response:
                self.assertEqual(
                    response.headers['Subscription-Userinfo'],
                    'upload=1234567; download=42365433; total=107374182400; expire=2000000000',
                )
        finally:
            server.shutdown()
            thread.join()
            server.server_close()

    def test_panel_subscription_path_matches_sub_id_and_sets_userinfo(self):
        client = PanelClient(
            'amki@example.com', 'uuid', 'amki', True,
            expiry_ms=2000000000123,
            total_bytes=107374182400,
            panel_bytes=43600000,
            panel_up=1234567,
            panel_down=42365433,
        )
        secret = b'x' * 32
        server = subscription_server(0, secret, lambda: [client], lambda name: f'nodes-for-{name}')
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f'http://127.0.0.1:{server.server_port}/1ya1w8i1dzn0lbt0/amki?flag=shadowrocket'
        missing_url = f'http://127.0.0.1:{server.server_port}/1ya1w8i1dzn0lbt0/unknown'
        try:
            with urllib.request.urlopen(url) as response:
                self.assertEqual(response.read(), b'nodes-for-amki@example.com')
                self.assertEqual(
                    response.headers['Subscription-Userinfo'],
                    'upload=1234567; download=42365433; total=107374182400; expire=2000000000',
                )
            with self.assertRaises(urllib.error.HTTPError) as missing:
                urllib.request.urlopen(missing_url)
            self.assertEqual(missing.exception.code, 404)
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
