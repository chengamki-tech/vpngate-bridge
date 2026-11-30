import asyncio
import base64
import json
import os
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

from vpngate_bridge.bridge import Client, build_config
from vpngate_bridge.pool import ActiveRoute
from vpngate_bridge.router import GatewayRouter


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(65536)
            if not data:
                return
            self.request.sendall(self.server.prefix + data)


class Socks5Upstream(socketserver.BaseRequestHandler):
    """A static SOCKS5 proxy that demands RFC 1929 credentials, then echoes."""

    def handle(self):
        read = lambda n: self.request.recv(n, socket.MSG_WAITALL)
        version, count = read(2)
        methods = read(count)
        self.server.greetings.append((version, methods))
        if 2 not in methods:
            self.request.sendall(b'\x05\xff')
            return
        self.request.sendall(b'\x05\x02')
        read(1)
        user = read(read(1)[0]).decode()
        password = read(read(1)[0]).decode()
        self.server.credentials.append((user, password))
        if (user, password) != self.server.expected:
            self.request.sendall(b'\x01\x01')
            return
        self.request.sendall(b'\x01\x00')
        while True:
            data = self.request.recv(65536)
            if not data:
                return
            self.request.sendall(self.server.prefix + data)


class RouterTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / 'routes.json'
        self.backends = []
        self.router = GatewayRouter(os.environ.get('VGB_ROUTER_TEST_HOST', '127.0.0.1'), self.path)

    def tearDown(self):
        self.router.close()
        for backend in self.backends:
            backend.shutdown()
            backend.server_close()
        self.directory.cleanup()

    def backend(self, prefix):
        backend = socketserver.ThreadingTCPServer(('127.0.0.1', 0), Echo)
        backend.daemon_threads = True
        backend.prefix = prefix
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        self.backends.append(backend)
        return backend.server_address[1]

    def socks5_upstream(self, prefix, user, password):
        upstream = socketserver.ThreadingTCPServer(('127.0.0.1', 0), Socks5Upstream)
        upstream.daemon_threads = True
        upstream.prefix, upstream.expected = prefix, (user, password)
        upstream.greetings, upstream.credentials = [], []
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        self.backends.append(upstream)
        return upstream

    def socks5_route(self, upstream, user, password, exit_id='us-tx-houston-01', exit_ip='8.8.4.4'):
        return ActiveRoute('US', '', exit_ip, '127.0.0.1', upstream.server_address[1], 41000, 41001,
                           exit_id=exit_id, kind='socks5', socks_user=user, socks_pass=password)

    @staticmethod
    def sing_box_handshake(connection):
        """What sing-box's credential-less SOCKS5 outbound sends first."""
        connection.sendall(b'\x05\x01\x00')
        return connection.recv(2)

    def test_socks5_exit_is_served_on_a_private_port_and_the_router_authenticates_upstream(self):
        upstream = self.socks5_upstream(b'a', 'proxy-user', 'sekret-pass')
        slot = self.router.publish({'us-tx-houston-01': self.socks5_route(upstream, 'proxy-user', 'sekret-pass')})[0]
        with socket.create_connection((slot.socks_host, slot.socks_port), timeout=2) as connection:
            self.assertEqual(self.sing_box_handshake(connection), b'\x05\x00')
            connection.sendall(b'CONNECT-request')
            self.assertEqual(connection.recv(100), b'aCONNECT-request')
        self.assertEqual(upstream.credentials, [('proxy-user', 'sekret-pass')])
        self.assertEqual(upstream.greetings, [(5, b'\x02')], 'upstream must see only the router\'s own greeting')
        self.assertNotIn('sekret-pass', self.path.read_text())
        self.assertTrue(slot.tcp_only, 'static SOCKS5 proxies rarely relay UDP; keep the outbound TCP-only')

    def test_swapping_a_socks5_exit_changes_nothing_sing_box_sees_and_only_redirects_new_streams(self):
        first = self.socks5_upstream(b'a', 'user-a', 'pass-a')
        second = self.socks5_upstream(b'b', 'user-b', 'pass-b')
        before = self.router.publish({'us-tx-houston-01': self.socks5_route(first, 'user-a', 'pass-a')})
        clients = [Client('alice@example.com', '11111111-1111-4111-8111-111111111111', 'p' * 16)]
        # Production binds the Docker bridge's private address; build_config rejects loopback.
        config = lambda exits: build_config([replace(e, socks_host='172.18.0.1') for e in exits],
                                            clients, '/cert.pem', '/key.pem')
        with socket.create_connection((before[0].socks_host, before[0].socks_port), timeout=2) as existing:
            self.sing_box_handshake(existing)
            existing.sendall(b'one')
            self.assertEqual(existing.recv(100), b'aone')
            after = self.router.publish({'us-tx-houston-01': self.socks5_route(second, 'user-b', 'pass-b',
                                                                                 exit_ip='1.1.1.1')})
            self.assertEqual(existing.recv(100), b'', 'in-flight streams of the swapped exit are closed')
        self.assertEqual(after, before, 'the exit list sing-box is built from must not change on a swap')
        self.assertEqual(config(after), config(before), 'sing-box needs no rebuild or reload for a swap')
        with socket.create_connection((after[0].socks_host, after[0].socks_port), timeout=2) as connection:
            self.sing_box_handshake(connection)
            connection.sendall(b'two')
            self.assertEqual(connection.recv(100), b'btwo')
        self.assertEqual(second.credentials, [('user-b', 'pass-b')])

    def test_socks5_upstream_rejecting_credentials_closes_the_client_without_leaking_them(self):
        upstream = self.socks5_upstream(b'a', 'right', 'right-pass')
        slot = self.router.publish({'us-tx-houston-01': self.socks5_route(upstream, 'wrong', 'wrong-pass')})[0]
        with self.assertLogs(level='WARNING') as logs:
            with socket.create_connection((slot.socks_host, slot.socks_port), timeout=2) as connection:
                connection.sendall(b'\x05\x01\x00')
                self.assertEqual(connection.recv(100), b'')
        self.assertNotIn('wrong-pass', '\n'.join(logs.output))

    def test_replacement_retains_endpoint_and_closes_old_streams_without_restarting_clients(self):
        first = ActiveRoute('JP', '8.8.8.8', '8.8.4.4', '127.0.0.1', self.backend(b'a'), 20000, 20001)
        second = replace(first, server_ip='1.1.1.1', socks_port=self.backend(b'b'))
        country = self.router.publish({'JP': first})[0]
        endpoint = (country.socks_host, country.socks_port)
        with socket.create_connection(endpoint, timeout=2) as existing:
            existing.sendall(b'first')
            self.assertEqual(existing.recv(100), b'afirst')
            self.assertEqual(self.router.publish({'JP': second}), [country])
            self.assertEqual(existing.recv(100), b'')
        with socket.create_connection(endpoint, timeout=2) as connection:
            connection.sendall(b'next')
            self.assertEqual(connection.recv(100), b'bnext')
        self.assertEqual(json.loads(self.path.read_text())['countries']['JP']['server_ip'], '1.1.1.1')
        self.router.publish({})
        with socket.create_connection(endpoint, timeout=2) as connection:
            self.assertEqual(connection.recv(100), b'')
        self.assertEqual(self.router.publish({'JP': first}), [country])

    def test_manifest_failure_and_invalid_update_keep_the_old_backend(self):
        first = ActiveRoute('JP', '8.8.8.8', '8.8.4.4', '127.0.0.1', self.backend(b'a'), 20000, 20001)
        country = self.router.publish({'JP': first})[0]
        before = self.path.read_bytes()
        with patch.object(self.router, '_write_manifest', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                self.router.publish({'JP': replace(first, socks_port=self.backend(b'b'))})
        for bad in (replace(first, vless_port=30000), replace(first, socks_host='8.8.8.8'),
                    replace(first, socks_host=country.socks_host, socks_port=country.socks_port)):
            with self.assertRaises(ValueError):
                self.router.publish({'JP': bad})
        self.assertEqual(self.path.read_bytes(), before)
        with socket.create_connection((country.socks_host, country.socks_port), timeout=2) as connection:
            connection.sendall(b'still-live')
            self.assertEqual(connection.recv(100), b'astill-live')

    def test_private_endpoint_rejects_nonlocal_sources_and_close_is_terminal(self):
        first = ActiveRoute('JP', '8.8.8.8', '8.8.4.4', '127.0.0.1', self.backend(b'a'), 20000, 20001)
        country = self.router.publish({'JP': first})[0]
        writer = Mock()
        writer.get_extra_info.return_value = ('127.0.0.2', 12345)
        asyncio.run(self.router._relay('JP', Mock(), writer))
        writer.close.assert_called_once()
        self.router.close()
        self.assertEqual(json.loads(self.path.read_text()), {'countries': {}})
        with self.assertRaises(RuntimeError):
            self.router.publish({'JP': first})

    def test_connection_cap_and_manifest_failure_do_not_prevent_shutdown(self):
        self.router.limit = 1
        first = ActiveRoute('JP', '8.8.8.8', '8.8.4.4', '127.0.0.1', self.backend(b'a'), 20000, 20001)
        country = self.router.publish({'JP': first})[0]
        endpoint = (country.socks_host, country.socks_port)
        with socket.create_connection(endpoint, timeout=2) as existing:
            existing.sendall(b'open')
            self.assertEqual(existing.recv(100), b'aopen')
            with socket.create_connection(endpoint, timeout=2) as extra:
                self.assertEqual(extra.recv(100), b'')
            with patch.object(self.router, '_write_manifest', side_effect=OSError('disk full')):
                with self.assertRaises(OSError):
                    self.router.close()
            self.assertEqual(existing.recv(100), b'')
        with self.assertRaises(OSError):
            socket.create_connection(endpoint, timeout=2)

    def test_linux_nat_accepts_only_exact_addresses_assigned_to_the_host(self):
        interfaces = [{'addr_info': [{'family': 'inet', 'local': address} for address in
                                     ('127.0.0.1', '172.17.0.1', '10.1.0.209')]}]
        with patch('vpngate_bridge.router.subprocess.check_output', return_value=json.dumps(interfaces)):
            router = GatewayRouter('172.17.0.1', self.path)
        try:
            router._routes['JP'] = ActiveRoute('JP', '8.8.8.8', '8.8.4.4', '172.17.0.2', 1080, 20000, 20001)
            writer = Mock()
            writer.get_extra_info.return_value = ('10.1.0.209', 12345)
            with patch('vpngate_bridge.router.asyncio.open_connection', new_callable=AsyncMock,
                       side_effect=OSError('backend unavailable')) as connect:
                asyncio.run(router._relay('JP', Mock(), writer))
                connect.assert_awaited_once_with('172.17.0.2', 1080)
                connect.reset_mock()
                writer.get_extra_info.return_value = ('10.1.0.210', 12345)
                asyncio.run(router._relay('JP', Mock(), writer))
                connect.assert_not_awaited()
        finally:
            router.close()

    def test_https_proxy_exit_bridges_socks5_connect_over_tls_and_handles_auth_failure(self):
        cert = Path(self.directory.name) / 'cert.pem'
        key = Path(self.directory.name) / 'key.pem'
        subprocess.run(
            ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
             '-keyout', str(key), '-out', str(cert),
             '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
        client_ctx = ssl.create_default_context(cafile=str(cert))

        observed = []

        class HttpsProxy(socketserver.BaseRequestHandler):
            def handle(self):
                with server_ctx.wrap_socket(self.request, server_side=True) as tls_sock:
                    buf = b''
                    while b'\r\n\r\n' not in buf:
                        chunk = tls_sock.recv(4096)
                        if not chunk:
                            return
                        buf += chunk
                    observed.append(buf.decode('ascii', 'replace'))
                    expected_auth = base64.b64encode(b'proxy-user:sekret-https').decode('ascii')
                    if f'Proxy-Authorization: Basic {expected_auth}' not in observed[-1]:
                        tls_sock.sendall(b'HTTP/1.1 407 Proxy Authentication Required\r\n\r\n')
                        return
                    tls_sock.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                    while True:
                        data = tls_sock.recv(65536)
                        if not data:
                            return
                        tls_sock.sendall(b'https:' + data)

        proxy = socketserver.ThreadingTCPServer(('127.0.0.1', 0), HttpsProxy)
        proxy.daemon_threads = True
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        self.backends.append(proxy)

        router = GatewayRouter(
            os.environ.get('VGB_ROUTER_TEST_HOST', '127.0.0.1'),
            Path(self.directory.name) / 'https-routes.json',
            ssl_context=client_ctx,
        )
        try:
            good_route = ActiveRoute(
                'US', '8.8.8.8', '8.8.4.4', 'localhost', proxy.server_address[1],
                42000, 42001, exit_id='us-wa-seattle-01', kind='socks5',
                socks_user='proxy-user', socks_pass='sekret-https', proxy_scheme='https',
            )
            slot = router.publish({'us-wa-seattle-01': good_route})[0]
            with socket.create_connection((slot.socks_host, slot.socks_port), timeout=2) as conn:
                self.assertEqual(self.sing_box_handshake(conn), b'\x05\x00')
                # SOCKS5 CONNECT to 93.184.216.34:443
                conn.sendall(b'\x05\x01\x00\x01' + socket.inet_aton('93.184.216.34') + (443).to_bytes(2, 'big'))
                self.assertEqual(conn.recv(10), b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00')
                conn.sendall(b'hello-tls')
                self.assertEqual(conn.recv(100), b'https:hello-tls')
            self.assertIn('CONNECT 93.184.216.34:443 HTTP/1.1', observed[0])

            bad_route = replace(good_route, socks_pass='wrong-sekret-pass')
            router.publish({'us-wa-seattle-01': bad_route})
            with self.assertLogs(level='WARNING') as logs:
                with socket.create_connection((slot.socks_host, slot.socks_port), timeout=2) as conn:
                    self.assertEqual(self.sing_box_handshake(conn), b'\x05\x00')
                    conn.sendall(b'\x05\x01\x00\x01' + socket.inet_aton('93.184.216.34') + (443).to_bytes(2, 'big'))
                    self.assertEqual(conn.recv(10)[:2], b'\x05\x01')
                    self.assertEqual(conn.recv(100), b'')
            self.assertNotIn('wrong-sekret-pass', '\n'.join(logs.output))
        finally:
            router.close()
