"""Stable, host-private TCP endpoints for replacing OpenVPN SOCKS backends."""
import asyncio
import base64
import ipaddress
import json
import logging
import os
import ssl
import subprocess
import tempfile
import threading
from pathlib import Path

from .bridge import Country
from .socks5 import is_exit_id, is_hostname, vpngate_slot_country


class UpstreamRefused(OSError):
    """The static SOCKS5 proxy refused the router's handshake or credentials."""


async def _read_exact(reader, count):
    data = await reader.readexactly(count)
    return data


class GatewayRouter:
    """GatewayPool publisher; sing-box must run on the same Linux host.

    Static SOCKS5 exits are fronted too: sing-box talks credential-less
    SOCKS5 to a stable private port and the router authenticates to the
    real proxy, so replacing a proxy never changes sing-box's config.
    """

    def __init__(self, host, manifest_path, *, max_connections=256, ssl_context=None):
        address = ipaddress.ip_address(host)
        if address.version != 4 or not address.is_private or address.is_unspecified or address.is_link_local:
            raise ValueError('a local private IPv4 bind address is required')
        if type(max_connections) is not int or max_connections < 1:
            raise ValueError('positive connection limit required')
        self.host, self.path, self.limit = str(address), Path(manifest_path), max_connections
        self._ssl_context = ssl.create_default_context() if ssl_context is None else ssl_context
        self._sources = {self.host}
        if not address.is_loopback:
            try:
                interfaces = json.loads(subprocess.check_output(['ip', '-j', '-4', 'address', 'show'], text=True, timeout=5))
                self._sources.update(str(ipaddress.IPv4Address(info['local']))
                                     for interface in interfaces for info in interface['addr_info']
                                     if info['family'] == 'inet')
            except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError):
                raise ValueError('cannot determine assigned local IPv4 addresses') from None
        self._servers, self._routes, self._ports, self._connections = {}, {}, {}, {}
        self._closed = False
        self._lock = threading.RLock()
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()

    def publish(self, routes):
        with self._lock:
            if self._closed:
                raise RuntimeError('gateway router is closed')
            return asyncio.run_coroutine_threadsafe(self._publish(dict(routes)), self._loop).result()

    def countries(self):
        with self._lock:
            if self._closed:
                return []
            return asyncio.run_coroutine_threadsafe(self._countries(), self._loop).result()

    async def _countries(self):
        return [Country(code, self.host, self._servers[code].sockets[0].getsockname()[1],
                        route.vless_port, route.hy2_port, route.country, tcp_only=route.kind == 'socks5')
                for code, route in sorted(self._routes.items())]

    async def _publish(self, routes):
        ports = dict(self._ports)
        for code, route in routes.items():
            if any(type(port) is not int or not 1 <= port <= 65535
                   for port in (route.socks_port, route.vless_port, route.hy2_port)):
                raise ValueError('invalid private country route')
            if route.kind == 'socks5':
                # The pool already requires a public host; here only the shape matters.
                try:
                    ipaddress.ip_address(route.socks_host)
                except ValueError:
                    if not is_hostname(route.socks_host):
                        raise ValueError('invalid SOCKS5 exit route') from None
                if (code != route.exit_id or not is_exit_id(code) or vpngate_slot_country(code) is not None
                        or route.socks_user is None or not route.socks_pass):
                    raise ValueError('invalid SOCKS5 exit route')
            else:
                address = ipaddress.ip_address(route.socks_host)
                if (vpngate_slot_country(code) != route.country or address.version != 4
                        or not address.is_private or address.is_unspecified or address.is_link_local):
                    raise ValueError('invalid private country route')
            pair = (route.vless_port, route.hy2_port)
            if code in ports and ports[code] != pair:
                raise ValueError('public country ports cannot change')
            ports[code] = pair
        assigned = [port for pair in ports.values() for port in pair]
        if len(set(assigned)) != len(assigned):
            raise ValueError('duplicate public country port')
        staged = {}
        try:
            if any(server.sockets[0].getsockname()[1] in assigned for server in self._servers.values()):
                raise ValueError('public port conflicts with an existing private listener')
            for code in routes.keys() - self._servers.keys():
                async def accept(reader, writer, country=code):
                    await self._relay(country, reader, writer)
                for _ in range(32):
                    server = await asyncio.start_server(accept, self.host, 0)
                    if server.sockets[0].getsockname()[1] not in assigned:
                        staged[code] = server
                        break
                    server.close()
                    await server.wait_closed()
                else:
                    raise OSError('could not allocate a nonconflicting private port')
            servers = {**self._servers, **staged}
            endpoints = {(self.host, server.sockets[0].getsockname()[1]) for server in servers.values()}
            if any((route.socks_host, route.socks_port) in endpoints for route in routes.values()):
                raise ValueError('recursive gateway route')
            manifest = {code: {'socks_host': self.host, 'socks_port': servers[code].sockets[0].getsockname()[1],
                               'vless_port': route.vless_port, 'hy2_port': route.hy2_port,
                               'server_ip': route.server_ip, 'exit_ip': route.exit_ip, 'country': route.country,
                               'kind': route.kind}
                        for code, route in sorted(routes.items())}
            self._write_manifest(manifest)
        except BaseException:
            for server in staged.values():
                server.close()
                await server.wait_closed()
            raise
        # Nothing awaits between committing the manifest and the in-memory targets.
        previous = self._routes
        self._servers.update(staged)
        self._ports, self._routes = ports, routes
        for writer, (code, upstream) in tuple(self._connections.items()):
            if previous.get(code) != routes.get(code):
                writer.close()
                if upstream is not None:
                    upstream.close()
        return await self._countries()

    def _write_manifest(self, countries):
        filename = None
        try:
            with tempfile.NamedTemporaryFile('w', dir=self.path.parent, prefix='.routes-', delete=False) as output:
                filename = output.name
                json.dump({'countries': countries}, output, sort_keys=True)
                output.write('\n')
                output.flush()
                os.fsync(output.fileno())
            os.replace(filename, self.path)
        finally:
            if filename and os.path.exists(filename):
                os.unlink(filename)

    async def _relay(self, code, reader, writer):
        upstream = None
        route = self._routes.get(code)
        try:
            # A private bind alone does not prevent routed LAN access to host addresses.
            peer = writer.get_extra_info('peername')[0]
            # Docker MASQUERADE can rewrite same-host traffic to another local NIC address.
            if peer not in self._sources:
                logging.warning('private gateway relay rejected nonlocal source %s', peer)
                return
            if route is None or len(self._connections) >= self.limit:
                return
            self._connections[writer] = (code, None)
            if route.kind == 'socks5' and getattr(route, 'proxy_scheme', 'socks5h') == 'https':
                remote_reader, upstream = await asyncio.wait_for(
                    self._https_handshake(route, reader, writer), timeout=10)
            else:
                remote_reader, upstream = await asyncio.wait_for(
                    asyncio.open_connection(route.socks_host, route.socks_port), timeout=10)
                if route.kind == 'socks5':
                    await asyncio.wait_for(
                        self._socks5_handshake(route, reader, writer, remote_reader, upstream), timeout=10)
            if self._routes.get(code) != route or writer.is_closing():
                return
            self._connections[writer] = (code, upstream)

            async def pump(source, destination):
                while True:
                    data = await source.read(65536)
                    if not data:
                        if destination.can_write_eof():
                            destination.write_eof()
                        return
                    destination.write(data)
                    await destination.drain()

            await asyncio.gather(pump(reader, upstream), pump(remote_reader, writer))
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, UnicodeDecodeError) as exc:
            logging.warning('private gateway relay failed: %s (errno=%s)', type(exc).__name__, getattr(exc, 'errno', None))
        finally:
            self._connections.pop(writer, None)
            writer.close()
            if upstream is not None:
                upstream.close()

    @staticmethod
    async def _socks5_handshake(route, reader, writer, remote_reader, upstream):
        """Answer sing-box's no-auth greeting, then log in to the proxy for it.

        Everything after the handshake (CONNECT/UDP requests and replies) is
        spliced untouched. The client is answered only once the proxy has
        accepted the credentials, so a refusal surfaces as a closed stream.
        """
        version, count = await _read_exact(reader, 2)
        methods = await _read_exact(reader, count)
        if version != 5 or 0 not in methods:
            writer.write(b'\x05\xff')
            await writer.drain()
            raise UpstreamRefused('client offered no usable SOCKS5 method')
        upstream.write(b'\x05\x01\x02')
        reply = await _read_exact(remote_reader, 2)
        if reply == b'\x05\x02':
            user, password = route.socks_user.encode(), route.socks_pass.encode()
            if not 1 <= len(user) <= 255 or not 1 <= len(password) <= 255:
                raise UpstreamRefused('SOCKS5 credentials out of range')
            upstream.write(b'\x01' + bytes([len(user)]) + user + bytes([len(password)]) + password)
            if await _read_exact(remote_reader, 2) != b'\x01\x00':
                raise UpstreamRefused('SOCKS5 proxy refused the credentials')
        elif reply != b'\x05\x00':
            raise UpstreamRefused('SOCKS5 proxy offered no usable method')
        writer.write(b'\x05\x00')
        await writer.drain()

    async def _https_handshake(self, route, reader, writer):
        """Translate sing-box's local SOCKS5 CONNECT into an HTTPS proxy CONNECT."""
        version, count = await _read_exact(reader, 2)
        methods = await _read_exact(reader, count)
        if version != 5 or 0 not in methods:
            writer.write(b'\x05\xff')
            await writer.drain()
            raise UpstreamRefused('client offered no usable SOCKS5 method')
        writer.write(b'\x05\x00')
        await writer.drain()

        ver, cmd, _, atyp = await _read_exact(reader, 4)
        if ver != 5:
            raise UpstreamRefused('invalid SOCKS5 request version')
        if cmd != 1:
            writer.write(b'\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00')
            await writer.drain()
            raise UpstreamRefused('HTTPS proxy supports TCP CONNECT only')
        if atyp == 1:
            target_host = str(ipaddress.IPv4Address(await _read_exact(reader, 4)))
        elif atyp == 3:
            length = (await _read_exact(reader, 1))[0]
            target_host = (await _read_exact(reader, length)).decode('ascii')
        elif atyp == 4:
            target_host = f'[{ipaddress.IPv6Address(await _read_exact(reader, 16))}]'
        else:
            writer.write(b'\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00')
            await writer.drain()
            raise UpstreamRefused('unsupported SOCKS5 address type')
        target_port = int.from_bytes(await _read_exact(reader, 2), 'big')
        if not 1 <= target_port <= 65535 or any(ord(ch) <= 32 for ch in target_host):
            raise UpstreamRefused('invalid CONNECT target')

        remote_reader, upstream = await asyncio.open_connection(
            route.socks_host, route.socks_port,
            ssl=self._ssl_context, server_hostname=route.socks_host,
        )
        try:
            credentials = base64.b64encode(
                f'{route.socks_user}:{route.socks_pass}'.encode('utf-8')).decode('ascii')
            authority = f'{target_host}:{target_port}'
            connect_req = (
                f'CONNECT {authority} HTTP/1.1\r\n'
                f'Host: {authority}\r\n'
                f'Proxy-Authorization: Basic {credentials}\r\n\r\n'
            ).encode('ascii')
            upstream.write(connect_req)
            await upstream.drain()
            raw_headers = await remote_reader.readuntil(b'\r\n\r\n')
            if len(raw_headers) > 16384:
                raise UpstreamRefused('HTTPS proxy response header too large')
            status_line = raw_headers.split(b'\r\n', 1)[0].decode('ascii', 'replace')
            parts = status_line.split(' ', 2)
            if len(parts) < 2 or not parts[0].startswith('HTTP/1.') or parts[1] != '200':
                writer.write(b'\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00')
                await writer.drain()
                raise UpstreamRefused('HTTPS proxy rejected CONNECT')
        except BaseException:
            upstream.close()
            raise
        writer.write(b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00')
        await writer.drain()
        return remote_reader, upstream

    async def _shutdown(self):
        self._routes.clear()
        for server in self._servers.values():
            server.close()
        # Cancel the relay tasks first: on Python 3.12 server.wait_closed()
        # waits until every active connection is dropped, so awaiting it
        # before cancelling the relays deadlocks whenever a client is
        # connected (on 3.11 it returned at once, which hid the ordering).
        # The relays close their writers in their finally blocks, so after
        # the gather the servers have no active connections left.
        tasks = asyncio.all_tasks(self._loop) - {asyncio.current_task()}
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for server in self._servers.values():
            await server.wait_closed()

    def close(self):
        with self._lock:
            if self._closed:
                return
            try:
                self._write_manifest({})
            finally:
                asyncio.run_coroutine_threadsafe(self._shutdown(), self._loop).result()
                self._closed = True
                self._loop.call_soon_threadsafe(self._loop.stop)
                self._thread.join()
                self._loop.close()
