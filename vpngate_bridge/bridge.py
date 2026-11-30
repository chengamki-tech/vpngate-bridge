"""Generate sing-box inbounds routed exclusively to private SOCKS gateways."""
import ipaddress
import re
import uuid
from dataclasses import dataclass
from pathlib import PurePosixPath

from .socks5 import is_exit_id, is_hostname, label_from_slug


@dataclass(frozen=True)
class Client:
    name: str
    uuid: str
    password: str


@dataclass(frozen=True)
class Exit:
    """One advertised exit: a VPNGate relay or a static SOCKS5 proxy.

    socks_user/socks_pass are None for VPNGate exits and carry the proxy
    credentials for SOCKS5 exits; their presence is what selects the
    kind-aware host validation in build_config.
    """
    exit_id: str
    country: str
    label: str
    socks_host: str
    socks_port: int
    vless_port: int
    hy2_port: int
    socks_user: str = None
    socks_pass: str = None
    tcp_only: bool = False


@dataclass(frozen=True)
class Country:
    """A routed VPNGate slot; code is its exit id (``JP``, ``jp-vg-02``)."""
    code: str
    socks_host: str
    socks_port: int
    vless_port: int
    hy2_port: int
    country: str = None
    tcp_only: bool = False

    def as_exit(self):
        return Exit(self.code, self.country or self.code, label_from_slug(self.code), self.socks_host,
                    self.socks_port, self.vless_port, self.hy2_port, tcp_only=self.tcp_only)


def build_config(countries, clients, certificate_path, key_path, *, stats_port=10085):
    if not countries or not clients:
        raise ValueError('at least one country and authenticated client are required')
    if any(not isinstance(p, str) or not PurePosixPath(p).is_absolute() for p in (certificate_path, key_path)):
        raise ValueError('absolute TLS certificate and key paths required')
    names, ids, passwords = set(), set(), set()
    vless_users, hy2_users = [], []
    for user in clients:
        try:
            ident = str(uuid.UUID(user.uuid))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError('invalid client UUID') from exc
        if (not re.fullmatch(r'[A-Za-z0-9_.@-]{1,128}', user.name)
                or not isinstance(user.password, str) or len(user.password) < 16
                or user.name in names or ident in ids or user.password in passwords):
            raise ValueError('invalid or duplicate client credentials')
        names.add(user.name)
        ids.add(ident)
        passwords.add(user.password)
        vless_users.append({'name': user.name, 'uuid': ident})
        hy2_users.append({'name': user.name, 'password': user.password})
    if type(stats_port) is not int or not 1 <= stats_port <= 65535:
        raise ValueError('invalid stats port')
    exit_ids, ports = set(), {stats_port}
    inbounds, outbounds, rules = [], [], []
    tls = {'enabled': True, 'certificate_path': certificate_path, 'key_path': key_path}
    for entry in countries:
        exit = entry.as_exit() if isinstance(entry, Country) else entry
        if exit.socks_user is None:
            try:
                address = ipaddress.ip_address(exit.socks_host)
            except ValueError as exc:
                raise ValueError('SOCKS host must be a private IPv4 address') from exc
            if (not re.fullmatch(r'[A-Z]{2}', exit.country) or address.version != 4
                    or not address.is_private or address.is_loopback or address.is_link_local):
                raise ValueError('invalid country or gateway address')
            server = str(address)
        else:
            try:
                address = ipaddress.ip_address(exit.socks_host)
            except ValueError:
                if not is_hostname(exit.socks_host):
                    raise ValueError('SOCKS5 host must be a public address or hostname')
                server = exit.socks_host
            else:
                if not address.is_global:
                    raise ValueError('SOCKS5 host must be a public address or hostname')
                server = str(address)
            if not re.fullmatch(r'[A-Z]{2}', exit.country):
                raise ValueError('invalid country')
            if not exit.socks_pass:
                raise ValueError('SOCKS5 exit requires credentials')
        if not is_exit_id(exit.exit_id) or exit.exit_id in exit_ids:
            raise ValueError('invalid or duplicate exit id')
        for port in (exit.socks_port, exit.vless_port, exit.hy2_port):
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError('invalid port')
        if exit.vless_port == exit.hy2_port or ports.intersection((exit.vless_port, exit.hy2_port)):
            raise ValueError('duplicate public port')
        exit_ids.add(exit.exit_id)
        ports.update((exit.vless_port, exit.hy2_port))
        tag = exit.exit_id
        inbounds.extend([
            {'type': 'vless', 'tag': 'vless-' + tag, 'listen': '0.0.0.0', 'listen_port': exit.vless_port,
             'users': vless_users, 'tls': tls, 'transport': {'type': 'ws', 'path': '/ws'}},
            {'type': 'hysteria2', 'tag': 'hy2-' + tag, 'listen': '0.0.0.0', 'listen_port': exit.hy2_port,
             'users': hy2_users, 'tls': tls},
        ])
        outbound = {'type': 'socks', 'tag': 'socks-' + tag, 'server': server,
                    'server_port': exit.socks_port, 'version': '5'}
        if exit.socks_user is not None or exit.tcp_only:
            # Static SOCKS5 providers rarely relay UDP; keep them TCP-only.
            # VPNGate gateways relay UDP ASSOCIATE through their tunnel.
            outbound['network'] = 'tcp'
        if exit.socks_user is not None:
            outbound['username'] = exit.socks_user
            outbound['password'] = exit.socks_pass
        outbounds.append(outbound)
        rules.append({'inbound': ['vless-' + tag, 'hy2-' + tag], 'outbound': 'socks-' + tag})
    rules.append({'action': 'reject'})
    return {'inbounds': inbounds, 'outbounds': outbounds, 'route': {'rules': rules},
            'experimental': {'v2ray_api': {'listen': f'127.0.0.1:{stats_port}',
                                            'stats': {'enabled': True, 'users': sorted(names)}}}}
