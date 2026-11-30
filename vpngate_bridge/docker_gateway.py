"""Start disposable OpenVPN gateways on a Linux Docker bridge network."""
import ipaddress
import logging
import math
import os
import re
import socket
import subprocess
import tempfile
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from .openvpn import safe_config
from .probe import ProbeError

INSTANCE_LABEL = 'org.vpngate-bridge.instance'


class GatewayError(Exception):
    """Docker infrastructure failed; the scan must stop."""


def _docker(*args, timeout=20):
    try:
        result = subprocess.run(['docker', *args], check=True, capture_output=True, text=True, timeout=timeout)
        return result.stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise GatewayError('Docker command failed: ' + args[0]) from exc


def _missing_container(cause):
    """True when a failed docker call means the container is simply gone.

    Docker's error text is not case-stable across versions: Docker 29
    prints "error: no such object: ..." (lowercase), older releases print
    "Error: No such object: ...". Match case-insensitively so a removed
    container is never mistaken for a Docker failure.
    """
    if not isinstance(cause, subprocess.CalledProcessError) or cause.stderr is None:
        return False
    text = cause.stderr.lower()
    return 'no such object' in text or 'no such container' in text


def _remove_owned(name, label='org.vpngate-bridge.probe'):
    try:
        owner = _docker('inspect', '--format', '{{index .Config.Labels "' + label + '"}}', name)
    except GatewayError as exc:
        if _missing_container(exc.__cause__):
            return
        raise
    if owner != name:
        raise GatewayError('refusing to remove container without matching ownership label')
    _docker('rm', '-f', name, timeout=20)


def _label(name, label):
    """Return one container label, or None when the container is gone."""
    try:
        return _docker('inspect', '--format', '{{index .Config.Labels "' + label + '"}}', name)
    except GatewayError as exc:
        if _missing_container(exc.__cause__):
            return None
        raise


class DirectGateway:
    """Null-opener for static SOCKS5 exits: no container, just the endpoint.

    Same open() protocol as DockerGateway, so the scanner can treat a
    configured proxy exactly like a disposable gateway. The endpoint itself
    is the exit; nothing is started or torn down.
    """

    @contextmanager
    def open(self, exit):
        yield f'{exit.proxy_host}:{exit.proxy_port}'


class DockerGateway:
    def __init__(self, network, image='vpngate-gateway', cpus=0.5, memory_mb=128, instance_id=None):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', network):
            raise ValueError('invalid Docker network')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/@-]*', image):
            raise ValueError('invalid Docker image')
        if instance_id is not None and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', instance_id):
            raise ValueError('invalid gateway instance id')
        if not isinstance(cpus, (int, float)) or not math.isfinite(cpus) or not 0 < cpus <= 64:
            raise ValueError('invalid CPU limit')
        if type(memory_mb) is not int or not 64 <= memory_mb <= 65536:
            raise ValueError('invalid memory limit')
        if _docker('network', 'inspect', '--format', '{{.Driver}}', network) != 'bridge':
            raise GatewayError('a Docker bridge network is required')
        self.network, self.image, self.cpus, self.memory_mb = network, image, cpus, memory_mb
        self.instance_id = instance_id

    def cleanup_orphans(self):
        """Remove only this instance's leftover gateways, never another instance's.

        A gateway is an orphan for this instance only when both labels agree:
        its probe label names the container itself, and its instance label
        matches this gateway's instance id. Without an instance id, no
        container can be attributed safely, so nothing is removed. A
        container that disappears or fails the label checks is skipped
        and logged, not deleted, so a mismatched container can never be
        removed by accident. Containers with no instance label at all are
        counted as legacy and logged, never deleted.
        """
        if self.instance_id is None:
            return 0
        names = [name for name in _docker('ps', '--format', '{{.Names}}',
                                          '--filter', 'label=' + INSTANCE_LABEL + '=' + self.instance_id).splitlines()
                 if name.strip()]
        removed = 0
        for name in names:
            if _label(name, INSTANCE_LABEL) != self.instance_id:
                logging.warning('skipping gateway container without matching instance label')
                continue
            try:
                _remove_owned(name)
            except GatewayError:
                logging.warning('skipping gateway container without matching ownership label')
                continue
            removed += 1
        # Containers created before this label existed, or by a scan without
        # an instance id, carry no instance label and therefore cannot be
        # attributed to any deployment. They are logged, never deleted here,
        # so a legacy container belonging to another instance is not
        # removed by mistake; an operator can review them instead.
        legacy = 0
        for name in [name for name in _docker('ps', '--format', '{{.Names}}',
                                              '--filter', 'label=org.vpngate-bridge.probe').splitlines()
                     if name.strip()]:
            try:
                label = _label(name, INSTANCE_LABEL)
            except GatewayError:
                continue
            if label in (None, '', '<no value>'):
                legacy += 1
        if legacy:
            logging.warning('found %d legacy gateway containers without instance label; not removed automatically', legacy)
        return removed

    @contextmanager
    def open(self, candidate):
        try:
            safe_config(candidate.config, candidate.ip)
        except ValueError as exc:
            raise ProbeError('invalid OpenVPN candidate') from exc
        name = 'vgb-probe-' + uuid.uuid4().hex
        with tempfile.TemporaryDirectory(prefix='vgb-') as directory:
            path = Path(directory) / 'client.ovpn'
            path.write_text(candidate.config, encoding='utf-8')
            os.chmod(path, 0o600)
            attempted = False
            try:
                attempted = True
                labels = ['--label', 'org.vpngate-bridge.probe=' + name]
                if self.instance_id is not None:
                    labels += ['--label', INSTANCE_LABEL + '=' + self.instance_id]
                _docker('run', '-d', '--name', name, *labels,
                        '--network', self.network, '--cap-add=NET_ADMIN', '--device=/dev/net/tun',
                        '--cpus', str(self.cpus), '--memory', f'{self.memory_mb}m', '--pids-limit', '128',
                        '--mount', f'type=bind,src={path},dst=/config/client.ovpn,readonly',
                        '-e', 'VPN_SERVER_IP=' + candidate.ip, self.image, timeout=30)
                template = '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'
                try:
                    ip = ipaddress.ip_address(_docker('inspect', '--format', template, name))
                except ValueError as exc:
                    raise GatewayError('gateway did not receive an IP address') from exc
                if ip.version != 4 or not ip.is_private or ip.is_loopback or ip.is_link_local:
                    raise GatewayError('gateway address is not a private IPv4 address')
                deadline = time.monotonic() + 35
                while time.monotonic() < deadline:
                    try:
                        with socket.create_connection((str(ip), 1080), timeout=.3):
                            break
                    except OSError:
                        time.sleep(.2)
                else:
                    raise ProbeError('gateway did not become ready within 35 seconds')
                yield f'{ip}:1080'
            finally:
                if attempted:
                    _remove_owned(name)
