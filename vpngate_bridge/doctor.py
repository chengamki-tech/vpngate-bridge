"""Preflight checks for the Linux service; prints one line per check.

Run it before starting the service (the installer and systemd unit do)
so that a missing image, network, tool, certificate or panel setting is
reported plainly instead of as a failure minutes into discovery.
"""
import argparse
import ipaddress
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

from .panel import Panel, PanelError, is_gateway_inbound


def _run(*command, timeout=20):
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        lines = (result.stderr or result.stdout).strip().splitlines()
        raise RuntimeError(lines[-1] if lines else 'command failed')
    return result.stdout.strip()


def check_platform(_args):
    if sys.platform != 'linux':
        raise RuntimeError('the service requires Linux')
    if sys.version_info < (3, 9):
        raise RuntimeError('Python 3.9+ required')
    return f'Linux, Python {sys.version.split()[0]}'


def check_tools(_args):
    missing = [tool for tool in ('docker', 'curl', 'ip', 'grpcurl') if shutil.which(tool) is None]
    if missing:
        raise RuntimeError('not on PATH: ' + ', '.join(missing))
    return 'docker, curl, ip, grpcurl'


def check_docker(_args):
    host = os.environ.get('DOCKER_HOST', '')
    context = _run('docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}')
    if (host and not host.startswith('unix://')) or not context.startswith('unix://'):
        raise RuntimeError('a local Docker Unix socket is required')
    return 'server ' + _run('docker', 'version', '--format', '{{.Server.Version}}')


def check_tun(_args):
    path = Path('/dev/net/tun')
    if not path.exists() or not stat.S_ISCHR(path.stat().st_mode):
        raise RuntimeError('/dev/net/tun missing (try: modprobe tun)')
    return '/dev/net/tun'


def check_images(args):
    for image in (args.gateway_image, args.bridge_image):
        try:
            _run('docker', 'image', 'inspect', '--format', '{{.Id}}', image)
        except RuntimeError:
            raise RuntimeError(f'image {image} not built') from None
    return f'{args.gateway_image}, {args.bridge_image}'


def check_network(args):
    try:
        addresses = _run('docker', 'network', 'inspect', '--format',
                         '{{range .IPAM.Config}}{{println .Gateway}}{{end}}', args.network)
    except RuntimeError:
        raise RuntimeError(f'Docker network {args.network} missing '
                           f'(docker network create {args.network})') from None
    if not any(line and ipaddress.ip_address(line).version == 4 for line in addresses.splitlines()):
        raise RuntimeError(f'Docker network {args.network} has no IPv4 gateway')
    return args.network


def check_certificate(args):
    for path in (args.certificate, args.key):
        if not path.is_file() or not os.access(path, os.R_OK):
            raise RuntimeError(f'{path} missing or unreadable')
    _run('openssl', 'x509', '-checkend', str(7 * 86400), '-noout', '-in', str(args.certificate))
    subject = _run('openssl', 'x509', '-noout', '-ext', 'subjectAltName', '-in', str(args.certificate))
    if args.hostname and f'DNS:{args.hostname}' not in subject:
        raise RuntimeError(f'certificate does not name {args.hostname}')
    return 'valid for at least 7 more days'


def check_state(args):
    path = args.state_dir
    if not path.exists():
        return 'will be created'
    if path.is_symlink() or stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise RuntimeError(f'{path} must be mode 0700 and not a symlink')
    return str(path)


def check_panel(_args):
    try:
        panel = Panel(os.environ['PANEL_URL'], os.environ['PANEL_USERNAME'], os.environ['PANEL_PASSWORD'])
    except KeyError as exc:
        raise RuntimeError(f'{exc.args[0]} not set') from None
    try:
        panel.login(two_factor_code=os.environ.get('PANEL_2FA_CODE') or None)
        inbounds, clients = panel.inbounds(), panel.clients()
    except PanelError as exc:
        raise RuntimeError(str(exc)) from None
    enabled = [row['remark'] or str(row['id']) for row in inbounds
               if row['enable'] and not is_gateway_inbound(row)]
    if enabled:
        raise RuntimeError('disable these 3x-ui inbounds (bridge-only panel): ' + ', '.join(enabled))
    if not clients:
        return 'reachable, but no client yet (vgb add-user NAME)'
    gateway = [row for row in inbounds if row['enable'] and is_gateway_inbound(row)]
    if gateway:
        return f'{len(clients)} client(s), {len(gateway)} gateway inbound(s) enabled'
    return f'{len(clients)} client(s), all inbounds disabled'


CHECKS = (('platform', check_platform), ('tools', check_tools), ('docker', check_docker),
          ('tun', check_tun), ('images', check_images), ('network', check_network),
          ('certificate', check_certificate), ('state', check_state), ('panel', check_panel))


def run_checks(args, checks=CHECKS, out=sys.stdout):
    failed = 0
    for name, check in checks:
        try:
            detail = check(args)
        except Exception as exc:  # noqa: BLE001 - every failure is reported, none is fatal here
            failed += 1
            detail = exc.args[0] if exc.args and isinstance(exc.args[0], str) else type(exc).__name__
            print(f'FAIL  {name:<12} {detail}', file=out)
        else:
            print(f'ok    {name:<12} {detail}', file=out)
    return failed


def main(argv=None):
    parser = argparse.ArgumentParser(description='Check that this host can run the bridge service')
    parser.add_argument('--network', default='vgb-private')
    parser.add_argument('--state-dir', type=Path, default=Path('/var/lib/vpngate-bridge'))
    parser.add_argument('--hostname')
    parser.add_argument('--certificate', type=Path, required=True)
    parser.add_argument('--key', type=Path, required=True)
    parser.add_argument('--gateway-image', default='vpngate-gateway')
    parser.add_argument('--bridge-image', default='vpngate-sing-box')
    parser.add_argument('--skip', action='append', default=[], choices=[name for name, _ in CHECKS])
    args = parser.parse_args(argv)
    failed = run_checks(args, [check for check in CHECKS if check[0] not in args.skip])
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
