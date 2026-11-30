"""Unified command-line interface for vpngate-bridge."""
import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import __version__
from .gateway_api import DEFAULT_EXITS_PER_COUNTRY, DEFAULT_PORT, DEFAULT_TOKEN_FILE, load_or_create_token


def _api_request(base_url, token, method, path, body=None, timeout=15):
    data = None if body is None else json.dumps(body).encode('utf-8')
    headers = {
        'Authorization': 'Bearer ' + token,
        'Accept': 'application/json',
        'User-Agent': f'vpngate-bridge/{__version__}',
    }
    if data is not None:
        headers['Content-Type'] = 'application/json'
    request = urllib.request.Request(base_url.rstrip('/') + path, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, json.loads(response.read().decode('utf-8'))
    except urllib.error.HTTPError as exc:
        payload = exc.read().decode('utf-8', 'replace')
        try:
            return exc.code, json.loads(payload)
        except ValueError:
            return exc.code, {'error': f'http_{exc.code}'}
    except urllib.error.URLError as exc:
        raise RuntimeError(f'gateway management API unreachable ({exc.reason})') from None


def _wait_job(base_url, token, payload, *, poll_interval=1.0, timeout=1800):
    job_id = payload.get('jobId')
    if not job_id:
        return payload
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status, job = _api_request(base_url, token, 'GET', f'/jobs/{job_id}')
        if status != 200:
            raise RuntimeError(job.get('error', f'job status HTTP {status}'))
        state = job.get('status')
        if state == 'done':
            return job.get('result', {})
        if state == 'failed':
            raise RuntimeError(job.get('error', 'job_failed'))
        time.sleep(poll_interval)
    raise RuntimeError('timed out waiting for gateway job')


def _format_gateways(payload, out):
    gateways = payload.get('gateways', [])
    if not gateways:
        print('no gateways configured', file=out)
        return
    for gw in gateways:
        sources = ','.join(gw.get('sources', []))
        print(f"{gw['country']}  sources={sources}  target={gw.get('targetCount', 0)}", file=out)
        for ex in gw.get('exits', []):
            relay = f"relay {ex['relayHost']}:{ex['relayPort']}" if ex.get('relayHost') else 'no-relay'
            latency = f"{ex['latencyMs']}ms" if ex.get('latencyMs') is not None else '-'
            print(
                f"  {ex['exitId']}  {ex['status']}  {ex['kind']}  exit={ex.get('exitIp', '?')}  "
                f"vless={ex.get('vlessPort')}  hy2={ex.get('hy2Port')}  {latency}  {relay}",
                file=out,
            )


def _format_socks5_exits(payload, out):
    exits = payload.get('exits', [])
    if not exits:
        print('no static proxy exits configured', file=out)
        return
    for ex in exits:
        scheme = ex.get('scheme', 'socks5h')
        state = 'in-use' if ex.get('inUse') else 'idle'
        loc = '/'.join(part for part in (ex.get('region', ''), ex.get('city', '')) if part) or '-'
        hint = ex.get('hintExitIp') or '-'
        print(f"{ex['id']}  {ex['country']}  {loc}  {scheme}://{ex['host']}:{ex['port']}  hint={hint}  {state}", file=out)


def _format_vpngate_servers(payload, out):
    countries = payload.get('countries', {})
    print(f"{payload.get('totalServers', 0)} server(s) across {payload.get('totalCountries', len(countries))} country(s):", file=out)
    for country, servers in sorted(countries.items()):
        protos = sorted({p for srv in servers for p in srv.get('protocols', [])})
        proto_text = ','.join(protos) if protos else '-'
        print(f"  {country}  count={len(servers)}  protocols={proto_text}", file=out)


def _api_base(args):
    return f'http://127.0.0.1:{args.api_port}'


def _read_token(path):
    token_path = Path(path)
    if not token_path.exists():
        raise RuntimeError(f'gateway API token file not found: {token_path}')
    return load_or_create_token(token_path)


def _cmd_api(args, out=sys.stdout):
    base = _api_base(args)
    token = _read_token(args.token_file)
    if args.command == 'gateways':
        status, payload = _api_request(base, token, 'GET', '/gateways')
        if status != 200:
            raise RuntimeError(payload.get('error', f'HTTP {status}'))
        _format_gateways(payload, out)
        return 0
    if args.command == 'create-gateway':
        body = {'country': args.country.upper(), 'sources': args.sources, 'count': args.count}
        status, payload = _api_request(base, token, 'POST', '/gateways', body)
        if status not in (200, 201, 202):
            raise RuntimeError(payload.get('error', f'HTTP {status}'))
        result = _wait_job(base, token, payload) if status == 202 else payload
        _format_gateways({'gateways': [result]}, out)
        return 0
    if args.command == 'delete-gateway':
        country = urllib.parse.quote(args.country.upper(), safe='')
        status, payload = _api_request(base, token, 'DELETE', f'/gateways/{country}')
        if status != 200:
            raise RuntimeError(payload.get('error', f'HTTP {status}'))
        removed = ', '.join(payload.get('removed', [])) or 'none'
        print(f"removed gateway {payload.get('country', args.country.upper())} (exits: {removed})", file=out)
        return 0
    if args.command == 'swap-exit':
        country = urllib.parse.quote(args.country.upper(), safe='')
        exit_id = urllib.parse.quote(args.exit_id, safe='')
        status, payload = _api_request(base, token, 'POST', f'/gateways/{country}/exits/{exit_id}/swap', {})
        if status not in (200, 202):
            raise RuntimeError(payload.get('error', f'HTTP {status}'))
        result = _wait_job(base, token, payload) if status == 202 else payload
        print(f"swapped {result.get('exitId', args.exit_id)} -> exit {result.get('exitIp', '?')}", file=out)
        return 0
    if args.command in ('enable-exit', 'disable-exit'):
        enable = args.command == 'enable-exit'
        country = urllib.parse.quote(args.country.upper(), safe='')
        exit_id = urllib.parse.quote(args.exit_id, safe='')
        status, payload = _api_request(
            base, token, 'POST', f'/gateways/{country}/exits/{exit_id}/enable', {'enable': enable}
        )
        if status not in (200, 202):
            raise RuntimeError(payload.get('error', f'HTTP {status}'))
        result = _wait_job(base, token, payload) if status == 202 else payload
        print(f"{result.get('exitId', args.exit_id)}: {result.get('status', 'ok')}", file=out)
        return 0
    if args.command == 'socks5-list':
        status, payload = _api_request(base, token, 'GET', '/socks5-exits')
        if status != 200:
            raise RuntimeError(payload.get('error', f'HTTP {status}'))
        _format_socks5_exits(payload, out)
        return 0
    if args.command == 'vpngate-servers':
        status, payload = _api_request(base, token, 'GET', '/vpngate/servers', timeout=30)
        if status != 200:
            raise RuntimeError(payload.get('error', f'HTTP {status}'))
        _format_vpngate_servers(payload, out)
        return 0
    raise RuntimeError(f'unknown command: {args.command}')


def main(argv=None, out=sys.stdout, err=sys.stderr):
    raw = list(sys.argv[1:] if argv is None else argv)
    passthrough = {
        'scan': ('vpngate_bridge.__main__', 'main'),
        'serve': ('vpngate_bridge.service', 'main'),
        'doctor': ('vpngate_bridge.doctor', 'main'),
        'links': ('vpngate_bridge.links', 'main'),
        'users': ('vpngate_bridge.setup_panel', 'main'),
        'reconcile': ('vpngate_bridge.reconcile', 'main'),
    }
    if raw and raw[0] in passthrough:
        module_name, fn_name = passthrough[raw[0]]
        mod = __import__(module_name, fromlist=[fn_name])
        if raw[0] == 'users' and '--list' not in raw[1:]:
            return getattr(mod, fn_name)(['--list', *raw[1:]])
        return getattr(mod, fn_name)(raw[1:])

    parser = argparse.ArgumentParser(prog='vpngate-bridge', description='VPNGate Bridge CLI')
    parser.add_argument('-V', '--version', action='store_true', help='print version and exit')
    sub = parser.add_subparsers(dest='command')

    sub.add_parser('version', help='print version and exit')

    def add_api_flags(p):
        p.add_argument('--api-port', type=int, default=DEFAULT_PORT, help='loopback gateway API port')
        p.add_argument('--token-file', type=Path, default=Path(DEFAULT_TOKEN_FILE), help='Bearer token file')

    add_api_flags(sub.add_parser('gateways', help='list managed country gateways'))
    p_create = sub.add_parser('create-gateway', help='create a country gateway')
    p_create.add_argument('country', help='two-letter country code, e.g. US')
    p_create.add_argument('--sources', choices=('both', 'vpngate', 'socks5'), default='both')
    p_create.add_argument('--count', type=int, default=DEFAULT_EXITS_PER_COUNTRY)
    add_api_flags(p_create)

    p_del = sub.add_parser('delete-gateway', help='remove a country gateway')
    p_del.add_argument('country', help='two-letter country code')
    add_api_flags(p_del)

    p_swap = sub.add_parser('swap-exit', help='replace one exit with a same-country standby')
    p_swap.add_argument('country', help='two-letter country code')
    p_swap.add_argument('exit_id', help='exit id, e.g. JP or us-wa-tukwila-01')
    add_api_flags(p_swap)

    for cmd_name, help_text in (('enable-exit', 're-enable a disabled exit'),
                                ('disable-exit', 'disable an active exit')):
        p_toggle = sub.add_parser(cmd_name, help=help_text)
        p_toggle.add_argument('country', help='two-letter country code')
        p_toggle.add_argument('exit_id', help='exit id')
        add_api_flags(p_toggle)

    add_api_flags(sub.add_parser('socks5-list', help='list configured static SOCKS5/HTTPS exits'))
    add_api_flags(sub.add_parser('vpngate-servers', help='list real-time VPNGate servers from website + API'))

    for name, desc in (
        ('scan', 'run an evaluation scan (passes remaining args to vpngate_bridge)'),
        ('serve', 'run the Linux bridge service (passes remaining args to vpngate_bridge.service)'),
        ('doctor', 'run preflight checks'),
        ('links', 'print subscription links'),
        ('users', 'manage 3x-ui bridge clients'),
        ('reconcile', 'audit or reconcile lost accounting epochs'),
    ):
        sub.add_parser(name, help=desc)

    args = parser.parse_args(raw)
    if args.version or args.command == 'version':
        print(f'vpngate-bridge {__version__}', file=out)
        return 0
    if not args.command:
        parser.print_help(out)
        return 0
    try:
        return _cmd_api(args, out=out)
    except (RuntimeError, ValueError, OSError) as exc:
        print(f'vpngate-bridge: {exc}', file=err)
        return 1


if __name__ == '__main__':
    sys.exit(main())
