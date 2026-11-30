"""Run the actual service with a bounded, live-discovered acceptance candidate set."""
import base64
import json
import logging
import os
import socket
import ssl
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.request
import uuid
from pathlib import Path
from unittest.mock import patch

from gateway.stack_live_check import exit_ip, outbound_from_link, udp_exit_ip
from vpngate_bridge.fetcher import fetch
from vpngate_bridge.panel import Panel, PanelError
from vpngate_bridge.meter import CounterLedger
from vpngate_bridge.service import NoQualifiedExit, parser, serve


BATCH_SIZE = 8
MAX_BATCHES = 6
MAX_BATCHES_PER_COUNTRY = 3
# A batch that yields no qualified candidate is a sampling failure, not an
# eligibility failure: the probe and score in vpngate_bridge still decide
# every candidate, and these batches change only which candidates are tried
# first. Retrying a later batch must never relax a rejection.
# Matched by type, not message text, so renaming a message cannot silently
# turn a sampling failure into an aborted acceptance run.
SCAN_FAILURES = (NoQualifiedExit,)


def ordered_batches(grouped, batch_size=BATCH_SIZE, max_batches=MAX_BATCHES,
                    max_batches_per_country=MAX_BATCHES_PER_COUNTRY):
    """Order acceptance candidates deterministically, in bounded batches.

    Countries are tried largest first, as before. Within a country,
    candidates are ordered by advertised speed, then uptime, then IP, so
    the most promising volunteers are probed first instead of a random
    eight. Ordering is not eligibility: probe() and score() still reject
    timeouts, mismatched exits, hosting exits and duplicate exits, and a
    failed batch only advances to the next batch.
    """
    if batch_size < 1 or max_batches < 1 or max_batches_per_country < 1:
        raise ValueError('batch limits must be positive')
    batches = []
    for country in sorted(grouped, key=lambda code: (-len(grouped[code]), code)):
        ordered = sorted(grouped[country],
                         key=lambda candidate: (-candidate.advertised_speed_bps,
                                                -candidate.uptime_ms, candidate.ip))
        for start in range(0, min(len(ordered), batch_size * max_batches_per_country), batch_size):
            batches.append((country, ordered[start:start + batch_size]))
            if len(batches) >= max_batches:
                return batches
    return batches


def _udp_diagnostics(route):
    """Isolate the failing UDP hop; prints no credentials or subscription data."""
    try:
        direct = udp_exit_ip(route['socks_port'], host=route['socks_host'])
        print(f'diagnostic: UDP through the private gateway router endpoint works (exit {direct})', flush=True)
    except Exception as exc:  # noqa: BLE001
        print(f'diagnostic: UDP through the private gateway router endpoint fails too: {exc}', flush=True)
    names = subprocess.run(['docker', 'ps', '--filter', 'label=org.vpngate-bridge.probe', '--format', '{{.Names}}'],
                           capture_output=True, text=True).stdout.split()
    for name in names:
        for command in (['iptables', '-L', '-v', '-n'], ['ss', '-uanp']):
            result = subprocess.run(['docker', 'exec', name, *command], capture_output=True, text=True)
            print(f'diagnostic {name} {command[0]}:\n{result.stdout}{result.stderr}', flush=True)
        logs = subprocess.run(['docker', 'logs', '--tail', '40', name], capture_output=True, text=True)
        print(f'diagnostic {name} logs:\n' + '\n'.join(
            line for line in (logs.stdout + logs.stderr).splitlines() if 'sockd' in line or 'udp' in line.lower()),
            flush=True)


def main():
    logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
    panel = Panel(os.environ['PANEL_URL'], 'vgb-ci', 'vgb-ci-password')
    for attempt in range(30):
        try:
            panel.login()
            break
        except PanelError:
            if attempt == 29:
                raise
            time.sleep(1)
    inbound = panel._request('panel/api/inbounds/add', {
        'enable': False, 'remark': 'service-ci', 'port': 23456, 'protocol': 'vless',
        'settings': {'clients': [], 'decryption': 'none'},
        'streamSettings': {'network': 'tcp', 'security': 'none'},
    })['obj']
    panel._request('panel/api/clients/add', {'client': {
        'id': str(uuid.uuid4()), 'email': 'service-ci', 'subId': 'service-ci', 'enable': True,
        'totalGB': 10000000, 'expiryTime': 0}, 'inboundIds': [inbound['id']]})

    def managed_client(email):
        return next(client for client in panel.clients() if client.email == email)
    grouped = fetch()
    batches = ordered_batches(grouped)
    if not batches:
        raise RuntimeError('VPNGate fetch returned no candidates')
    print(f'actual service: fetched {sum(len(group) for group in grouped.values())} candidates '
          f'across {len(grouped)} countries; trying {len(batches)} batches of up to {BATCH_SIZE} '
          f'under unchanged eligibility criteria', flush=True)
    direct = exit_ip()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', str(root / 'key.pem'), '-out', str(root / 'cert.pem'),
                        '-subj', '/CN=bridge.test', '-addext', 'subjectAltName=DNS:bridge.test,IP:127.0.0.1', '-days', '1'],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        binary = root / 'sing-box'
        with binary.open('wb') as output:
            subprocess.run(['docker', 'run', '--rm', '--entrypoint', 'cat', 'vpngate-sing-box',
                            '/usr/local/bin/sing-box'], check=True, stdout=output)
        binary.chmod(0o700)
        args = parser().parse_args(['--state-dir', str(root / 'state'), '--network', 'bridge',
                                    '--hostname', 'bridge.test', '--certificate', str(root / 'cert.pem'),
                                    '--key', str(root / 'key.pem'), '--listen', '127.0.0.1',
                                    '--subscription-port', '0', '--max-countries', '1'])
        for batch_index, (country, batch) in enumerate(batches):
            candidates = {country: batch}
            completed_rounds = 0
            previous_usage, previous_links, previous_paths = 0, None, None
            try:
                for round_index in range(2):
                    stop, errors, clients = threading.Event(), [], []
                    frontend = None

                    def run():
                        try:
                            serve(args, stop)
                        except Exception as exc:
                            errors.append(exc)
                            stop.set()

                    with patch.dict(os.environ, {'PANEL_USERNAME': 'vgb-ci', 'PANEL_PASSWORD': 'vgb-ci-password'}), \
                            patch('vpngate_bridge.service.fetch', return_value=candidates):
                        worker = threading.Thread(target=run, daemon=True)
                        worker.start()
                        access = args.state_dir / 'access.json'
                        try:
                            deadline = time.monotonic() + 600
                            while not access.exists():
                                if errors:
                                    raise errors[0]
                                if time.monotonic() > deadline:
                                    raise RuntimeError('service did not become ready')
                                time.sleep(.5)
                            ready = json.loads(access.read_text())
                            route = json.loads((args.state_dir / 'routes.json').read_text())['countries'][country]
                            proxy = (Path(__file__).resolve().parent.parent / 'deploy' / 'nginx.conf').read_text()
                            proxy = proxy.replace('listen 80;', 'listen 127.0.0.1:80;').replace(
                                'listen 443 ssl;', 'listen 127.0.0.1:443 ssl;').replace(
                                'bridge.example.com', 'bridge.test').replace('127.0.0.1:8080', ready['listen'])
                            (root / 'nginx.conf').write_text(proxy)
                            mounts = ['--mount', f'type=bind,src={root / "nginx.conf"},dst=/etc/nginx/conf.d/default.conf,readonly',
                                      '--mount', f'type=bind,src={root / "cert.pem"},dst=/etc/vpngate-bridge/tls/fullchain.pem,readonly',
                                      '--mount', f'type=bind,src={root / "key.pem"},dst=/etc/vpngate-bridge/tls/privkey.pem,readonly']
                            subprocess.run(['docker', 'run', '--rm', '--entrypoint', 'nginx', *mounts,
                                            'nginx:stable-alpine', '-t'], check=True)
                            frontend = subprocess.check_output(['docker', 'run', '-d', '--network', 'host',
                                                                 '--entrypoint', 'nginx', *mounts,
                                                                 'nginx:stable-alpine', '-g', 'daemon off;'], text=True).strip()
                            context = ssl.create_default_context(cafile=str(root / 'cert.pem'))
                            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                                                 urllib.request.HTTPSHandler(context=context))
                            url = 'https://127.0.0.1/sub/' + ready['subscriptions']['service-ci'].rsplit('/', 1)[1]
                            for attempt in range(20):
                                try:
                                    with opener.open(url, timeout=15) as response:
                                        links = base64.b64decode(response.read(), validate=True).decode().splitlines()
                                    break
                                except urllib.error.HTTPError:
                                    raise
                                except urllib.error.URLError:
                                    if attempt == 19:
                                        raise
                                    time.sleep(.1)
                            print('actual service: verified HTTPS subscription through deployment Nginx template', flush=True)
                            if previous_links is not None and (links != previous_links or ready['subscriptions'] != previous_paths):
                                raise RuntimeError('normal service restart changed cached subscription credentials or endpoints')
                            if len(links) != 2:
                                raise RuntimeError('service subscription missing a protocol')
                            for index, link in enumerate(links):
                                port = 1081 + index
                                path = root / f'client-{index}.json'
                                path.write_text(json.dumps({
                                    'inbounds': [{'type': 'socks', 'listen': '127.0.0.1', 'listen_port': port}],
                                    'outbounds': [outbound_from_link(link, certificate_path=str(root / 'cert.pem'))],
                                }))
                                log = root / f'client-{index}.log'
                                with log.open('wb') as output:
                                    clients.append(subprocess.Popen([str(binary), 'run', '-c', str(path)],
                                                                    stdout=output, stderr=subprocess.STDOUT))
                                for attempt in range(30):
                                    if clients[-1].poll() is not None:
                                        raise RuntimeError('subscription client exited before opening SOCKS')
                                    try:
                                        with socket.create_connection(('127.0.0.1', port), timeout=.2):
                                            break
                                    except OSError:
                                        time.sleep(.1)
                                else:
                                    raise RuntimeError('subscription client did not open SOCKS')
                                actual = exit_ip(port)
                                if actual != route['exit_ip'] or actual == direct:
                                    raise RuntimeError('service client did not use the selected VPNGate exit')
                                print(f'actual service: protocol {index + 1} imported and exit matched', flush=True)
                                try:
                                    udp_actual = udp_exit_ip(port)
                                except Exception:
                                    _udp_diagnostics(route)
                                    raise
                                if udp_actual != route['exit_ip']:
                                    raise RuntimeError('UDP destination traffic did not use the selected VPNGate exit')
                                print(f'actual service: protocol {index + 1} UDP (STUN) exit matched', flush=True)
                            deadline = time.monotonic() + 15
                            while managed_client('service-ci').panel_bytes <= previous_usage:
                                if errors:
                                    raise errors[0]
                                if time.monotonic() > deadline:
                                    raise RuntimeError('service failed to synchronize client traffic')
                                time.sleep(.5)
                            print('actual service: real client usage synchronized to 3x-ui', flush=True)
                            if round_index == 1:
                                before_reset = managed_client('service-ci').panel_bytes
                                panel._request('panel/api/clients/resetTraffic/service-ci', {})
                                time.sleep(12)  # two coordinator ticks: an undone reset would be restored by now
                                if managed_client('service-ci').panel_bytes >= before_reset:
                                    raise RuntimeError('bridge undid the usage reset made in 3x-ui')
                                print('actual service: operator traffic reset in 3x-ui kept by the bridge', flush=True)
                            if round_index == 0:
                                added_email = 'service-ci-added'
                                panel._request('panel/api/clients/add', {'client': {
                                    'id': str(uuid.uuid4()), 'email': added_email, 'subId': 'service-ci-added',
                                    'enable': True, 'totalGB': 10000000, 'expiryTime': 0,
                                }, 'inboundIds': [inbound['id']]})
                                deadline = time.monotonic() + 30
                                while True:
                                    if errors:
                                        raise errors[0]
                                    try:
                                        ready = json.loads(access.read_text())
                                    except FileNotFoundError:
                                        ready = {}
                                    if added_email in ready.get('subscriptions', {}):
                                        break
                                    if time.monotonic() > deadline:
                                        raise RuntimeError('service did not reconcile added 3x-ui client')
                                    time.sleep(.5)
                                added_url = 'https://127.0.0.1/sub/' + ready['subscriptions'][added_email].rsplit('/', 1)[1]
                                with opener.open(added_url, timeout=15) as response:
                                    added_links = base64.b64decode(response.read(), validate=True).decode().splitlines()
                                if len(added_links) != 2:
                                    raise RuntimeError('added client subscription missing a protocol')
                                print('actual service: added 3x-ui client reconciled without service restart', flush=True)
                            logs = subprocess.check_output(['docker', 'logs', frontend], stderr=subprocess.STDOUT, text=True)
                            if any(path in logs for path in ready['subscriptions'].values()):
                                raise RuntimeError('reverse proxy logged subscription credentials')
                        finally:
                            stop.set()
                            if frontend is not None:
                                subprocess.run(['docker', 'rm', '-f', frontend], stdout=subprocess.DEVNULL)
                            worker.join(timeout=120)
                            for client in clients:
                                client.terminate()
                                try:
                                    client.wait(timeout=5)
                                except subprocess.TimeoutExpired:
                                    client.kill()
                                    client.wait()
                            for path in root.glob('client-*.log'):
                                print('\n'.join(path.read_text().splitlines()[-4:]), flush=True)
                            if worker.is_alive():
                                raise RuntimeError('service did not finish shutdown')
                            if errors:
                                raise errors[0]
                        if errors:
                            raise errors[0]
                        if access.exists():
                            raise RuntimeError('stopped service retained ready credentials')
                        for label in ('org.vpngate-bridge.bridge', 'org.vpngate-bridge.probe'):
                            remaining = subprocess.check_output(['docker', 'ps', '-aq', '--filter', 'label=' + label], text=True).strip()
                            if remaining:
                                raise RuntimeError('service shutdown left owned containers')
                        with sqlite3.connect(args.state_dir / 'meter.sqlite3') as database:
                            epoch, clean, certain = database.execute('SELECT epoch, clean, certain FROM meter_state WHERE id=1').fetchone()
                        if (clean, certain) != (1, 1):
                            raise RuntimeError('normal service shutdown did not produce a verified final snapshot')
                        totals = CounterLedger(args.state_dir / 'meter.sqlite3').closed_totals(epoch)
                        usage = sum(totals['service-ci'])
                        with sqlite3.connect(args.state_dir / 'meter.sqlite3') as database:
                            reset_base = database.execute('SELECT COALESCE(SUM(base_up + base_down), 0) FROM meter_panel '
                                                          "WHERE name = 'service-ci'").fetchone()[0]
                        if (reset_base > 0) != (round_index == 1):
                            raise RuntimeError('panel reset was not rebased exactly when the operator reset it')
                        if usage <= previous_usage or managed_client('service-ci').panel_bytes != usage - reset_base:
                            raise RuntimeError('final service counters were reset or not synchronized')
                        previous_usage, previous_links, previous_paths = usage, links, ready['subscriptions']
                        print(f'actual service round {round_index + 1}: final counters preserved and synchronized', flush=True)
                        completed_rounds += 1

                print('actual service passed: HTTPS subscriptions, both TLS clients, two clean generations, cumulative accounting and stable cached links', flush=True)
                break
            except RuntimeError as exc:
                if completed_rounds or not isinstance(exc, SCAN_FAILURES):
                    raise
                print(f'actual service: batch {batch_index + 1}/{len(batches)} for {country} had no qualified candidate under unchanged criteria; trying next batch', flush=True)
        else:
            raise RuntimeError(
                f'actual service: no qualified VPNGate country after {len(batches)} batches '
                f'({sum(len(batch) for _, batch in batches)} candidates across '
                f"{len({code for code, _ in batches})} countries); eligibility criteria unchanged")


if __name__ == '__main__':
    main()
