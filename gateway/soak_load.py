"""Long-running load and failover check against a running service (isolated soak).

Imports subscription links from the service's own listener, drives TCP and UDP
exit-IP probes through real sing-box clients for DURATION seconds, optionally
kills the active gateway container to force a failover, and prints outage
statistics. Prints no subscription URLs or credentials.
"""
import argparse
import json
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from gateway.stack_live_check import exit_ip, outbound_from_link, udp_exit_ip


def fetch_links(state_dir):
    access = json.loads((state_dir / 'access.json').read_text())
    name = sorted(access['subscriptions'])[0]
    url = 'http://' + access['listen'] + access['subscriptions'][name]
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    import base64
    with opener.open(url, timeout=15) as response:
        return base64.b64decode(response.read()).decode().splitlines()


def start_clients(binary, cert, links, workdir):
    processes, ports = [], {}
    for index, link in enumerate(links[:2]):
        port = 28081 + index
        protocol = link.split(':', 1)[0]
        path = workdir / f'client-{protocol}.json'
        path.write_text(json.dumps({
            'inbounds': [{'type': 'socks', 'listen': '127.0.0.1', 'listen_port': port}],
            'outbounds': [outbound_from_link(link, certificate_path=str(cert))]}))
        log = (workdir / f'client-{protocol}.log').open('wb')
        processes.append(subprocess.Popen([str(binary), 'run', '-c', str(path)], stdout=log, stderr=subprocess.STDOUT))
        ports[protocol] = port
    time.sleep(3)
    return processes, ports


def gateway_containers():
    out = subprocess.check_output(['docker', 'ps', '--filter', 'label=org.vpngate-bridge.probe',
                                   '--format', '{{.Names}}'], text=True)
    return out.split()


def sample_host():
    load = float(Path('/proc/loadavg').read_text().split()[0])
    available = next(int(line.split()[1]) for line in Path('/proc/meminfo').read_text().splitlines()
                     if line.startswith('MemAvailable'))
    return load, available // 1024


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--state-dir', type=Path, required=True)
    parser.add_argument('--sing-box', type=Path, required=True)
    parser.add_argument('--cert', type=Path, required=True)
    parser.add_argument('--duration', type=int, default=3600)
    parser.add_argument('--interval', type=int, default=5)
    parser.add_argument('--kill-at', type=int, default=0, help='seconds in: docker kill the active gateway (0 = never)')
    parser.add_argument('--max-load', type=float, default=3.0)
    parser.add_argument('--min-mem-mb', type=int, default=600)
    args = parser.parse_args()
    links = fetch_links(args.state_dir)
    workdir = Path(tempfile.mkdtemp(prefix='soak-', dir=args.state_dir.parent))
    processes, ports = start_clients(args.sing_box, args.cert, links, workdir)
    started, killed_at, results, abort = time.monotonic(), None, [], None
    try:
        while time.monotonic() - started < args.duration:
            elapsed = int(time.monotonic() - started)
            if args.kill_at and killed_at is None and elapsed >= args.kill_at:
                names = gateway_containers()
                if names:
                    subprocess.run(['docker', 'kill', names[0]], check=True, stdout=subprocess.DEVNULL)
                    killed_at = elapsed
                    print(f'[{elapsed}s] killed gateway container {names[0]}', flush=True)
            for protocol, port in ports.items():
                for kind, probe in (('tcp', exit_ip), ('udp', udp_exit_ip)):
                    ok, detail = True, ''
                    try:
                        detail = probe(port)
                    except Exception as exc:  # noqa: BLE001 - every failure is data
                        ok, detail = False, type(exc).__name__
                    results.append((elapsed, protocol, kind, ok, detail))
            load, available = sample_host()
            if load > args.max_load or available < args.min_mem_mb:
                abort = f'host pressure: load {load}, available {available} MB'
                print(f'[{elapsed}s] ABORT {abort}', flush=True)
                break
            if elapsed % 300 < args.interval:
                recent = [r for r in results if r[0] > elapsed - 300]
                good = sum(1 for r in recent if r[3])
                print(f'[{elapsed}s] last 5 min {good}/{len(recent)} ok, load {load}, avail {available} MB', flush=True)
            time.sleep(args.interval)
    finally:
        for process in processes:
            process.terminate()
    summary = {'seconds': int(time.monotonic() - started), 'killed_at': killed_at, 'abort': abort, 'streams': {}}
    exits = {}
    for elapsed, protocol, kind, ok, detail in results:
        stream = summary['streams'].setdefault(f'{protocol}/{kind}', {'ok': 0, 'fail': 0, 'longest_outage_s': 0})
        stream['ok' if ok else 'fail'] += 1
        if ok:
            exits.setdefault(f'{protocol}/{kind}', set()).add(detail)
    for key, stream in summary['streams'].items():
        outage_start, longest = None, 0
        for elapsed, protocol, kind, ok, _ in results:
            if f'{protocol}/{kind}' != key:
                continue
            if not ok and outage_start is None:
                outage_start = elapsed
            if ok and outage_start is not None:
                longest = max(longest, elapsed - outage_start)
                outage_start = None
        if outage_start is not None:
            longest = max(longest, results[-1][0] - outage_start)
        stream['longest_outage_s'] = longest
        stream['distinct_exit_ips'] = len(exits.get(key, ()))
    print(json.dumps(summary, indent=1), flush=True)
    return 1 if abort else 0


if __name__ == '__main__':
    sys.exit(main())
