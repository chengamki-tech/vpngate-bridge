"""Linux service joining discovery, private gateways, bridge leases and subscriptions."""
import argparse
import fcntl
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import signal
import stat
import sys
import tempfile
import threading
import time
import uuid
from contextlib import ExitStack
from pathlib import Path

from .docker_gateway import DockerGateway, GatewayError, _docker
from .fetcher import fetch
from .vpngate_list import VPNGateList
from .gateway_api import (DEFAULT_PORT as GATEWAY_API_PORT,
                          DEFAULT_TOKEN_FILE as GATEWAY_API_TOKEN_FILE,
                          GatewayManager, gateway_api_server, load_or_create_token)
from .healer import Healer
from .meter import CounterLedger, MeterError
from .panel import Panel, PanelError
from .pool import GatewayPool
from .ports import PortRegistry
from .probe import ClassificationError, ExitRejected, ProbeError
from .coordinator import AccessRevoked
from .router import GatewayRouter
from .runtime import open_bridge, recover_bridges
from .scanner import filter_countries, scan_ranked, scan_socks5
from .selection import Blacklist, score
from .socks5 import load_exits
from .subscription import subscription, subscription_hostname, tag_exit_id
from .subscription_http import client_token, subscription_server


# EX_TEMPFAIL: no exit qualified yet. Nothing was opened or accounted, so
# a supervisor may retry discovery later (systemd RestartForceExitStatus).
EXIT_NO_QUALIFIED_EXIT = 75


class StartupUnavailable(RuntimeError):
    """A dependency was not ready before any bridge epoch was opened."""


class NoQualifiedExit(StartupUnavailable):
    """Startup discovery found no usable exit; no bridge epoch was opened."""


def _login(panel, attempts=30, delay=2, stop_event=None):
    # After a reboot or panel restart the bundled panel container may still be starting.
    for attempt in range(attempts):
        if stop_event is not None and stop_event.is_set():
            raise InterruptedError('panel login canceled')
        try:
            panel.login(two_factor_code=os.environ.get('PANEL_2FA_CODE') or None)
            return
        except PanelError as exc:
            if attempt == attempts - 1:
                raise StartupUnavailable(f'panel login failed: {exc}') from None
            if stop_event is not None:
                if stop_event.wait(delay):
                    raise InterruptedError('panel login canceled') from None
            else:
                time.sleep(delay)


def parser():
    command = argparse.ArgumentParser(description='Run the experimental VPNGate bridge service on Linux')
    command.add_argument('--state-dir', required=True, type=Path)
    command.add_argument('--network', required=True, help='dedicated local Docker bridge network')
    command.add_argument('--hostname', required=True, type=subscription_hostname)
    command.add_argument('--certificate', required=True, type=Path)
    command.add_argument('--key', required=True, type=Path)
    command.add_argument('--listen', default='0.0.0.0', type=ipaddress.IPv4Address)
    command.add_argument('--subscription-port', default=8080, type=int)
    command.add_argument('--gateway-api-port', default=GATEWAY_API_PORT, type=int,
                         help='loopback-only Bridge management API port (0 disables it)')
    command.add_argument('--gateway-api-token-file', default=GATEWAY_API_TOKEN_FILE, type=Path,
                         help='0600 Bearer token file for the management API')
    command.add_argument('--stats-port', default=10085, type=int)
    command.add_argument('--first-port', default=20000, type=int)
    command.add_argument('--last-port', default=60000, type=int)
    command.add_argument('--max-countries', default=0, type=int, help='active VPNGate country cap, 0 = unlimited')
    command.add_argument('--max-exits', default=0, type=int, help='total exit cap, 0 = unlimited')
    command.add_argument('--max-exits-per-country', default=0, type=int, help='per-country exit cap, 0 = unlimited')
    command.add_argument('--socks5-exits', default=None, type=Path,
                         help='0600 JSON file of static SOCKS5 exits, e.g. /etc/vpngate-bridge/socks5-exits.json')
    command.add_argument('--countries', default=None,
                         help='comma-separated country codes to scan, e.g. US; unset scans every country')
    command.add_argument('--health-interval', default=600, type=int,
                         help='seconds between health checks (default 600, minimum 10)')
    command.add_argument('--health-failures', default=2, type=int,
                         help='consecutive failed checks before an exit is replaced (default 2)')
    command.add_argument('--cpus', default=.5, type=float)
    command.add_argument('--memory-mb', default=128, type=int)
    command.add_argument('--gateway-image', default='vpngate-gateway')
    command.add_argument('--bridge-image', default='vpngate-sing-box')
    return command


def _secret(path):
    if path.exists():
        secret = path.read_bytes()
        if len(secret) != 32:
            raise ValueError('persisted subscription secret must contain exactly 32 bytes')
        return secret
    secret = secrets.token_bytes(32)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'wb') as output:
        output.write(secret)
        output.flush()
        os.fsync(output.fileno())
    return secret


def panel_source(secret):
    """Stable 3x-ui traffic source GUID for this state directory."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, hmac.new(secret, b'panel-source', hashlib.sha256).hexdigest()))


def _write_access(path, value):
    filename = None
    try:
        with tempfile.NamedTemporaryFile('w', dir=path.parent, prefix='.access-', delete=False) as output:
            filename = output.name
            json.dump(value, output, sort_keys=True)
            output.flush()
            os.fsync(output.fileno())
        os.replace(filename, path)
    finally:
        if filename and os.path.exists(filename):
            os.unlink(filename)


def serve(args, stop_event):
    if sys.platform != 'linux':
        raise RuntimeError('the service requires a Linux host with local Docker')
    if (not 0 <= args.subscription_port <= 65535 or not 1 <= args.stats_port <= 65535
            or not 0 <= args.gateway_api_port <= 65535
            or args.subscription_port == args.stats_port or args.max_countries < 0
            or args.max_exits < 0 or args.max_exits_per_country < 0
            or args.gateway_api_port in (args.subscription_port, args.stats_port)):
        raise ValueError('invalid listener ports or exit limits')
    if args.health_interval < 10 or args.health_failures < 1:
        raise ValueError('health interval must be >= 10 seconds and failures >= 1')
    args.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if args.state_dir.is_symlink() or stat.S_IMODE(args.state_dir.stat().st_mode) & 0o077:
        raise ValueError('state directory must be private (mode 0700) and not a symlink')
    with (args.state_dir / 'scan.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('another scan or service owns this state directory') from None
        access_path = args.state_dir / 'access.json'
        access_path.unlink(missing_ok=True)
        host = os.environ.get('DOCKER_HOST', '')
        context = _docker('context', 'inspect', '--format', '{{.Endpoints.docker.Host}}')
        if (host and not host.startswith('unix://')) or not context.startswith('unix://'):
            raise RuntimeError('a local Docker Unix socket is required')
        secret = _secret(args.state_dir / 'subscription.key')
        source = panel_source(secret)
        # A stable per-state-directory gateway instance id, derived from the
        # persisted secret with its own HMAC domain. It is not the secret
        # itself, and it lets a restarted service attribute orphan gateways
        # to this deployment only, never to another instance on the host.
        instance_id = str(uuid.uuid5(uuid.NAMESPACE_URL, hmac.new(secret, b'gateway-instance', hashlib.sha256).hexdigest()))
        gateways = DockerGateway(args.network, args.gateway_image, args.cpus, args.memory_mb, instance_id=instance_id)
        addresses = _docker('network', 'inspect', '--format', '{{range .IPAM.Config}}{{println .Gateway}}{{end}}', args.network)
        bind = next((address for address in addresses.splitlines() if ipaddress.ip_address(address).version == 4), None)
        if bind is None:
            raise ValueError('Docker network has no IPv4 gateway')
        panel = Panel(os.environ['PANEL_URL'], os.environ['PANEL_USERNAME'], os.environ['PANEL_PASSWORD'])
        _login(panel, stop_event=stop_event)
        ledger = CounterLedger(args.state_dir / 'meter.sqlite3')
        proto = Path(__file__).resolve().parent.parent / 'bridge' / 'stats.proto'
        recover_bridges(panel, ledger, args.state_dir, proto)
        blacklist = Blacklist(args.state_dir / 'blacklist.sqlite3')
        vpngate_list = VPNGateList(args.state_dir / 'vpngate-list.sqlite3', fetch=fetch)
        registry = PortRegistry(args.state_dir / 'ports.sqlite3', args.first_port, args.last_port,
                                {port for port in (args.stats_port, args.subscription_port) if port})
        # Normal shutdown already removed live gateways through pool.close;
        # anything still carrying this instance's label is a controller-loss
        # orphan. Other instances' containers are never listed here.
        removed = gateways.cleanup_orphans()
        if removed:
            logging.info('removed %d orphan gateways from this deployment instance', removed)
        # Saved gateways are restored as created; the --countries flag still
        # discovers its other countries (without the flag, saved gateways replace discovery).
        intent_path = args.state_dir / 'gateways.json'
        intents = GatewayManager.load_intents(intent_path)
        flag_countries = [code.strip().upper() for code in args.countries.split(',')
                          if code.strip()] if args.countries else []
        discover = [code for code in flag_countries if code not in intents]
        ranked = [] if intents and not discover else scan_ranked(
            filter_countries(vpngate_list.get(), discover if intents else flag_countries),
            gateways, os.environ.get('IPAPI_IS_KEY'), blacklist.active(time.time()),
            blacklist=blacklist, stop_event=stop_event)
        if stop_event.is_set():
            return
        # The pool holds every country and is re-read on each use, so a config edit
        # needs no restart; --countries only picks what starts automatically.
        def load_socks5_exits():
            return load_exits(args.socks5_exits)

        socks5_exits = [exit for exit in load_socks5_exits() if exit.country not in intents
                        and (not flag_countries or exit.country in flag_countries)] \
            if args.socks5_exits is not None else []
        socks5_ranked = scan_socks5(socks5_exits, os.environ.get('IPAPI_IS_KEY'), blacklist.active(time.time()),
                                    blacklist=blacklist, stop_event=stop_event) if socks5_exits else []
        if stop_event.is_set():
            return
        if not intents and not ranked and not socks5_ranked:
            raise NoQualifiedExit('no qualified exit available')
        with ExitStack() as resources:
            router = GatewayRouter(bind, args.state_dir / 'routes.json')
            resources.callback(router.close)
            pool = GatewayPool(gateways, registry, os.environ.get('IPAPI_IS_KEY'), args.max_countries, router.publish,
                               max_exits=args.max_exits, max_exits_per_country=args.max_exits_per_country)
            resources.callback(pool.close)
            manager = GatewayManager(pool, blacklist, fetcher=vpngate_list.get,
                                     socks5_loader=load_socks5_exits if args.socks5_exits is not None else None,
                                     state_path=intent_path, socks5_path=args.socks5_exits)
            manager.source_status = vpngate_list.status
            # Saved gateways are rebuilt in the background: a country whose
            # candidates all fail can take many minutes and must not hold back
            # the exits (and the admin API) the service already has.
            restore_thread = manager.restore_in_background(intents, stop_event=stop_event)
            resources.callback(lambda: (stop_event.set(), manager.cancel_pending(),
                                        restore_thread.join(60)))
            # Both sources compete on the same score; the best exits win
            # regardless of kind, up to the total and per-country caps.
            merged = sorted([(candidate, measurement, 'vpngate') for candidate, measurement in ranked] +
                            [(exit, measurement, 'socks5') for exit, measurement in socks5_ranked],
                            key=lambda item: -score(item[1]))
            for candidate, measurement, kind in merged:
                if stop_event.is_set():
                    return
                active = pool.routes()
                if args.max_exits and len(active) >= args.max_exits:
                    break
                if measurement.exit_ip in {route.exit_ip for route in active.values()}:
                    continue
                try:
                    if kind == 'vpngate':
                        if candidate.country in active:
                            continue
                        pool.replace(candidate, blacklist.active(time.time()))
                    else:
                        if candidate.exit_id in active:
                            continue
                        pool.replace(candidate, blacklist.active(time.time()))
                except (ProbeError, ValueError) as exc:
                    logging.warning('%s %s failed activation; trying next qualified exit: %s',
                                    'country' if kind == 'vpngate' else 'SOCKS5 exit',
                                    candidate.country if kind == 'vpngate' else candidate.exit_id, exc)
                    if isinstance(exc, ProbeError) and not isinstance(exc, ClassificationError) \
                            and (kind == 'vpngate' or isinstance(exc, ExitRejected)):
                        dead = candidate.ip if kind == 'vpngate' else candidate.hint_exit_ip
                        if dead:
                            blacklist.add(dead, 'activation probe failed', time.time())
            if stop_event.is_set():
                return
            # With nothing else to serve, wait for the saved gateways to come up.
            while not pool.routes() and restore_thread.is_alive() and not stop_event.is_set():
                restore_thread.join(1)
            if stop_event.is_set():
                return
            if not pool.routes():
                raise NoQualifiedExit('no exit passed activation checks')
            # Pool changes (gateway API, healer) rebuild the bridge, so the
            # data plane follows the pool instead of the last startup scan.
            # Set after the initial activation, so startup replaces do not
            # fire a spurious rebuild.
            pool_changed = threading.Event()
            pool.on_change = pool_changed.set
            current, current_lock = {}, threading.RLock()

            def bridge_exits():
                return list(router.countries())

            def authorize():
                if stop_event.is_set():
                    raise RuntimeError('service is stopping')
                with current_lock:
                    runtime = current.get('runtime')
                if runtime is None:
                    raise AccessRevoked('bridge is reconfiguring')
                clients = runtime.coordinator.tick()
                if stop_event.is_set():
                    runtime.coordinator.revoke()
                    raise RuntimeError('service is stopping')
                return clients

            def render(name):
                with current_lock:
                    runtime = current.get('runtime')
                if runtime is None:
                    raise RuntimeError('bridge is reconfiguring')
                active = pool.routes()
                config = dict(runtime.config)
                config['inbounds'] = [row for row in config['inbounds'] if tag_exit_id(row['tag']) in active]
                return subscription(config, name, args.hostname)

            http = subscription_server(args.subscription_port, secret, authorize, render)
            http_thread = threading.Thread(target=http.serve_forever, daemon=True)
            gateway_api = gateway_api_thread = None
            if args.gateway_api_port:
                try:
                    token = load_or_create_token(args.gateway_api_token_file)
                    manager.relay_provider = lambda: {
                        country.code: (country.socks_host, country.socks_port) for country in router.countries()}
                    manager.subscription_provider = lambda: {
                        client.email: render(client.email) for client in authorize()}
                    gateway_api = gateway_api_server(args.gateway_api_port, token, manager)
                    gateway_api_thread = threading.Thread(target=gateway_api.serve_forever, daemon=True)
                except (OSError, ValueError) as exc:
                    # The management API is a control surface, not the data
                    # plane: a missing token directory must not stop
                    # subscriptions. The panel simply has nothing to call.
                    logging.warning('gateway management API unavailable (%s); continuing without it',
                                    type(exc).__name__)
            healer = Healer(pool, blacklist, args.state_dir / 'health.sqlite3',
                            interval=args.health_interval, failures=args.health_failures,
                            socks5_loader=load_socks5_exits if args.socks5_exits is not None else None,
                            fetcher=vpngate_list.get)
            healer_thread = threading.Thread(target=healer.run, args=(stop_event,), daemon=True)
            threading.Thread(target=vpngate_list.run, args=(stop_event,), daemon=True,
                             name='vpngate-list').start()
            try:
                http_thread.start()
                if gateway_api_thread is not None:
                    gateway_api_thread.start()
                    logging.info('gateway management API listening on 127.0.0.1:%d',
                                 gateway_api.server_port)
                healer_thread.start()
                while not stop_event.is_set():
                    try:
                        exits = bridge_exits()
                        if not exits:
                            # No gateway at all: opening a bridge with no
                            # exits is an error, so stay up (the management
                            # API and healer keep running) until a gateway
                            # is created. The event is cleared only after
                            # re-checking, so a change is never lost.
                            logging.info('no exits; waiting for a gateway to be created')
                            for _ in range(5):
                                if stop_event.is_set() or pool_changed.is_set():
                                    break
                                stop_event.wait(1)
                            pool_changed.clear()
                            continue
                        with open_bridge(panel, ledger, source, exits, secret,
                                         args.certificate, args.key, args.state_dir, proto,
                                         image=args.bridge_image, listen=str(args.listen),
                                         stats_port=args.stats_port, stop_event=stop_event) as runtime:
                            with current_lock:
                                current['runtime'] = runtime
                            clients = runtime.coordinator.tick()
                            access_path.unlink(missing_ok=True)
                            _write_access(access_path, {
                                'status': 'ready', 'listen': f'127.0.0.1:{http.server_port}',
                                'hostname': args.hostname,
                                'subscriptions': {
                                    client.email: '/sub/' + client_token(secret, client)
                                    for client in clients
                                },
                            })
                            logging.info('service ready with %d qualified exits; access details are private',
                                         len(pool.routes()))
                            while not stop_event.is_set():
                                started = time.monotonic()
                                if not http_thread.is_alive() or not healer_thread.is_alive():
                                    raise RuntimeError('service worker stopped unexpectedly')
                                runtime.coordinator.tick()
                                # Wake promptly on a pool change, but rebuild only if the
                                # exit set sing-box serves changed: a swap keeps it identical.
                                deadline = time.monotonic() + 5
                                while time.monotonic() < deadline:
                                    if pool_changed.is_set():
                                        pool_changed.clear()
                                        if bridge_exits() != exits:
                                            raise AccessRevoked('gateway pool changed')
                                    if stop_event.wait(0.5):
                                        break
                    except AccessRevoked as exc:
                        with current_lock:
                            current.clear()
                        access_path.unlink(missing_ok=True)
                        logging.info('bridge roster changed; reconciled configuration will retry: %s', exc)
                        stop_event.wait(1)
                    except PanelError as exc:
                        with current_lock:
                            current.clear()
                        access_path.unlink(missing_ok=True)
                        if stop_event.is_set():
                            break
                        logging.warning('panel temporarily unavailable (%s); waiting for panel recovery', exc)
                        _login(panel, stop_event=stop_event)
                    except ValueError:
                        # The pool emptied between the check and the bridge
                        # start (a gateway was deleted); wait for a gateway
                        # instead of stopping the service. Any other
                        # ValueError (e.g. no authorised clients) is fatal.
                        if bridge_exits():
                            raise
                        logging.info('pool emptied while starting the bridge; waiting for a gateway')
                        stop_event.wait(1)
            finally:
                stop_event.set()
                with current_lock:
                    runtime = current.get('runtime')
                    current.clear()
                if runtime is not None:
                    runtime.coordinator.revoke()
                access_path.unlink(missing_ok=True)
                if http_thread.is_alive():
                    http.shutdown()
                    http_thread.join()
                http.server_close()
                if gateway_api_thread is not None and gateway_api_thread.is_alive():
                    gateway_api.shutdown()
                    gateway_api_thread.join()
                if gateway_api is not None:
                    gateway_api.server_close()
                if healer_thread.is_alive():
                    healer_thread.join()


def main(argv=None):
    args = parser().parse_args(argv)
    stop = threading.Event()
    for event in (signal.SIGINT, signal.SIGTERM):
        signal.signal(event, lambda *_: stop.set())
    logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
    try:
        serve(args, stop)
    except Exception as exc:
        if isinstance(exc, InterruptedError) and stop.is_set():
            return 0
        if isinstance(exc, StartupUnavailable):
            logging.error('service stopped (%s); discovery may be retried later', exc)
            return EXIT_NO_QUALIFIED_EXIT
        # Underlying exceptions can embed panel credentials or subscription URLs.
        detail = str(exc) if isinstance(exc, (AccessRevoked, GatewayError, MeterError, PanelError)) else type(exc).__name__
        logging.error('service stopped (%s); no runtime restart attempted', detail)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
