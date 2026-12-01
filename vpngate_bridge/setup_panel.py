"""Prepare a bridge-only 3x-ui panel and manage its client records.

The bridge reads clients from 3x-ui, but serves them through sing-box:
every Xray inbound must stay disabled. This command creates the single
disabled "vpngate-bridge" management inbound that holds client records,
and adds or lists clients. Credentials come from the environment
(PANEL_URL, PANEL_USERNAME, PANEL_PASSWORD), never from arguments.
"""
import argparse
import os
import sys
import time

from .panel import Panel, PanelError, is_gateway_inbound

INBOUND_REMARK = 'vpngate-bridge'
GIB = 1024 ** 3


# Disabled, so never bound; still kept clear of 3x-ui's own Xray API port
# (62789) because the panel rejects duplicates of it.
RESERVED_PORTS = {62789}


def _free_port(inbounds, preferred=23456):
    used = {row['port'] for row in inbounds} | RESERVED_PORTS
    for port in range(preferred, 65536):
        if port not in used:
            return port
    raise RuntimeError('no free port for the disabled management inbound')


def ensure_inbound(panel):
    """Return the management inbound id; refuse panels with live inbounds."""
    inbounds = panel.inbounds()
    enabled = [row['remark'] or str(row['id']) for row in inbounds
               if row['enable'] and not is_gateway_inbound(row)]
    if enabled:
        raise RuntimeError('bridge-only panel required: disable these 3x-ui inbounds first: '
                           + ', '.join(enabled))
    for row in inbounds:
        if row['remark'] == INBOUND_REMARK:
            return row['id'], False
    return panel.add_management_inbound(INBOUND_REMARK, _free_port(inbounds)), True


def _format_bytes(value):
    return 'unlimited' if not value else f'{value / GIB:.2f} GiB'


def list_clients(panel, now_ms):
    rows = []
    for client in sorted(panel.clients(), key=lambda item: item.email):
        if not client.enabled:
            state = 'disabled'
        elif client.expiry_ms and client.expiry_ms <= now_ms:
            state = 'expired'
        elif client.total_bytes and client.panel_bytes >= client.total_bytes:
            state = 'quota used'
        else:
            state = 'active'
        expiry = ('never' if not client.expiry_ms
                  else time.strftime('%Y-%m-%d', time.gmtime(client.expiry_ms / 1000)))
        rows.append(f'{client.email}\t{state}\tused {_format_bytes(client.panel_bytes)}'
                    f' of {_format_bytes(client.total_bytes)}\texpires {expiry}')
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description='Prepare the bridge-only 3x-ui panel and manage clients')
    parser.add_argument('--add-client', metavar='NAME', help='add a client (its subscription appears after the bridge reconciles)')
    parser.add_argument('--total-gb', type=float, default=0, help='traffic quota in GiB, 0 = unlimited')
    parser.add_argument('--days', type=int, default=0, help='validity in days, 0 = never expires')
    parser.add_argument('--if-none', action='store_true', help='with --add-client: only add when the panel has no clients yet')
    parser.add_argument('--list', action='store_true', help='list clients')
    parser.add_argument('--wait', type=int, default=60, help='seconds to wait for the panel to come up')
    args = parser.parse_args(argv)
    if args.total_gb < 0 or args.days < 0:
        parser.error('--total-gb and --days must not be negative')
    try:
        panel = Panel(os.environ['PANEL_URL'], os.environ['PANEL_USERNAME'], os.environ['PANEL_PASSWORD'])
    except KeyError as exc:
        print(f'missing environment variable {exc.args[0]} (see /etc/vpngate-bridge/panel.env)', file=sys.stderr)
        return 2
    deadline = time.monotonic() + max(args.wait, 0)
    while True:
        try:
            panel.login(two_factor_code=os.environ.get('PANEL_2FA_CODE') or None)
            break
        except PanelError as exc:
            if time.monotonic() >= deadline:
                print(f'cannot log in to the panel: {exc}', file=sys.stderr)
                return 1
            time.sleep(2)
    try:
        inbound_id, created = ensure_inbound(panel)
        if created:
            print(f'created disabled management inbound "{INBOUND_REMARK}"')
        if args.add_client:
            existing = panel.clients()
            if args.if_none and existing:
                print(f'panel already has {len(existing)} client(s); none added')
            elif any(client.email == args.add_client for client in existing):
                print(f'client {args.add_client} already exists')
            else:
                expiry = int((time.time() + args.days * 86400) * 1000) if args.days else 0
                panel.add_client(args.add_client, inbound_id, total_bytes=int(args.total_gb * GIB),
                                 expiry_ms=expiry)
                print(f'added client {args.add_client}; run "vgb links" in a few seconds for its subscription')
        if args.list:
            for row in list_clients(panel, int(time.time() * 1000)):
                print(row)
    except (PanelError, RuntimeError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
