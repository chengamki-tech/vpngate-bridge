"""Synchronize bridge-only usage through 3x-ui's absolute global overlay."""
import time

from .meter import MeterError
from .panel import PanelError


def _panel_clients(panel):
    inbounds = panel._request('panel/api/inbounds/list').get('obj')
    if not isinstance(inbounds, list) or any(not isinstance(row, dict) or row.get('enable') is not False for row in inbounds):
        raise PanelError('bridge-only accounting requires all panel inbounds disabled')
    return {client.email: client for client in panel.clients()}


# the GateRoute panel ignores pushed totals older than 24h; a lower panel value after
# a longer gap may be staleness, so it is never taken for an operator reset.
RESET_TRUST_SECONDS = 23 * 3600


def _relative_totals(ledger, before, totals, now):
    """Ledger totals relative to each client's last operator traffic reset."""
    state = ledger.panel_state(totals)
    relative = {}
    for name, usage in totals.items():
        base_up, base_down, pushed_up, pushed_down, pushed_at = state[name]
        shown = before.get(name)
        if (shown is not None and (pushed_up or pushed_down) and 0 <= now - pushed_at <= RESET_TRUST_SECONDS
                and (shown.panel_up < pushed_up or shown.panel_down < pushed_down)):
            ledger.rebase(name, usage, 'panel traffic reset detected', now=now)
            base_up, base_down = usage
        up, down = usage[0] - base_up, usage[1] - base_down
        if up < 0 or down < 0:
            raise MeterError('ledger totals fell below the panel reset baseline')
        relative[name] = (up, down)
    return relative


def _push_verified(panel, source_guid, before, totals, identities, ledger=None, now=None):
    for name in totals:
        existing = before.get(name)
        if existing is None:
            raise PanelError('managed panel client is missing')
        if identities is not None and (existing.uuid, existing.sub_id) != identities[name]:
            raise PanelError('managed panel identity changed before traffic push')
    if ledger is not None:
        totals = _relative_totals(ledger, before, totals, now)
    for name, usage in totals.items():
        existing = before[name]
        if existing.panel_bytes > sum(usage) or existing.panel_up > usage[0] or existing.panel_down > usage[1]:
            raise MeterError('panel usage exceeds local ledger; reconciliation required')
    panel.push_global_totals(source_guid, totals)
    after = {client.email: client for client in panel.clients()}
    for name, usage in totals.items():
        client = after.get(name)
        if (client is None or client.uuid != before[name].uuid or client.sub_id != before[name].sub_id
                or client.panel_bytes != sum(usage)):
            raise PanelError('panel client or traffic changed during synchronization')
    if ledger is not None:
        ledger.mark_pushed(totals, now=now)
    return [after[name] for name in totals]


def sync_bridge_usage(panel, ledger, source_guid, emails, *, now):
    names = tuple(emails)
    if not names or len(set(names)) != len(names) or type(now) is not int:
        raise ValueError('unique managed clients and integer timestamp required')
    identities = emails if isinstance(emails, dict) else None
    try:
        before = _panel_clients(panel)
        totals = {}
        for name in names:
            usage = ledger.usage(name, now=now)
            if usage is None:
                raise MeterError('fresh certain bridge usage required')
            totals[name] = usage
        clients = _push_verified(panel, source_guid, before, totals, identities, ledger, now)
        return [client for client in clients if client.authorized(now_ms=now * 1000, unreported_bridge_bytes=0)]
    except BaseException:
        ledger.invalidate()
        raise


def sync_final_usage(panel, ledger, source_guid, epoch, identities):
    totals = ledger.closed_totals(epoch)
    if set(totals) != set(identities):
        raise MeterError('final meter roster changed')
    _push_verified(panel, source_guid, _panel_clients(panel), totals, identities, ledger, int(time.time()))
