"""Synchronize bridge-only usage through 3x-ui's absolute global overlay."""
import time

from .meter import MeterError
from .panel import PanelError, is_gateway_inbound


def _panel_clients(panel):
    inbounds = panel._request('panel/api/inbounds/list').get('obj')
    if (not isinstance(inbounds, list) or any(
            not isinstance(row, dict)
            or (row.get('enable') is not False and not is_gateway_inbound(row))
            for row in inbounds)):
        raise PanelError('bridge-only accounting requires all panel inbounds disabled except gateway inbounds')
    gateway_enabled = any(is_gateway_inbound(row) and row.get('enable') is not False for row in inbounds)
    return {client.email: client for client in panel.clients()}, gateway_enabled


# the GateRoute panel ignores pushed totals older than 24h; a lower panel value after
# a longer gap may be staleness, so it is never taken for an operator reset.
RESET_TRUST_SECONDS = 23 * 3600


def _relative_totals(ledger, before, totals, now, *, gateway_enabled=False):
    """Ledger totals relative to each client's last operator traffic reset."""
    state = ledger.panel_state(totals)
    relative = {}
    for name, usage in totals.items():
        base_up, base_down, pushed_up, pushed_down, pushed_at, ledger_up, ledger_down = state[name]
        shown = before.get(name)
        if (shown is not None and (pushed_up or pushed_down) and 0 <= now - pushed_at <= RESET_TRUST_SECONDS
                and (shown.panel_up < pushed_up or shown.panel_down < pushed_down)):
            ledger.rebase(name, usage, 'panel traffic reset detected', now=now)
            base_up, base_down = usage
            ledger_up, ledger_down = usage
            pushed_up, pushed_down = 0, 0
        up, down = usage[0] - base_up, usage[1] - base_down
        if up < 0 or down < 0:
            raise MeterError('ledger totals fell below the panel reset baseline')
        if gateway_enabled and shown is not None:
            # Traffic through a panel gateway inbound is counted by Xray into
            # the panel's client totals but never reaches the bridge ledger
            # (the relay forwards it straight to the exit). The design
            # formula is T_now = panel_now + (L_now - L_last): the panel's
            # reported total plus ledger growth since the last push. The
            # panel value is the cumulative gateway total; the ledger delta
            # is the direct-exit traffic since the last push. The pushed
            # total must stay absolute (cumulative): pushing only the
            # increment since the last push makes the post-push verification
            # fail, because the panel reports the full cumulative total and
            # the bridge then retries forever without ever syncing again.
            up = shown.panel_up + max(0, usage[0] - ledger_up)
            down = shown.panel_down + max(0, usage[1] - ledger_down)
        relative[name] = (up, down)
    return relative


def _push_verified(panel, source_guid, before, totals, identities, ledger=None, now=None, *, gateway_enabled=False):
    for name in totals:
        existing = before.get(name)
        if existing is None:
            raise PanelError('managed panel client is missing')
        if identities is not None and (existing.uuid, existing.sub_id) != identities[name]:
            raise PanelError('managed panel identity changed before traffic push')
    if ledger is not None:
        ledger_totals = dict(totals)
        totals = _relative_totals(ledger, before, totals, now, gateway_enabled=gateway_enabled)
    if not gateway_enabled:
        # Without a gateway inbound, Xray counts nothing, so a panel value
        # above the ledger means traffic the bridge never saw. With one
        # enabled, that excess is the gateway traffic just folded in above,
        # so the check would false-positive on every sync.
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
        ledger.mark_pushed(totals, ledger_totals, now=now)
    return [after[name] for name in totals]


def sync_bridge_usage(panel, ledger, source_guid, emails, *, now):
    names = tuple(emails)
    if not names or len(set(names)) != len(names) or type(now) is not int:
        raise ValueError('unique managed clients and integer timestamp required')
    identities = emails if isinstance(emails, dict) else None
    try:
        before, gateway_enabled = _panel_clients(panel)
        totals = {}
        for name in names:
            usage = ledger.usage(name, now=now)
            if usage is None:
                raise MeterError('fresh certain bridge usage required')
            totals[name] = usage
        clients = _push_verified(panel, source_guid, before, totals, identities, ledger, now,
                                 gateway_enabled=gateway_enabled)
        return [client for client in clients if client.authorized(now_ms=now * 1000, unreported_bridge_bytes=0)]
    except BaseException:
        ledger.invalidate()
        raise


def sync_final_usage(panel, ledger, source_guid, epoch, identities):
    totals = ledger.closed_totals(epoch)
    if set(totals) != set(identities):
        raise MeterError('final meter roster changed')
    before, gateway_enabled = _panel_clients(panel)
    _push_verified(panel, source_guid, before, totals, identities, ledger, int(time.time()),
                   gateway_enabled=gateway_enabled)
