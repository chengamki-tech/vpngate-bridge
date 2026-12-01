import unittest
from unittest.mock import Mock
from vpngate_bridge.panel import PanelClient, PanelError
from vpngate_bridge.meter import MeterError
from vpngate_bridge.sync import sync_bridge_usage, sync_final_usage


def fresh_ledger():
    ledger = Mock()
    ledger.panel_state.side_effect = lambda names: {name: (0, 0, 0, 0, 0, 0, 0) for name in names}
    return ledger


class StatefulLedger:
    """Dict-backed ledger with real panel_state/mark_pushed semantics."""

    def __init__(self, usage=(0, 0)):
        self._usage = usage
        self._state = {}
        self.invalidated = 0

    def usage(self, name, *, now=None, max_age=30):
        return self._usage

    def panel_state(self, names):
        return {name: self._state.get(name, (0, 0, 0, 0, 0, 0, 0)) for name in names}

    def mark_pushed(self, relative, ledger, *, now):
        for name, (up, down) in relative.items():
            base_up, base_down = self._state.get(name, (0, 0, 0, 0, 0, 0, 0))[:2]
            self._state[name] = (base_up, base_down, up, down, now, ledger[name][0], ledger[name][1])

    def rebase(self, name, totals, reason, *, now):
        self._state[name] = (totals[0], totals[1], 0, 0, now, totals[0], totals[1])

    def invalidate(self):
        self.invalidated += 1


class SyncTests(unittest.TestCase):
    def test_syncs_verified_totals_and_returns_eligible_clients(self):
        client = PanelClient('alice', 'id', 'sub', True, 0, 1000, 300)
        panel, ledger = Mock(), fresh_ledger()
        panel._request.return_value = {'obj': [{'enable': False}]}
        panel.clients.return_value = [client]
        ledger.usage.return_value = (100, 200)
        self.assertEqual(sync_bridge_usage(panel, ledger, 'source', ['alice'], now=100), [client])
        panel.push_global_totals.assert_called_once_with('source', {'alice': (100, 200)})
        ledger.invalidate.assert_not_called()
        panel.push_global_totals.reset_mock()
        with self.assertRaises(PanelError):
            sync_bridge_usage(panel, ledger, 'source', {'alice': ('changed', 'sub')}, now=100)
        panel.push_global_totals.assert_not_called()
        ledger.closed_totals.return_value = {'alice': (100, 200)}
        sync_final_usage(panel, ledger, 'source', 'epoch', {'alice': ('id', 'sub')})
        panel.push_global_totals.assert_called_once_with('source', {'alice': (100, 200)})
    def test_unknown_usage_or_active_xray_inbound_fails_closed(self):
        panel, ledger = Mock(), fresh_ledger()
        panel._request.return_value = {'obj': [{'enable': True}]}
        with self.assertRaises(PanelError): sync_bridge_usage(panel, ledger, 'source', ['alice'], now=100)
        panel.push_global_totals.assert_not_called()
        ledger.invalidate.assert_called_once()
        panel._request.return_value = {'obj': [{'enable': False}]}
        panel.clients.return_value = [PanelClient('alice', 'id', 'sub', True, 0, 1000, 0)]
        ledger.usage.return_value = None
        with self.assertRaises(MeterError): sync_bridge_usage(panel, ledger, 'source', ['alice'], now=100)

    def test_never_overwrites_higher_existing_panel_usage(self):
        panel, ledger = Mock(), fresh_ledger()
        panel._request.return_value = {'obj': [{'enable': False}]}
        panel.clients.return_value = [PanelClient('alice', 'id', 'sub', True, 0, 1000, 300, 200, 100)]
        ledger.usage.return_value = (100, 200)
        with self.assertRaises(MeterError): sync_bridge_usage(panel, ledger, 'source', ['alice'], now=100)
        panel.push_global_totals.assert_not_called()
        ledger.invalidate.assert_called_once()

    def test_enabled_gateway_inbound_merges_its_traffic_into_pushed_totals(self):
        panel, ledger = Mock(), fresh_ledger()
        panel._request.return_value = {'obj': [{'enable': True, 'remark': 'gw-in-us'},
                                               {'enable': False, 'remark': 'vgb-management'}]}
        before = PanelClient('alice', 'id', 'sub', True, 0, 1000, 70, 30, 40)
        after = PanelClient('alice', 'id', 'sub', True, 0, 1000, 370, 130, 240)
        panel.clients.side_effect = [[before], [after]]
        ledger.usage.return_value = (100, 200)
        self.assertEqual(sync_bridge_usage(panel, ledger, 'source', ['alice'], now=100), [after])
        panel.push_global_totals.assert_called_once_with('source', {'alice': (130, 240)})
        ledger.invalidate.assert_not_called()

    def test_gateway_push_stays_absolute_across_syncs(self):
        # Live regression: the first gateway push (1686 up / 7099 down) worked,
        # but the next sync pushed only the increment since that push (0, 0
        # with no new traffic) as an absolute total, so the post-push check
        # (panel reports the full cumulative total) failed and the bridge
        # retried forever without ever syncing again. The pushed total must
        # stay absolute: idle re-push repeats it, and new gateway traffic
        # grows it to the panel's new cumulative total.
        panel, ledger = Mock(), StatefulLedger(usage=(0, 0))
        panel._request.return_value = {'obj': [{'enable': True, 'remark': 'gw-in-us'},
                                               {'enable': False, 'remark': 'vgb-management'}]}
        local = {'up': 1686, 'down': 7099}
        pushed = {}

        def reported_client():
            # The real panel reports max(Xray local counters, last pushed
            # global overlay) for each direction.
            up = max(local['up'], pushed.get('alice', (0, 0))[0])
            down = max(local['down'], pushed.get('alice', (0, 0))[1])
            return PanelClient('alice', 'id', 'sub', True, 0, 0, up + down, up, down)

        panel.clients.side_effect = lambda: [reported_client()]

        def push(source, totals):
            pushed.update(totals)

        panel.push_global_totals.side_effect = push
        self.assertEqual(sync_bridge_usage(panel, ledger, 'source', ['alice'], now=1000), [reported_client()])
        panel.push_global_totals.assert_called_once_with('source', {'alice': (1686, 7099)})
        panel.push_global_totals.reset_mock()
        # Idle re-push: same totals, no error.
        self.assertEqual(sync_bridge_usage(panel, ledger, 'source', ['alice'], now=1010), [reported_client()])
        panel.push_global_totals.assert_called_once_with('source', {'alice': (1686, 7099)})
        panel.push_global_totals.reset_mock()
        # Gateway traffic grows to (2540, 1065465): the push grows with it.
        local.update(up=2540, down=1065465)
        self.assertEqual(sync_bridge_usage(panel, ledger, 'source', ['alice'], now=1020), [reported_client()])
        panel.push_global_totals.assert_called_once_with('source', {'alice': (2540, 1065465)})
        self.assertEqual(ledger.invalidated, 0)

    def test_enabled_gateway_inbound_does_not_excuse_other_enabled_inbounds(self):
        panel, ledger = Mock(), fresh_ledger()
        panel._request.return_value = {'obj': [{'enable': True, 'remark': 'gw-in-us'},
                                               {'enable': True, 'remark': 'public'}]}
        with self.assertRaises(PanelError):
            sync_bridge_usage(panel, ledger, 'source', ['alice'], now=100)
        panel.push_global_totals.assert_not_called()
