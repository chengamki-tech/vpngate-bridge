#!/usr/bin/env bash
# Live acceptance steps for an installed host (used by live-install.yml).
# Never prints subscription URLs or credentials.
set -euo pipefail

STATE=/var/lib/vpngate-bridge
CONF=/etc/vpngate-bridge

wait_ready() {
  for _ in $(seq 1 240); do
    if vgb links > /tmp/vgb-links 2>/dev/null; then
      url="$(head -n1 /tmp/vgb-links | cut -f2)"
      count="$(curl -fsS -k --resolve bridge.test:443:127.0.0.1 "$url" | base64 -d | grep -c '://' || true)"
      if [ "$count" -ge 2 ]; then
        echo "ready: subscription served $count links"
        return 0
      fi
    fi
    echo "waiting: service $(systemctl is-active vpngate-bridge || true)"
    sleep 10
  done
  echo "service did not become ready" >&2
  return 1
}

served_fingerprint() {
  port="$(head -n1 /tmp/vgb-links | cut -f2 | xargs -I{} curl -fsS -k --resolve bridge.test:443:127.0.0.1 {} \
    | base64 -d | grep '^vless://' | head -n1 | sed -E 's#^[^@]+@[^:]+:([0-9]+).*#\1#')"
  echo | openssl s_client -connect "127.0.0.1:$port" -servername bridge.test 2>/dev/null \
    | openssl x509 -noout -fingerprint -sha256
}

wait_stopped() {
  for _ in $(seq 1 60); do
    systemctl is-active --quiet vpngate-bridge || return 0
    sleep 1
  done
  return 1
}

bridge_container() { docker ps -q --filter label=org.vpngate-bridge.bridge | head -n1; }

# How many audited accept-last-sample decisions exist. Must be called while
# the service is stopped: the running service holds scan.lock, so reconcile
# refuses while it is active.
audit_count() {
  vgb reconcile --audit | grep -c 'accept-last-sample' || true
}

case "$1" in
  ready) wait_ready ;;
  renew)
    before="$(served_fingerprint)"
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout "$CONF/tls/privkey.pem.new" \
      -out "$CONF/tls/fullchain.pem.new" -subj /CN=bridge.test -addext subjectAltName=DNS:bridge.test 2>/dev/null
    mv "$CONF/tls/privkey.pem.new" "$CONF/tls/privkey.pem"
    mv "$CONF/tls/fullchain.pem.new" "$CONF/tls/fullchain.pem"
    expected="$(openssl x509 -noout -fingerprint -sha256 -in "$CONF/tls/fullchain.pem")"
    # Same commands as the Let's Encrypt deploy hook written by install.sh.
    systemctl reload nginx
    systemctl try-restart vpngate-bridge
    wait_ready
    after="$(served_fingerprint)"
    echo "before: $before"; echo "after:  $after"
    [ "$after" = "$expected" ] && [ "$after" != "$before" ]
    ;;
  controller-crash)
    systemctl kill --signal=SIGKILL vpngate-bridge
    wait_stopped
    # The orphaned bridge stops itself on lease expiry and writes its final snapshot.
    for _ in $(seq 1 60); do [ -z "$(bridge_container)" ] && break; sleep 1; done
    [ -z "$(bridge_container)" ]
    vgb reconcile | tee /tmp/vgb-reconcile
    grep -q 'finishes by itself\|nothing to reconcile' /tmp/vgb-reconcile
    systemctl start vpngate-bridge
    wait_ready
    ;;
  hard-crash)
    container="$(bridge_container)"
    [ -n "$container" ]
    systemctl kill --signal=SIGKILL vpngate-bridge
    docker kill "$container" >/dev/null
    wait_stopped
    ls "$STATE"/recovery-*.json >/dev/null
    audit_before="$(audit_count)"
    # Generic recovery: the service either recovers by itself (a missing final
    # snapshot is reconciled from the last sample) or stays stopped until an
    # operator reconciles. Either path is acceptable; what must hold either
    # way is that the lost epoch is closed at its last sample (never zero)
    # and the service comes back ready.
    systemctl start vpngate-bridge || true
    recovered=false
    for _ in $(seq 1 12); do
      if systemctl is-active --quiet vpngate-bridge; then recovered=true; break; fi
      sleep 5
    done
    if "$recovered"; then
      # Self-recovery path: the service started on its own.
      wait_ready
    else
      # Blocked path: the epoch is still pending; reconcile it, then start.
      [ -n "$(ls "$STATE"/recovery-*.json 2>/dev/null)" ]
      set +e; vgb reconcile; code=$?; set -e
      [ "$code" -eq 2 ]
      vgb reconcile --accept-last-sample --reason "CI hard-crash acceptance"
      systemctl start vpngate-bridge
      wait_ready
    fi
    # The service holds scan.lock while it runs, so the final accounting
    # check runs with the service stopped: stop it, verify nothing is left
    # to reconcile and the lost epoch was closed at its last sample, then
    # start it again and confirm it is ready.
    systemctl stop vpngate-bridge
    wait_stopped
    vgb reconcile | grep -q 'nothing to reconcile'
    audit_after="$(audit_count)"
    [ "$audit_after" -gt "$audit_before" ]
    systemctl start vpngate-bridge
    wait_ready
    ;;
  *) echo "usage: $0 ready|renew|controller-crash|hard-crash" >&2; exit 2 ;;
esac
