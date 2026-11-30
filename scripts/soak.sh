#!/usr/bin/env bash
# Isolated long-running soak of the bridge on a shared host, driven from a workstation.
#
#   scripts/soak.sh up      build into its own namespace and start the stack
#   scripts/soak.sh load    run load + failover from inside the host
#   scripts/soak.sh down    stop the service and remove everything this script created
#
# Everything lives under /opt/$NS, container/volume/network/image names carry $NS, loopback
# ports are 28xxx/42xxx, no systemd unit, nginx or system package is touched, and the
# images are layered on the host's existing ones (no compile on the host).
set -euo pipefail

HOST="${SOAK_HOST:?set SOAK_HOST to the ssh host of the test machine}"
NS="${SOAK_NS:-gwsoak}"
COUNTRIES="${SOAK_COUNTRIES:-JP}"
CACHE="${SOAK_CACHE:-$HOME/.cache/vgb-soak}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PANEL_PORT=28053 SUB_PORT=28080 STATS_PORT=28085 API_PORT=28091
FIRST_PORT=42000 LAST_PORT=42999
DIR="/opt/$NS"

die() { echo "soak: $*" >&2; exit 1; }
R() { ssh -o BatchMode=yes -o ConnectTimeout=20 "$HOST" "$@"; }

build_singbox() {
  [ -x "$CACHE/sing-box-linux" ] && return 0
  command -v go >/dev/null || die "go is required to cross-build sing-box"
  mkdir -p "$CACHE"
  local arch; arch="$(R uname -m)"
  case "$arch" in
    aarch64|arm64) arch=arm64 ;;
    x86_64|amd64) arch=amd64 ;;
    armv7l|armv6l) arch=arm ;;
    ppc64le|s390x|riscv64) ;;
    *) die "unsupported host arch $arch" ;;
  esac
  [ -d "$CACHE/src" ] || git clone -q --depth 1 --branch v1.14.4 https://github.com/SagerNet/sing-box.git "$CACHE/src"
  [ "$(git -C "$CACHE/src" rev-parse HEAD)" = c005f35300ce76427dc285481ec5695f5b179cd2 ] || die "unexpected sing-box revision"
  git -C "$CACHE/src" checkout -q -- . && git -C "$CACHE/src" clean -fdq
  python3 "$ROOT/bridge/patch_singbox.py" "$CACHE/src"
  (cd "$CACHE/src" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath \
    -tags with_quic,with_v2ray_api -o "$CACHE/sing-box-linux" ./cmd/sing-box)
}

precheck() {
  R "set -e
    [ ! -e $DIR ] || { echo '$DIR already exists (run down first)'; exit 1; }
    free=\$(df --output=avail -BM / | tail -1 | tr -dc 0-9)
    [ \"\$free\" -ge 3000 ] || { echo \"only \${free} MB free on /, need 3000\"; exit 1; }
    if docker ps --format '{{.Names}}' | grep -q '^gwtest'; then echo 'another test stack (gwtest*) is running; wait for it'; exit 1; fi
    for p in $PANEL_PORT $SUB_PORT $STATS_PORT $API_PORT; do ss -ltn | grep -q \":\$p \" && { echo \"port \$p busy\"; exit 1; }; done
    echo precheck ok" || die "precheck failed"
}

up() {
  precheck
  build_singbox
  local tmp; tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' RETURN
  git -C "$ROOT" archive --format=tar.gz -o "$tmp/src.tgz" HEAD
  R "sudo -n mkdir -p $DIR && sudo -n chown \$(id -un):\$(id -gn) $DIR && chmod 0700 $DIR && mkdir -m 0700 $DIR/src $DIR/tls $DIR/state"
  scp -q "$tmp/src.tgz" "$CACHE/sing-box-linux" "$HOST:$DIR/"
  R "set -euo pipefail; cd $DIR
    tar -xzf src.tgz -C src && mv sing-box-linux src/.soak-sing-box && chmod 0755 src/.soak-sing-box
    cat > Dockerfile.gateway <<'EOF'
FROM vpngate-gateway:latest
COPY vpngate_bridge /app/vpngate_bridge
COPY gateway/gateway.py /app/gateway.py
COPY gateway/sockd.conf /etc/sockd.conf
EOF
    cat > Dockerfile.bridge <<'EOF'
FROM vpngate-sing-box:latest
COPY .soak-sing-box /usr/local/bin/sing-box
COPY vpngate_bridge/__init__.py vpngate_bridge/lease.py /app/vpngate_bridge/
COPY bridge/entrypoint.py /app/entrypoint.py
EOF
    docker build -q -f Dockerfile.gateway -t vpngate-gateway:$NS src >/dev/null
    docker build -q -f Dockerfile.bridge -t vpngate-sing-box:$NS src >/dev/null
    docker network create $NS-private >/dev/null
    openssl req -x509 -newkey rsa:2048 -nodes -days 3 -keyout tls/key.pem -out tls/cert.pem -subj /CN=bridge.test \
      -addext subjectAltName=DNS:bridge.test,IP:127.0.0.1 2>/dev/null
    docker run --rm --entrypoint cat vpngate-sing-box:$NS /usr/local/bin/sing-box > sing-box-client && chmod 0755 sing-box-client
    user=soak\$(openssl rand -hex 3); pass=\$(openssl rand -hex 12); base=/\$(openssl rand -hex 6)/
    docker volume create $NS-panel >/dev/null
    docker run --rm -v $NS-panel:/etc/x-ui --entrypoint /app/x-ui ghcr.io/mhsanaei/3x-ui:v3.11.0 setting \
      -username \"\$user\" -password \"\$pass\" -webBasePath \"\$base\" -port 2053 >/dev/null
    docker run -d --name $NS-panel --memory 256m --cpus 0.25 -e XUI_ENABLE_FAIL2BAN=false -v $NS-panel:/etc/x-ui \
      -p 127.0.0.1:$PANEL_PORT:2053 ghcr.io/mhsanaei/3x-ui:v3.11.0 >/dev/null
    (umask 077; printf 'PANEL_URL=\"http://127.0.0.1:$PANEL_PORT%s\"\nPANEL_USERNAME=\"%s\"\nPANEL_PASSWORD=\"%s\"\n' \"\$base\" \"\$user\" \"\$pass\" > panel.env)
    set -a; . ./panel.env; set +a
    cd src && python3 -m vpngate_bridge.setup_panel --wait 90 --add-client soak1
    cd $DIR/src
    PYTHONPATH=. PATH=/usr/local/bin:\$PATH setsid nohup python3 -m vpngate_bridge.service --state-dir $DIR/state --network $NS-private \
      --hostname bridge.test --certificate $DIR/tls/cert.pem --key $DIR/tls/key.pem --listen 127.0.0.1 \
      --subscription-port $SUB_PORT --stats-port $STATS_PORT --gateway-api-port $API_PORT \
      --gateway-api-token-file $DIR/api.token --first-port $FIRST_PORT --last-port $LAST_PORT \
      --cpus 0.25 --memory-mb 96 --gateway-image vpngate-gateway:$NS --bridge-image vpngate-sing-box:$NS \
      --countries $COUNTRIES --max-countries 1 > $DIR/service.log 2>&1 < /dev/null &
    echo \$! > $DIR/service.pid"
  echo "soak: stack started; waiting for the first scan (up to 40 min; the host has 1 CPU)"
  for _ in $(seq 1 240); do
    if R "[ -f $DIR/state/access.json ]"; then echo "soak: service ready"; return 0; fi
    R "kill -0 \$(cat $DIR/service.pid)" 2>/dev/null || { R "tail -5 $DIR/service.log" || true; die "service exited"; }
    sleep 10
  done
  die "service did not become ready in 40 minutes"
}

load() {
  R "cd $DIR/src && PYTHONPATH=. python3 -m gateway.soak_load --state-dir $DIR/state --sing-box $DIR/sing-box-client \
     --cert $DIR/tls/cert.pem --duration ${SOAK_DURATION:-3600} --kill-at ${SOAK_KILL_AT:-900}"
}

down() {
  R "cd $DIR 2>/dev/null || exit 0
    if [ -f service.pid ] && kill -0 \$(cat service.pid) 2>/dev/null; then
      kill -TERM \$(cat service.pid)
      for _ in \$(seq 1 150); do kill -0 \$(cat service.pid) 2>/dev/null || break; sleep 1; done
      kill -0 \$(cat service.pid) 2>/dev/null && { echo 'service did not stop in 150s; leaving it for inspection'; exit 1; }
    fi
    docker rm -f $NS-panel >/dev/null 2>&1 || true
    docker volume rm $NS-panel >/dev/null 2>&1 || true
    docker network rm $NS-private >/dev/null 2>&1 || true
    docker rmi vpngate-gateway:$NS vpngate-sing-box:$NS >/dev/null 2>&1 || true
    cd / && sudo -n rm -rf $DIR
    echo 'removed:'; docker ps --format '{{.Names}}' | sort"
}

case "${1:-}" in
  up) up ;;
  load) load ;;
  down) down ;;
  *) echo "usage: $0 up|load|down" >&2; exit 2 ;;
esac
