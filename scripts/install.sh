#!/usr/bin/env bash
# One-shot installer for a fresh Debian/Ubuntu host (run as root).
#
#   sudo bash scripts/install.sh --domain bridge.example.com --email you@example.com
#
# Installs Docker and tools, builds the gateway and sing-box images, starts
# a loopback-only 3x-ui panel (unless --panel-url is given), obtains a
# Let's Encrypt certificate, configures nginx for HTTPS subscriptions,
# creates the first client and starts the systemd service. Re-running it is
# safe: existing credentials, state and certificates are kept.
#
# Experimental software: read README.md before exposing it to anyone.
set -euo pipefail

PANEL_IMAGE="ghcr.io/mhsanaei/3x-ui:v3.11.0"
GRPCURL_VERSION="v1.9.4"
GO_IMAGE="golang:1.27-alpine"
PREFIX="/opt/vpngate-bridge"
CONF="/etc/vpngate-bridge"
NETWORK="vgb-private"
PANEL_PORT=2053

DOMAIN="" EMAIL="" CERT="" KEY="" SELF_SIGNED=0
COUNTRIES="" MAX_COUNTRIES="" FIRST_USER="user1" FIREWALL=1
PANEL_URL_ARG="" PANEL_USER_ARG="" PANEL_PASS_ARG=""

usage() {
  cat <<'USAGE'
Usage: install.sh --domain DOMAIN [options]

  --domain DOMAIN        public DNS name pointing at this host (required)
  --email EMAIL          Let's Encrypt account e-mail (default TLS method)
  --cert FILE --key FILE use an existing certificate instead
  --self-signed          throwaway certificate, for testing only
  --countries US,JP      only scan these countries (default: all)
  --max-countries N      active country cap (default 0 = unlimited;
                         the operator chooses how many countries/exits)
  --user NAME            first client to create if the panel has none (default user1)
  --panel-url URL        use an existing bridge-only 3x-ui panel
  --panel-user USER      ... and its username
  --panel-pass PASS      ... and its password (prefer editing panel.env afterwards)
  --no-firewall          do not touch ufw
USAGE
}

die() { echo "install: $*" >&2; exit 1; }
# panel.env is read by both systemd and bash: plain double-quoted values only.
env_value_ok() { [[ "$1" =~ ^[^\"\$\`\\[:cntrl:]]+$ ]]; }
write_panel_env() {
  for value in "$1" "$2" "$3"; do
    env_value_ok "$value" || die 'panel URL/user/password must not contain quotes, $, backticks, backslashes or control characters'
  done
  (umask 077; printf 'PANEL_URL="%s"\nPANEL_USERNAME="%s"\nPANEL_PASSWORD="%s"\n' "$1" "$2" "$3" > "$PANEL_ENV")
}
step() { printf '\n==> %s\n' "$*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --email) EMAIL="${2:-}"; shift 2 ;;
    --cert) CERT="${2:-}"; shift 2 ;;
    --key) KEY="${2:-}"; shift 2 ;;
    --self-signed) SELF_SIGNED=1; shift ;;
    --countries) COUNTRIES="${2:-}"; shift 2 ;;
    --max-countries) MAX_COUNTRIES="${2:-}"; shift 2 ;;
    --user) FIRST_USER="${2:-}"; shift 2 ;;
    --panel-url) PANEL_URL_ARG="${2:-}"; shift 2 ;;
    --panel-user) PANEL_USER_ARG="${2:-}"; shift 2 ;;
    --panel-pass) PANEL_PASS_ARG="${2:-}"; shift 2 ;;
    --no-firewall) FIREWALL=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown option $1" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
[ "$(uname -s)" = Linux ] || die "Linux required"
command -v apt-get >/dev/null || die "only Debian/Ubuntu (apt) hosts are supported"
[[ "$DOMAIN" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$ ]] \
  || die "--domain must be a DNS name such as bridge.example.com"
if [ -n "$CERT$KEY" ]; then
  [ -f "$CERT" ] && [ -f "$KEY" ] || die "--cert and --key must both name existing files"
elif [ "$SELF_SIGNED" -eq 0 ] && [ -z "$EMAIL" ]; then
  die "choose a TLS method: --email (Let's Encrypt), --cert/--key, or --self-signed"
fi
if [ -n "$COUNTRIES" ] && ! [[ "$COUNTRIES" =~ ^[A-Za-z]{2}(,[A-Za-z]{2})*$ ]]; then
  die "--countries must look like US or US,JP"
fi
if [ -n "$MAX_COUNTRIES" ] && ! [[ "$MAX_COUNTRIES" =~ ^(0|[1-9][0-9]*)$ ]]; then
  die "--max-countries must be 0 (unlimited) or a positive integer"
fi
[[ "$FIRST_USER" =~ ^[!-~]{1,128}$ ]] || die "--user must be printable ASCII without spaces"
if [ -n "$PANEL_URL_ARG" ] && { [ -z "$PANEL_USER_ARG" ] || [ -z "$PANEL_PASS_ARG" ]; }; then
  die "--panel-url needs --panel-user and --panel-pass"
fi

SOURCE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[ -f "$SOURCE/vpngate_bridge/service.py" ] || die "run this script from a vpngate-bridge checkout"

step "Installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
PACKAGES="ca-certificates curl python3 iproute2 openssl nginx rsync"
[ -n "$EMAIL" ] && [ -z "$CERT" ] && PACKAGES="$PACKAGES certbot"
command -v docker >/dev/null || PACKAGES="$PACKAGES docker.io"
# shellcheck disable=SC2086
apt-get install -y -qq $PACKAGES >/dev/null
systemctl enable --now docker >/dev/null
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || die "Python 3.9+ required"
modprobe tun 2>/dev/null || true
[ -c /dev/net/tun ] || die "/dev/net/tun is unavailable (enable TUN for this VPS)"

step "Copying code to $PREFIX"
mkdir -p "$PREFIX"
if [ "$SOURCE" != "$PREFIX" ]; then
  rsync -a --delete --exclude .git --exclude state --exclude '__pycache__' "$SOURCE/" "$PREFIX/"
fi

step "Building Docker images (the sing-box build takes a few minutes)"
docker build -q -f "$PREFIX/gateway/Dockerfile" -t vpngate-gateway "$PREFIX" >/dev/null
docker build -q -f "$PREFIX/bridge/Dockerfile" -t vpngate-sing-box "$PREFIX" >/dev/null
docker network inspect "$NETWORK" >/dev/null 2>&1 || docker network create "$NETWORK" >/dev/null

if ! command -v grpcurl >/dev/null; then
  step "Building grpcurl $GRPCURL_VERSION"
  docker run --rm -e CGO_ENABLED=0 -e GOBIN=/out -v /usr/local/bin:/out "$GO_IMAGE" \
    go install "github.com/fullstorydev/grpcurl/cmd/grpcurl@$GRPCURL_VERSION"
fi

install -d -m 0700 "$CONF"
PANEL_ENV="$CONF/panel.env"
if [ -n "$PANEL_URL_ARG" ]; then
  step "Using existing panel"
  write_panel_env "$PANEL_URL_ARG" "$PANEL_USER_ARG" "$PANEL_PASS_ARG"
elif [ ! -f "$PANEL_ENV" ]; then
  step "Starting a loopback-only 3x-ui panel"
  user="vgb$(openssl rand -hex 4)"
  pass="$(openssl rand -hex 16)"
  base="/$(openssl rand -hex 8)/"
  docker volume create vgb-panel >/dev/null
  docker run --rm -v vgb-panel:/etc/x-ui --entrypoint /app/x-ui "$PANEL_IMAGE" \
    setting -username "$user" -password "$pass" -webBasePath "$base" -port "$PANEL_PORT" >/dev/null
  write_panel_env "http://127.0.0.1:$PANEL_PORT$base" "$user" "$pass"
fi
chmod 0600 "$PANEL_ENV"
if [ -z "$PANEL_URL_ARG" ] && ! docker container inspect vgb-panel >/dev/null 2>&1; then
  docker run -d --name vgb-panel --restart unless-stopped -e XUI_ENABLE_FAIL2BAN=false \
    -v vgb-panel:/etc/x-ui -p "127.0.0.1:$PANEL_PORT:$PANEL_PORT" "$PANEL_IMAGE" >/dev/null
fi
docker start vgb-panel >/dev/null 2>&1 || true

step "TLS certificate"
if [ -n "$CERT" ]; then
  :
elif [ "$SELF_SIGNED" -eq 1 ]; then
  CERT="$CONF/tls/fullchain.pem" KEY="$CONF/tls/privkey.pem"
  install -d -m 0700 "$CONF/tls"
  if [ ! -f "$CERT" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout "$KEY" -out "$CERT" \
      -subj "/CN=$DOMAIN" -addext "subjectAltName=DNS:$DOMAIN" 2>/dev/null
  fi
  echo "WARNING: self-signed certificate; clients must allow insecure TLS. Testing only."
else
  CERT="/etc/letsencrypt/live/$DOMAIN/fullchain.pem" KEY="/etc/letsencrypt/live/$DOMAIN/privkey.pem"
  if [ ! -f "$CERT" ]; then
    systemctl stop nginx || true
    certbot certonly --standalone --non-interactive --agree-tos -m "$EMAIL" -d "$DOMAIN"
  fi
  # The bridge bind-mounts the certificate at start, so a renewal needs a
  # clean service restart (a normal stop closes the accounting epoch).
  install -d /etc/letsencrypt/renewal-hooks/deploy
  cat > /etc/letsencrypt/renewal-hooks/deploy/vpngate-bridge.sh <<'HOOK'
#!/bin/sh
systemctl reload nginx || true
systemctl try-restart vpngate-bridge || true
HOOK
  chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/vpngate-bridge.sh
fi

step "Writing service configuration"
EXTRA=""
[ -n "$COUNTRIES" ] && EXTRA="--countries ${COUNTRIES^^}"
[ -n "$MAX_COUNTRIES" ] && EXTRA="$EXTRA --max-countries $MAX_COUNTRIES"
(umask 077; cat > "$CONF/bridge.env") <<ENV
VGB_HOSTNAME="$DOMAIN"
VGB_CERTIFICATE="$CERT"
VGB_KEY="$KEY"
VGB_NETWORK="$NETWORK"
VGB_EXTRA_ARGS="${EXTRA# }"
ENV
install -m 0644 "$PREFIX/deploy/vpngate-bridge.service" /etc/systemd/system/vpngate-bridge.service
install -m 0755 "$PREFIX/scripts/vgb" /usr/local/bin/vgb

step "Configuring nginx (HTTPS subscriptions only)"
sed -e "s#bridge.example.com#$DOMAIN#g" \
    -e "s#/etc/vpngate-bridge/tls/fullchain.pem#$CERT#" \
    -e "s#/etc/vpngate-bridge/tls/privkey.pem#$KEY#" \
    "$PREFIX/deploy/nginx.conf" > /etc/nginx/conf.d/vpngate-bridge.conf
nginx -t -q
systemctl enable --now nginx >/dev/null
systemctl reload nginx

if [ "$FIREWALL" -eq 1 ] && command -v ufw >/dev/null && ufw status | grep -q 'Status: active'; then
  step "Opening firewall ports"
  ufw allow 80/tcp >/dev/null
  ufw allow 443/tcp >/dev/null
  ufw allow 20000:60000/tcp >/dev/null
  ufw allow 20000:60000/udp >/dev/null
fi

step "Preparing the panel and first client"
set -a
# shellcheck disable=SC1090
. "$PANEL_ENV"
set +a
(cd "$PREFIX" && python3 -m vpngate_bridge.setup_panel --wait 90 --add-client "$FIRST_USER" --if-none)

step "Preflight check"
(cd "$PREFIX" && python3 -m vpngate_bridge.doctor --network "$NETWORK" --hostname "$DOMAIN" \
  --certificate "$CERT" --key "$KEY") || die "preflight failed; fix the FAIL lines and re-run"

step "Starting vpngate-bridge"
systemctl daemon-reload
systemctl enable vpngate-bridge >/dev/null
systemctl restart vpngate-bridge

cat <<DONE

Installed. The first VPNGate scan probes relays one by one and can take
10-30 minutes; if nothing qualifies the service retries every 5 minutes.

  vgb status          service state
  vgb logs            follow the log
  vgb links           subscription URLs (secret!) once ready
  vgb add-user NAME   add a client      vgb users   list clients
  vgb doctor          re-run the preflight check

Panel (loopback only): ssh -L $PANEL_PORT:127.0.0.1:$PANEL_PORT root@$DOMAIN
then open the PANEL_URL from $PANEL_ENV in your browser.
DONE
