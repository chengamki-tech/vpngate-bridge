#!/usr/bin/env bash
# One-shot installer for Linux hosts (Debian/Ubuntu, RHEL/Oracle/Rocky/Alma/Fedora,
# Arch, openSUSE, Alpine; x86_64/arm64/other Docker-supported architectures; run as root).
#
#   sudo bash scripts/install.sh --domain bridge.example.com --email you@example.com
#
# Installs Docker and tools, builds the gateway and sing-box images, starts
# a loopback-only 3x-ui panel (unless --panel-url is given), obtains a
# Let's Encrypt certificate, configures nginx for HTTPS subscriptions,
# creates the first client and starts the service. Re-running it is
# safe: existing credentials, state and certificates are kept.
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

PANEL_IMAGE="ghcr.io/mhsanaei/3x-ui:v3.11.0"
GRPCURL_VERSION="v1.9.4"
GO_IMAGE="golang:1.27-alpine"
PREFIX="/opt/vpngate-bridge"
CONF="/etc/vpngate-bridge"
NETWORK="vgb-private"
PANEL_PORT=2053

DOMAIN="" EMAIL="" CERT="" KEY="" SELF_SIGNED=0 ACME_SERVER=""
PKG="" INIT="" PYTHON_BIN=""
COUNTRIES="" MAX_COUNTRIES="" FIRST_USER="user1" FIREWALL=1
PANEL_URL_ARG="" PANEL_USER_ARG="" PANEL_PASS_ARG=""

usage() {
  cat <<'USAGE'
Usage: install.sh --domain DOMAIN [options]

  --domain DOMAIN        public DNS name pointing at this host (required)
  --email EMAIL          Let's Encrypt account e-mail (default TLS method)
  --acme-server URL      ACME directory URL (default: Let's Encrypt
                         production; testing only, e.g. a local Pebble
                         server -- needs REQUESTS_CA_BUNDLE for its CA)
  --cert FILE --key FILE use an existing certificate instead
  --self-signed          throwaway certificate, for testing only
  --countries US,JP      only scan these countries (default: all)
  --max-countries N      active country cap (default 0 = unlimited;
                         the operator chooses how many countries/exits)
  --user NAME            first client to create if the panel has none (default user1)
  --panel-url URL        use an existing bridge-only 3x-ui panel
  --panel-user USER      ... and its username
  --panel-pass PASS      ... and its password (prefer editing panel.env afterwards)
  --no-firewall          do not touch ufw/firewalld/iptables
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
iptables_is_filtering() {
  command -v "$1" >/dev/null && "$1" -S INPUT 2>/dev/null | grep -Eq '^-P INPUT (DROP|REJECT)|-j (DROP|REJECT)'
}
iptables_allow() {
  local tool="$1" proto="$2" dport="$3"
  if ! "$tool" -C INPUT -p "$proto" --dport "$dport" -j ACCEPT 2>/dev/null; then
    "$tool" -I INPUT -p "$proto" --dport "$dport" -j ACCEPT
  fi
}
# Hosts with a filtering INPUT chain but no ufw/firewalld; tested in CI on
# EL and Debian userlands (gateway/install_firewall_check.sh).
iptables_open_ports() {
  local tool port
  for tool in iptables ip6tables; do
    if iptables_is_filtering "$tool"; then
      for port in 80 443 20000:60000; do
        iptables_allow "$tool" tcp "$port"
      done
      iptables_allow "$tool" udp 20000:60000
    fi
  done
  if command -v netfilter-persistent >/dev/null; then
    netfilter-persistent save >/dev/null 2>&1 || true
  elif [ -f /etc/iptables/rules.v4 ] || [ -f /etc/iptables/rules.v6 ]; then
    command -v iptables-save >/dev/null && [ -f /etc/iptables/rules.v4 ] && iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
    command -v ip6tables-save >/dev/null && [ -f /etc/iptables/rules.v6 ] && ip6tables-save > /etc/iptables/rules.v6 2>/dev/null || true
  elif [ -f /etc/sysconfig/iptables ] || [ -f /etc/sysconfig/ip6tables ]; then
    command -v iptables-save >/dev/null && [ -f /etc/sysconfig/iptables ] && iptables-save > /etc/sysconfig/iptables 2>/dev/null || true
    command -v ip6tables-save >/dev/null && [ -f /etc/sysconfig/ip6tables ] && ip6tables-save > /etc/sysconfig/ip6tables 2>/dev/null || true
  fi
}

find_python() {
  local candidate
  for candidate in python3 python3.13 python3.12 python3.11 python3.10 python3.9; do
    if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
      command -v "$candidate"
      return 0
    fi
  done
  return 1
}

svc_enable_start() {
  local name="$1"
  if [ "$INIT" = systemd ]; then
    systemctl enable --now "$name" >/dev/null
  elif [ "$INIT" = openrc ]; then
    rc-update add "$name" default >/dev/null 2>&1 || true
    rc-service "$name" start >/dev/null
  fi
}

svc_restart() {
  local name="$1"
  if [ "$INIT" = systemd ]; then
    systemctl restart "$name"
  elif [ "$INIT" = openrc ]; then
    rc-service "$name" restart
  fi
}

svc_stop() {
  local name="$1"
  if [ "$INIT" = systemd ]; then
    systemctl stop "$name" || true
  elif [ "$INIT" = openrc ]; then
    rc-service "$name" stop || true
  fi
}

svc_reload() {
  local name="$1"
  if [ "$INIT" = systemd ]; then
    systemctl reload "$name"
  elif [ "$INIT" = openrc ]; then
    rc-service "$name" reload || rc-service "$name" restart
  fi
}

nginx_conf_target() {
  local main="/etc/nginx/nginx.conf"
  if [ -f "$main" ]; then
    if grep -Eq 'include\s+/etc/nginx/conf\.d/\*\.conf|include\s+conf\.d/\*\.conf' "$main"; then
      mkdir -p /etc/nginx/conf.d
      echo "/etc/nginx/conf.d/vpngate-bridge.conf"
      return 0
    fi
    if grep -Eq 'include\s+/etc/nginx/http\.d/\*\.conf|include\s+http\.d/\*\.conf' "$main"; then
      mkdir -p /etc/nginx/http.d
      echo "/etc/nginx/http.d/vpngate-bridge.conf"
      return 0
    fi
    if grep -Eq 'include\s+/etc/nginx/vhosts\.d/\*\.conf|include\s+vhosts\.d/\*\.conf' "$main"; then
      mkdir -p /etc/nginx/vhosts.d
      echo "/etc/nginx/vhosts.d/vpngate-bridge.conf"
      return 0
    fi
    if grep -Eq 'include\s+/etc/nginx/sites-enabled/' "$main"; then
      mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled
      echo "/etc/nginx/sites-available/vpngate-bridge.conf"
      return 0
    fi
  fi
  mkdir -p /etc/nginx/conf.d
  echo "/etc/nginx/conf.d/vpngate-bridge.conf"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --email) EMAIL="${2:-}"; shift 2 ;;
    --acme-server) ACME_SERVER="${2:-}"; shift 2 ;;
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

if command -v apt-get >/dev/null; then PKG=apt
elif command -v dnf >/dev/null; then PKG=dnf
elif command -v yum >/dev/null; then PKG=yum
elif command -v pacman >/dev/null; then PKG=pacman
elif command -v zypper >/dev/null; then PKG=zypper
elif command -v apk >/dev/null; then PKG=apk
else die "unsupported Linux distribution: need apt-get, dnf, yum, pacman, zypper or apk"; fi

if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then INIT=systemd
elif command -v rc-service >/dev/null; then INIT=openrc
else die "unsupported init system: systemd or OpenRC required"; fi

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

OS_ID=""
if [ -f /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_ID="${ID:-}"
fi

step "Installing packages ($PKG / $(uname -m))"
case "$PKG" in
  apt)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    PACKAGES="ca-certificates curl python3 iproute2 openssl nginx rsync"
    [ -n "$EMAIL" ] && [ -z "$CERT" ] && PACKAGES="$PACKAGES certbot"
    command -v docker >/dev/null || PACKAGES="$PACKAGES docker.io"
    # shellcheck disable=SC2086
    apt-get install -y -qq $PACKAGES >/dev/null
    ;;
  dnf|yum)
    if [ "$OS_ID" = "fedora" ]; then
      if ! command -v docker >/dev/null && [ ! -f /etc/yum.repos.d/docker-ce.repo ]; then
        cat > /etc/yum.repos.d/docker-ce.repo <<'EOF'
[docker-ce-stable]
name=Docker CE Stable - $basearch
baseurl=https://download.docker.com/linux/fedora/$releasever/$basearch/stable
enabled=1
gpgcheck=1
gpgkey=https://download.docker.com/linux/fedora/gpg
EOF
      fi
    else
      el_ver="$(rpm -E '%{rhel}' 2>/dev/null || echo 9)"
      "$PKG" install -y -q "oracle-epel-release-el${el_ver}" 2>/dev/null || "$PKG" install -y -q epel-release 2>/dev/null || true
      if ! command -v docker >/dev/null && [ ! -f /etc/yum.repos.d/docker-ce.repo ]; then
        cat > /etc/yum.repos.d/docker-ce.repo <<EOF
[docker-ce-stable]
name=Docker CE Stable - $(uname -m)
baseurl=https://download.docker.com/linux/centos/${el_ver}/$(uname -m)/stable
enabled=1
gpgcheck=1
gpgkey=https://download.docker.com/linux/centos/gpg
EOF
      fi
    fi
    PACKAGES="ca-certificates curl python3 iproute openssl nginx rsync iptables-nft"
    [ -n "$EMAIL" ] && [ -z "$CERT" ] && PACKAGES="$PACKAGES certbot"
    command -v docker >/dev/null || PACKAGES="$PACKAGES docker-ce docker-ce-cli containerd.io"
    if [ "$PKG" = dnf ]; then
      # --allowerasing: EL images ship curl-minimal, whose version can skew
      # against the curl in the repos; without it the solver refuses the job.
      # shellcheck disable=SC2086
      dnf install -y -q --allowerasing $PACKAGES >/dev/null
    else
      # shellcheck disable=SC2086
      yum install -y -q $PACKAGES >/dev/null
    fi
    # EPEL ships iptables-legacy, which can win docker-ce's (iptables-nft or
    # iptables) dependency and fail on EL nf_tables kernels without iptable_nat.
    if [ -x /usr/sbin/iptables-nft ] && command -v alternatives >/dev/null; then
      alternatives --set iptables /usr/sbin/iptables-nft >/dev/null 2>&1 || true
    fi
    ;;
  pacman)
    PACKAGES="ca-certificates curl python iproute2 openssl nginx rsync"
    [ -n "$EMAIL" ] && [ -z "$CERT" ] && PACKAGES="$PACKAGES certbot"
    command -v docker >/dev/null || PACKAGES="$PACKAGES docker"
    # shellcheck disable=SC2086
    pacman -Sy --noconfirm --needed $PACKAGES >/dev/null
    ;;
  zypper)
    PACKAGES="ca-certificates curl python3 iproute2 openssl nginx rsync"
    [ -n "$EMAIL" ] && [ -z "$CERT" ] && PACKAGES="$PACKAGES certbot"
    command -v docker >/dev/null || PACKAGES="$PACKAGES docker"
    # shellcheck disable=SC2086
    zypper --non-interactive install -y $PACKAGES >/dev/null
    ;;
  apk)
    PACKAGES="bash ca-certificates curl python3 iproute2 openssl nginx rsync"
    [ -n "$EMAIL" ] && [ -z "$CERT" ] && PACKAGES="$PACKAGES certbot"
    command -v docker >/dev/null || PACKAGES="$PACKAGES docker"
    # shellcheck disable=SC2086
    apk add --no-cache $PACKAGES >/dev/null
    ;;
esac

svc_enable_start docker
PYTHON_BIN="$(find_python)" || die "Python 3.9+ required"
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
    svc_stop nginx
    if [ -n "$ACME_SERVER" ]; then
      certbot certonly --standalone --non-interactive --agree-tos --server "$ACME_SERVER" -m "$EMAIL" -d "$DOMAIN"
    else
      certbot certonly --standalone --non-interactive --agree-tos -m "$EMAIL" -d "$DOMAIN"
    fi
  fi
  # The bridge bind-mounts the certificate at start, so a renewal needs a
  # clean service restart (a normal stop closes the accounting epoch).
  install -d /etc/letsencrypt/renewal-hooks/deploy
  cat > /etc/letsencrypt/renewal-hooks/deploy/vpngate-bridge.sh <<'HOOK'
#!/bin/sh
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  if systemctl is-active --quiet nginx; then systemctl reload nginx; fi
  systemctl try-restart vpngate-bridge || true
elif command -v rc-service >/dev/null 2>&1; then
  if rc-service nginx status >/dev/null 2>&1; then rc-service nginx reload || rc-service nginx restart; fi
  if rc-service vpngate-bridge status >/dev/null 2>&1; then rc-service vpngate-bridge restart; fi
fi
HOOK
  chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/vpngate-bridge.sh
  # Renewal uses the standalone authenticator on port 80, which nginx holds,
  # so stop nginx before the challenge and start it back afterwards.
  install -d /etc/letsencrypt/renewal-hooks/pre /etc/letsencrypt/renewal-hooks/post
  cat > /etc/letsencrypt/renewal-hooks/pre/vpngate-bridge.sh <<'HOOK'
#!/bin/sh
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl stop nginx || true
elif command -v rc-service >/dev/null 2>&1; then
  rc-service nginx stop || true
fi
HOOK
  cat > /etc/letsencrypt/renewal-hooks/post/vpngate-bridge.sh <<'HOOK'
#!/bin/sh
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl start nginx || true
elif command -v rc-service >/dev/null 2>&1; then
  rc-service nginx start || true
fi
HOOK
  chmod 0755 /etc/letsencrypt/renewal-hooks/pre/vpngate-bridge.sh /etc/letsencrypt/renewal-hooks/post/vpngate-bridge.sh
  if [ "$INIT" = systemd ]; then
    for timer in certbot-renew.timer certbot.timer; do
      systemctl enable --now "$timer" 2>/dev/null || true
    done
  fi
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
VGB_PYTHON="$PYTHON_BIN"
VGB_EXTRA_ARGS="${EXTRA# }"
ENV

if [ "$INIT" = systemd ]; then
  sed "s#/usr/bin/python3#${PYTHON_BIN}#g" "$PREFIX/deploy/vpngate-bridge.service" > /etc/systemd/system/vpngate-bridge.service
  chmod 0644 /etc/systemd/system/vpngate-bridge.service
else
  cat > /etc/init.d/vpngate-bridge <<OPENRC
#!/sbin/openrc-run
description="VPNGate bridge controller"
directory="/opt/vpngate-bridge"
command="${PYTHON_BIN}"
command_background="yes"
pidfile="/run/vpngate-bridge.pid"
retry="TERM/120/KILL/5"
output_log="/var/log/vpngate-bridge.log"
error_log="/var/log/vpngate-bridge.log"

depend() {
  need docker net
}

start_pre() {
  install -d -m 0700 /var/lib/vpngate-bridge
  set -a
  . /etc/vpngate-bridge/panel.env
  . /etc/vpngate-bridge/bridge.env
  set +a
  "${PYTHON_BIN}" -m vpngate_bridge.doctor --skip panel --network "\${VGB_NETWORK}" \
    --hostname "\${VGB_HOSTNAME}" --certificate "\${VGB_CERTIFICATE}" --key "\${VGB_KEY}" \
    --state-dir /var/lib/vpngate-bridge
}

start() {
  ebegin "Starting vpngate-bridge"
  set -a
  . /etc/vpngate-bridge/panel.env
  . /etc/vpngate-bridge/bridge.env
  set +a
  # shellcheck disable=SC2086
  start-stop-daemon --start --background --make-pidfile --pidfile "\${pidfile}" \
    --chdir "\${directory}" --stdout "\${output_log}" --stderr "\${error_log}" \
    --exec "\${command}" -- -m vpngate_bridge.service --state-dir /var/lib/vpngate-bridge \
    --network "\${VGB_NETWORK}" --hostname "\${VGB_HOSTNAME}" \
    --certificate "\${VGB_CERTIFICATE}" --key "\${VGB_KEY}" \${VGB_EXTRA_ARGS:-}
  eend \$?
}
OPENRC
  chmod 0755 /etc/init.d/vpngate-bridge
fi
install -m 0755 "$PREFIX/scripts/vgb" /usr/local/bin/vgb

step "Configuring nginx (HTTPS subscriptions only)"
NGINX_CONF="$(nginx_conf_target)"
sed -e "s#bridge.example.com#$DOMAIN#g" \
    -e "s#/etc/vpngate-bridge/tls/fullchain.pem#$CERT#" \
    -e "s#/etc/vpngate-bridge/tls/privkey.pem#$KEY#" \
    "$PREFIX/deploy/nginx.conf" > "$NGINX_CONF"
if [[ "$NGINX_CONF" == /etc/nginx/sites-available/* ]]; then
  ln -sf "$NGINX_CONF" /etc/nginx/sites-enabled/vpngate-bridge.conf
fi
nginx -t -q
if command -v selinuxenabled >/dev/null && selinuxenabled && command -v setsebool >/dev/null; then
  setsebool -P httpd_can_network_connect 1 >/dev/null
fi
svc_enable_start nginx
svc_reload nginx

if [ "$FIREWALL" -eq 1 ]; then
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q 'Status: active'; then
    step "Opening firewall ports"
    ufw allow 80/tcp >/dev/null
    ufw allow 443/tcp >/dev/null
    ufw allow 20000:60000/tcp >/dev/null
    ufw allow 20000:60000/udp >/dev/null
  elif command -v firewall-cmd >/dev/null && [ "$INIT" = systemd ] && systemctl is-active --quiet firewalld; then
    step "Opening firewall ports"
    firewall-cmd --permanent --add-service=http --add-service=https >/dev/null
    firewall-cmd --permanent --add-port=20000-60000/tcp --add-port=20000-60000/udp >/dev/null
    firewall-cmd --reload >/dev/null
  elif iptables_is_filtering iptables || iptables_is_filtering ip6tables; then
    step "Opening firewall ports"
    iptables_open_ports
  fi
fi

step "Preparing the panel and first client"
set -a
# shellcheck disable=SC1090
. "$PANEL_ENV"
set +a
(cd "$PREFIX" && "$PYTHON_BIN" -m vpngate_bridge.setup_panel --wait 90 --add-client "$FIRST_USER" --if-none)

step "Preflight check"
(cd "$PREFIX" && "$PYTHON_BIN" -m vpngate_bridge.doctor --network "$NETWORK" --hostname "$DOMAIN" \
  --certificate "$CERT" --key "$KEY") || die "preflight failed; fix the FAIL lines and re-run"

step "Starting vpngate-bridge"
if [ "$INIT" = systemd ]; then
  systemctl daemon-reload
  systemctl enable vpngate-bridge >/dev/null
  systemctl restart vpngate-bridge
else
  rc-update add vpngate-bridge default >/dev/null 2>&1 || true
  svc_restart vpngate-bridge
fi

cat <<DONE

Installed ($PKG / $INIT / $(uname -m)). The first VPNGate scan probes relays one by one and can take
10-30 minutes; if nothing qualifies the service retries every 5 minutes.

  vgb status          service state
  vgb logs            follow the log
  vgb links           subscription URLs (secret!) once ready
  vgb add-user NAME   add a client      vgb users   list clients
  vgb doctor          re-run the preflight check

Panel (loopback only): ssh -L $PANEL_PORT:127.0.0.1:$PANEL_PORT root@$DOMAIN
then open the PANEL_URL from $PANEL_ENV in your browser.
DONE
