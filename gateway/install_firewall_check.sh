#!/usr/bin/env bash
# Runs inside a distro container (NET_ADMIN): install.sh's own iptables code must
# open the bridge ports on a default-DROP host, persist them, and stay idempotent.
set -euo pipefail
if command -v dnf >/dev/null; then
  dnf -y -q install iptables-nft >/dev/null
  mkdir -p /etc/sysconfig && : > /etc/sysconfig/iptables && persisted=/etc/sysconfig/iptables
else
  apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y iptables >/dev/null
  mkdir -p /etc/iptables && : > /etc/iptables/rules.v4 && persisted=/etc/iptables/rules.v4
fi
iptables -P INPUT DROP
eval "$(sed -n -e '/^iptables_is_filtering() {/,/^}/p' -e '/^iptables_allow() {/,/^}/p' \
  -e '/^iptables_open_ports() {/,/^}/p' /src/scripts/install.sh)"
iptables_open_ports
for rule in "tcp --dport 80" "tcp --dport 443" "tcp --dport 20000:60000" "udp --dport 20000:60000"; do
  # shellcheck disable=SC2086
  iptables -C INPUT -p $rule -j ACCEPT
done
grep -q -- '--dport 20000:60000 -j ACCEPT' "$persisted"
before="$(iptables -S INPUT | wc -l)"
iptables_open_ports
[ "$(iptables -S INPUT | wc -l)" = "$before" ]
echo "firewall check passed on $(grep -m1 "^PRETTY_NAME=" /etc/os-release | cut -d= -f2)"
