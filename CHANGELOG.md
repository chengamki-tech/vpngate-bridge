# Changelog

## Unreleased

### Added
- **Local VPNGate server list** (`vpngate_bridge.vpngate_list`): the list is refreshed every 5 minutes in the background and kept in `vpngate-list.sqlite3` in the state directory; startup discovery, gateway jobs and the healer read it instead of downloading VPNGate on every call, a restart has a list immediately, and an unreachable source keeps the last good list. `GET /vpngate/servers` reports its health under `source` (`ok` / `stale` / `empty`, age, servers, consecutive failures, last error).

### Fixed
- **A leftover run no longer stops the service at startup** (`runtime.py`): bridge recovery recorded a leftover run's final snapshot outside its fallback, so a run whose meter epoch had already been closed and replaced made the whole service refuse to start (`invalid or uncertain meter epoch`). Such a run is now discarded with a warning. An epoch that is still open and cannot be closed still stops the service.
- **A flaky SOCKS5 exit no longer blacklists its whole /24** (`probe.py`, `scanner.py`, `gateway_api.py`, `service.py`): only an exit that answered but is ineligible (`ExitRejected`: country, hosting, latency, address) blacklists its /24 for a day. A connection or speed-test failure is retried on the next scan. Before, one transient failure on a fast-churning pool silently removed qualifying exits for 24 hours.
- **Startup no longer waits for saved gateways** (`service.py`, `gateway_api.py`): saved gateways are rebuilt on a background thread. Before, a country whose candidates all failed slowly (e.g. flaky VPNGate relays) held back every other exit and the admin API for many minutes after a restart; shutdown now cancels a restore that is still scanning, and its intent is kept for the next start.

### Improved
- **Cross-distro & cross-architecture Linux portability** (`scripts/install.sh`, `scripts/vgb`, `scripts/soak.sh`, `deploy/vpngate-bridge.service`): added support for `apt`, `dnf`/`yum` (EL8/9/10 & Fedora), `pacman`, `zypper`, and `apk`, auto-detection of Python 3.9+, systemd & OpenRC init support, dynamic nginx include directory discovery, explicit `PATH` in the systemd unit, and broader architecture mapping (`x86_64`, `aarch64`/`arm64`, `armv7l`, `ppc64le`, `s390x`, `riscv64`).

## v1.0.1 (2026-11-30)

### Added
- **Full VPNGate website + API real-time union** (`vpngate_bridge.fetcher`): `fetch()` now merges `/api/iphone/` with all OpenVPN server rows on `/cn/`, concurrently downloads `.ovpn` configs via `/common/openvpn_download.aspx` for web-only servers missing from `/api/iphone/`, and falls back to `/cn/` directly if `/api/iphone/` fails on an origin.
- **Real-time VPNGate server inspection** (`gateway_api.py`, `vpngate_bridge.cli`, `scripts/vgb`): added `GET /vpngate/servers` and `vgb vpngate-servers`.

## v1.0.0 (2026-11-30)

### Added
- **VPNGate mirror failover & dual-protocol extraction** (`vpngate_bridge.fetcher`): automatic failover to official mirrors discovered from `sites.aspx`, `VGB_VPNGATE_MIRRORS`, and fallback mirrors; extracts both TCP and UDP OpenVPN ports from VPNGate's `/cn/` table and attaches alternate protocol configs to `Candidate.alt_configs`.
- **Concurrent TCP pre-screening & protocol fallback** (`vpngate_bridge.scanner`): `prescreen_tcp` concurrently checks TCP OpenVPN reachability before launching Docker containers, and `scan_ranked` falls back across `alt_configs` before blacklisting a `/24` subnet.
- **HTTPS proxy exit support** (`socks5.py`, `probe.py`, `pool.py`, `router.py`, `healer.py`, `gateway_api.py`, `scripts/build_socks5_exits.py`): supports `https://user:pass@host:port` exits alongside `socks5h://`, bridging local credential-less SOCKS5 from `sing-box` to TLS `HTTP CONNECT` with `Proxy-Authorization: Basic` inside `GatewayRouter`.
- **Async Gateway Management API & SOCKS5 pool endpoints** (merged `fix/gateway-locks-socks5`): `202` async jobs (`/jobs/{id}`), `/socks5-exits` list/add/delete endpoints, `relayHost`/`relayPort` reporting per active exit, and coexistence of saved `gateways.json` with `--countries`/`--socks5-exits`.
- **Panel short-restart tolerance** (`panel.py`, `service.py`): retries transient network/`502`–`504` errors, refreshes expired sessions, and pauses bridge admission cleanly during short panel restarts without dropping active OpenVPN gateways.
- **Packaging & unified CLI** (`pyproject.toml`, `vpngate_bridge.cli`, `scripts/vgb`): added `v1.0.0` package metadata, `vpngate-bridge` console entry points, and `vgb` gateway/pool/version subcommands.
