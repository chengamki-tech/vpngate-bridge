# VPNGate Bridge (v1.0.1)

VPNGate Bridge turns VPNGate OpenVPN relays and curated static SOCKS5/HTTPS proxies into country-specific sing-box entries (VLESS+WS+TLS and Hysteria2) managed through a loopback 3x-ui panel.

Implemented components:

- **VPNGate discovery with mirror failover and dual-protocol extraction**: Fetches `/api/iphone/` and `/cn/` together (including downloading `.ovpn` files for web-only servers not included in `/api/iphone/`), with automatic failover to mirrors listed on `sites.aspx`, `VGB_VPNGATE_MIRRORS`, and built-in fallback mirrors. Parses VPNGate's `/cn/` table to extract both TCP and UDP OpenVPN ports per relay, and concurrent TCP pre-screening drops unreachable TCP relays before spinning up Docker containers.
- **Isolated OpenVPN gateways**: Rebuilds relay configurations from a strict allowlist and pins their remote IP. Each Docker gateway installs default-deny IPv4/IPv6 rules and exposes private SOCKS5 only after the tunnel is ready, relaying both TCP and UDP destinations (`SOCKS UDP ASSOCIATE` over `tun0`; [run 46259605702](https://github.com/chengamki-tech/vpngate-bridge/actions/runs/46259605702)).
- **Static SOCKS5 and HTTPS proxy exits**: `--socks5-exits` loads a mode-0600 list of `socks5h://` and `https://` (`HTTP CONNECT` over TLS) exits, probed and scored alongside VPNGate relays. Proxy credentials stay in the controller and never appear in `sing-box` configs, `routes.json`, or logs.
- **Measured probing and /24 subnet blacklisting**: Probes through disposable, CPU/memory-limited gateways. Rejects timeouts, mismatched exit countries, hosting exits, duplicate exit IPs, and blacklisted subnets; scores eligible exits by latency (30%), speed (30%), 3-sample stability (25%), and uptime (15%). Failed relay `/24`s (IPv4) or `/64`s (IPv6) are blacklisted for 24 hours (7 days after 3 deaths in 24h); metadata-provider outages (`ClassificationError`) reject candidates without poisoning subnets. Non-hosting classification does **not** prove residential ownership.
- **Stable routing, sing-box bridge, and 3x-ui accounting**: `GatewayRouter` provides stable host-private SOCKS listeners across gateway swaps without reloading sing-box or changing client subscriptions. A cumulative SQLite ledger and sing-box gRPC collector synchronize absolute bridge-only traffic totals to disabled 3x-ui management inbounds. Normal shutdown freezes counted I/O and closes the epoch cleanly from a run-UUID snapshot; after a hard bridge loss without a final snapshot, the next start recovers automatically at the last recorded counter sample (a lower bound, never zero), writes an audit entry, and syncs the panel.
- **Panel resilience**: Automatically refreshes expired 3x-ui sessions (`401`/`403`/`404`), retries brief network/`502`–`504` hiccups, and survives short panel restarts without tearing down active OpenVPN gateways.
- **Loopback gateway management API (`127.0.0.1:8091`, Bearer token at mode `0600`)**: Lets 3x-ui or `vgb` list, create, delete, swap, and enable/disable gateways (with async `/jobs/{id}` tracking for slow probes), manage the `/socks5-exits` pool, read `relayHost`/`relayPort` for same-host Xray integration, and inspect rendered subscriptions. Raw IPs are never accepted as exits without probing.
- **Healer**: Runs health checks (default every 10 minutes, configurable via `--health-interval` and `--health-failures`), blacklists failed exits after consecutive failures, and selects same-country replacements without changing client subscription links.

VPNGate servers are operated by volunteers; see VPNGate's [logging policy](https://www.vpngate.net/en/about_abuse.aspx). Subscription URLs and links carry client credentials (`base64` is encoding, not encryption).

## Quick start (one host)

On a fresh Linux VPS (Debian/Ubuntu, RHEL/Oracle/Rocky/Alma/CentOS/Fedora, Arch, openSUSE, or Alpine; `x86_64`/`arm64`/other Docker-supported architectures) with TUN enabled and a DNS name pointing at it:

```sh
git clone https://github.com/chengamki-tech/vpngate-bridge.git
cd vpngate-bridge
sudo bash scripts/install.sh --domain bridge.example.com --email you@example.com
```

The installer sets up Docker, builds both images, starts a loopback-only 3x-ui panel holding client records, gets a Let's Encrypt certificate, configures nginx for HTTPS subscriptions, creates a first client (`user1`), installs `vgb`, and starts the `vpngate-bridge` systemd service. Useful options: `--countries US,JP`, `--max-countries 4`, `--cert/--key` for an existing certificate, `--panel-url/--panel-user/--panel-pass` for an existing bridge-only panel. Re-running it keeps credentials and state.

Day-to-day management with `vgb` (or `vpngate-bridge` Python CLI via `pip install .`):

```sh
vgb status                      # service state and active exit routes
vgb logs                        # follow systemd logs
vgb links                       # client subscription URLs (secret)
vgb users                       # list clients with usage and expiry
vgb add-user NAME [GB] [DAYS]   # add a client (0 = unlimited)
vgb gateways                    # inspect managed gateways & relay ports
vgb create-gateway US both 2    # create a country gateway via management API
vgb swap-exit JP JP             # swap an exit with a same-country standby
vgb socks5-list                 # list static SOCKS5/HTTPS exits in the pool
vgb doctor                      # preflight host and panel checks
vgb version                     # print installed version (1.0.1)
```

Country ports `20000–60000` need TCP (VLESS) and UDP (Hysteria2). A Chinese walkthrough is in [docs/quickstart.zh-CN.md](docs/quickstart.zh-CN.md), and detailed architecture/operations are in [docs/deployment.md](docs/deployment.md).

## Evaluation scan and local tests

Requires Linux, local Docker with `/dev/net/tun`, curl, Python 3.9+, and a dedicated Docker bridge network for live scans:

```sh
docker build -f gateway/Dockerfile -t vpngate-gateway .
docker network create vgb-private
python3 -m vpngate_bridge --network vgb-private --state-dir ./state --max-countries 8  # 0 = unlimited
```

This writes `state/scan-results.json` containing **candidates only**; it does not leave gateways running or publish subscriptions. [WhatsMyIP.now](https://whatsmyip.now/api) is the default keyless IP classification provider (30 lookups/minute/IP); set `IPAPI_IS_KEY` to use [ipapi.is](https://ipapi.is/developers.html). Missing data, rate limits, and provider errors reject candidates.

Run unit tests with:

```sh
python3 -m unittest discover -s tests -v
```

## Live acceptance evidence

- [Live installer run 46256458558](https://github.com/chengamki-tech/vpngate-bridge/actions/runs/46256458558): clean Ubuntu runner with `vgb`, self-signed TLS, `--countries JP`, nginx HTTPS subscription with VLESS and Hysteria2 links.
- [Live stack run 41441487326](https://github.com/chengamki-tech/vpngate-bridge/actions/runs/41441487326) & [replacement run 41444855011](https://github.com/chengamki-tech/vpngate-bridge/actions/runs/41444855011): VLESS+WS+TLS and Hysteria2 over real VPNGate relays, live exit swap without restarting sing-box or changing subscriptions, SQLite + 3x-ui traffic synchronization, and revocation enforcement.
- [Two-generation & client-addition runs 41574382327 / 41575307782](https://github.com/chengamki-tech/vpngate-bridge/actions/runs/41575307782): cumulative accounting across restarts and live client roster changes.
- [Controller crash & cert renewal run 46258061434](https://github.com/chengamki-tech/vpngate-bridge/actions/runs/46258061434), [UDP destination run 46259605702](https://github.com/chengamki-tech/vpngate-bridge/actions/runs/46259605702), and [panel traffic-reset run 46336969909](https://github.com/chengamki-tech/vpngate-bridge/actions/runs/46336969909) against real 3x-ui v3.11.0.
- Isolated 1-hour soak & failover measurement documented in [docs/deployment.md](docs/deployment.md).
