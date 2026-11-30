# Deployment and Operations (v1.0.1)

The service joins VPNGate discovery (with mirror failover, dual TCP/UDP extraction, and concurrent TCP pre-screening), measured selection, gateway activation, stable private routing, sing-box leases, authenticated subscriptions, dynamic client-roster reconciliation, panel short-restart recovery, and the configurable healer.

On normal shutdown, the final stats snapshot validates and closes the accounting epoch cleanly. After a hard bridge loss without a final snapshot, the next start recovers automatically by closing the lost epoch at its last recorded counter sample and syncing the panel. The systemd unit keeps `Restart=no` with `RestartForceExitStatus=75` so temporary startup unavailability retries safely while unexpected errors remain visible.

## Prerequisites

- Linux with local rootful Docker, `/dev/net/tun`, Python 3.9+, curl, iproute2 and grpcurl on the controller PATH. Docker access grants host-level privileges.
- A 3x-ui management-only panel with **every inbound disabled**, pre-created VLESS clients, and HTTPS access (numeric loopback HTTP is supported). Existing panel traffic must agree with the preserved local ledger; a fresh installation cannot silently adopt nonzero usage.
- A domain pointing to the controller and its valid PEM certificate/private key, readable by the controller UID. TLS issuance and rotation are not automated. The bridge currently bind-mounts the selected certificate/key files; replacing symlinks or inodes does not constitute a tested certificate renewal procedure.

Build the two images and create the private bridge network:

```sh
docker build -f gateway/Dockerfile -t vpngate-gateway .
docker build -f bridge/Dockerfile -t vpngate-sing-box .
docker network create vgb-private
go install github.com/fullstorydev/grpcurl/cmd/grpcurl@v1.9.4
sudo install -m 0755 "$(go env GOPATH)/bin/grpcurl" /usr/local/bin/grpcurl
```

Ensure grpcurl is also on the systemd service PATH (the template uses the system PATH, not an interactive shell's Go bin directory).

## Foreground evaluation

Supply `PANEL_URL`, `PANEL_USERNAME` and `PANEL_PASSWORD` through the environment. `PANEL_2FA_CODE` optionally supplies the initial one-time login code. Start with loopback listeners on an isolated evaluation host:

```sh
python3 -m vpngate_bridge.service \
  --state-dir ./state --network vgb-private \
  --hostname bridge.example.com \
  --certificate /etc/vpngate-bridge/tls/fullchain.pem \
  --key /etc/vpngate-bridge/tls/privkey.pem \
  --listen 127.0.0.1 --max-countries 8
```

The state directory must be private (0700). `subscription.key` persists the HMAC signing key, Hysteria2 credential derivation and panel source identity; preserve it with `ports.sqlite3` and `meter.sqlite3`. Never publish state files. `access.json` contains the loopback subscription listener and per-client bearer paths; combine those paths with the public HTTPS origin only after configuring the reverse proxy. The service removes readiness credentials on normal shutdown and before a subsequent startup attempt.

`routes.json` records current private SOCKS endpoints and public country ports. Each gateway is limited to 0.5 CPU and 128 MiB by default. `--max-countries`, `--max-exits` and `--max-exits-per-country` each default to 0 (unlimited): set them to cap how many active countries, total exits, or exits per country the operator allows. A country can host more than one VPNGate relay: the first keeps the bare country code as its exit id (e.g. `JP`), further relays get slot ids `jp-vg-02`, `jp-vg-03`, ... with their own ports; a replacement always keeps its slot's id and ports. The bridge has a read-only root filesystem, no Linux capabilities, the controller's UID/GID, one CPU, 256 MiB and 128 PIDs. The private TCP router caps streams at 256. Static SOCKS5 exits are relayed through it too: sing-box dials a stable private port with no credentials and the router logs in to the proxy, so swapping or healing a SOCKS5 exit only retargets that port (the exit set sing-box serves is unchanged, so it is not rebuilt and clients on other exits stay connected; streams through the replaced exit are closed). Proxy credentials therefore never appear in sing-box's config.

Initial discovery runs concurrent TCP pre-screening across candidate TCP ports before probing remaining relays serially, avoiding multi-minute stalls on dead TCP relays. If no country qualifies, startup exits with code `75` without opening bridge listeners (`systemd` retries every 5 minutes). Pass `--countries US` (comma-separated, e.g. `--countries US,CA`) to restrict discovery to specific countries; without it every discovered country is scanned. Set `VGB_VPNGATE_MIRRORS` (comma-separated origin URLs) to customize fallback VPNGate mirrors in addition to `sites.aspx` and built-in mirrors.

The service polls 3x-ui clients every five seconds. Transient network/`502`–`504` errors retry briefly, expired sessions (`401`/`403`/`404`) re-authenticate automatically, and longer short panel restarts pause bridge admission cleanly and wait for panel recovery without dropping active OpenVPN gateways. An added, removed, expired or identity-changed client ends the current accounted generation and opens a reconciled generation without changing the loopback subscription listener; cached links remain unchanged while client identity/subscription ID remains unchanged.

## Static SOCKS5 and HTTPS proxy exits

Pass `--socks5-exits /etc/vpngate-bridge/socks5-exits.json` to activate static `socks5h://` and `https://` (`HTTP CONNECT` over TLS) proxies as exits alongside VPNGate relays. The file must be a regular file at mode `0600` holding a JSON list of `{id, country, region, city, proxy_url, hint_exit_ip}` records; `id` is a slug such as `us-wa-tukwila-01`, `proxy_url` is a `socks5h://user:pass@host:port` or `https://user:pass@host:port` URL, and `hint_exit_ip` is the last known exit IP (optional, used for blacklist eligibility). `GatewayRouter` exposes a local credential-less SOCKS5 listener to sing-box and performs upstream SOCKS5 auth or TLS HTTP `CONNECT` + Basic auth on the controller side, so swapping between VPNGate, SOCKS5, and HTTPS exits never restarts sing-box or exposes proxy credentials in `config.json` or `routes.json`. Static exits are probed like relays (country, hosting, latency, speed) with uptime always zero, compete on the same score, and appear in every client's subscription with location labels derived from the slug (`us-wa-tukwila-01` → `US-WA-Tukwila-01`). `--countries` filters static exits too. `--max-exits`, `--max-exits-per-country` and `--max-countries` each default to `0` (unlimited). A replacement keeps the dead exit's id and public ports. The healer re-reads the config file on every replacement, and exits can also be added or removed via `GET/POST/DELETE /socks5-exits` on the management API. Build the config from a `ur.io` pool export with `python3 scripts/build_socks5_exits.py --input us-pool.jsonl --output /etc/vpngate-bridge/socks5-exits.json` (`--protocol socks5|https|auto`, default `socks5`). Do not publish the config file: it contains proxy credentials.

## Gateway management API

The service also exposes a small management API for the 3x-ui panel
(control plane) on loopback only, `127.0.0.1:8091` by default
(`--gateway-api-port`, `0` disables it; `--gateway-api-token-file`
defaults to `/etc/vpngate-bridge/gateway-api.token`, created at mode
0600 on first start). It is never added to nginx and never exposed
publicly. Every endpoint except `GET /health` requires
`Authorization: Bearer <token>`; a missing or wrong token answers 401.

- `GET /health` — liveness, `{"status": "ok"}`.
- `GET /gateways` — every country gateway with its exits (id, kind,
  label, region/city, exit IP, VLESS/Hysteria2 ports, status, last
  measured latency/speed/hosting, and `relayHost`/`relayPort` for same-host Xray outbounds).
- `POST /gateways {"country", "sources", "count"}` — asynchronously
  starts a gateway build job (`202` with `jobId`, poll `GET /jobs/{id}`)
  for a country (`sources`: `vpngate`, `socks5`, or `both`; `count`
  defaults to 4, capped at `--max-exits-per-country` when that cap is set).
  Each VPNGate relay in a country gets its own slot id and ports (the
  first keeps the bare country code); a swap or healer replacement always
  keeps its slot's id and ports, so subscription links never change.
  Gateways the operator creates are persisted to `gateways.json` next to
  the other state files and rebuilt on the next start; flag-configured
  `--countries` and `--socks5-exits` continue discovering any other countries.
  Candidates are picked and probed with the existing probe + score +
  blacklist; if none qualifies the job fails with `409` `no_qualified_exit`
  and creates nothing — never an empty gateway.
- `GET /gateways/{country}` / `DELETE /gateways/{country}` — inspect or
  take a country's gateway offline (cancels any in-flight create job for
  that country, stops gateways, releases ports).
- `POST /gateways/{country}/exits/{exitId}/swap` — asynchronously replace
  an exit with a same-country standby (`202` with `jobId`; same region
  preferred); the replacement keeps the dead exit's id and ports, so
  subscription links do not change. Fails with `409` `no_standby` when no
  standby qualifies.
- `POST /gateways/{country}/exits/{exitId}/enable {"enable": bool}` —
  synchronously disable (`200`) or asynchronously re-enable (`202` job) one exit.
- `GET /jobs` / `GET /jobs/{id}` — inspect running or completed background jobs.
- `GET /socks5-exits` / `POST /socks5-exits` / `DELETE /socks5-exits/{id}` —
  list, validate/add (`socks5h://`, `socks5://` normalized to `socks5h://`,
  and `https://`), or delete idle static proxy exits in `socks5-exits.json`.
- `GET /vpngate/servers` — live, uncached VPNGate server list merged from
  `/api/iphone/` and `/cn/` (per-country server IPs, uptime, advertised
  speed, and supported TCP/UDP protocols).
- `GET /subscription` — the currently rendered per-client subscription
  contents (the same base64 link lists the subscription endpoint
  serves). The API never accepts a raw IP as an exit: probing cannot be
  bypassed, and the healer's health check policy is unchanged.

## Deployment templates

`scripts/install.sh` performs everything below across Debian/Ubuntu (`apt`), RHEL/Oracle/Rocky/Alma/CentOS/Fedora (`dnf`/`yum`), Arch (`pacman`), openSUSE (`zypper`), and Alpine (`apk`) on `x86_64`, `arm64`, and other Docker-supported architectures; see the README quick start. The installer auto-detects Python 3.9+, selects the active nginx include directory, and configures either systemd (`deploy/vpngate-bridge.service` with `/var/lib/vpngate-bridge` and `/etc/vpngate-bridge/{panel,bridge}.env`) or OpenRC. Its `ExecStartPre` runs `vpngate_bridge.doctor`, which reports missing images, networks, tools, TUN or certificate problems before discovery starts. The unit keeps `Restart=no` because a crashed epoch needs reconciliation, but `RestartForceExitStatus=75` retries startups that ended before anything was opened: no qualified exit yet, or the panel not reachable after 60 seconds of login attempts. The PATH must contain docker, curl, ip and grpcurl.

`python3 -m vpngate_bridge.setup_panel` (with the panel environment loaded) creates the single disabled `vpngate-bridge` management inbound, refuses panels with enabled inbounds, and adds (`--add-client NAME --total-gb N --days N`) or lists (`--list`) clients. `python3 -m vpngate_bridge.links` prints `https://<hostname>/sub/...` for every client from `access.json` while the service is ready.

`deploy/nginx.conf` serves only subscriptions on HTTPS port 443 and redirects port 80 to HTTPS. Replace its example domain and certificate paths and match its loopback upstream to `--subscription-port` (8080 by default). Request and error logging are disabled because subscription URLs contain credentials. Validate with `nginx -t` before reloading. The controller defaults to IPv4 public bridge listeners; VLESS/WS/TLS country ports need TCP, Hysteria2 ports need UDP. Keep the panel, subscription backend, stats endpoint and private SOCKS endpoints off public listeners.

## Stop and recovery boundary

SIGINT/SIGTERM stops subscription admission and lease renewal, waits for the current probe to clean up, and removes owned containers. A failed candidate staging attempt preserves the old active route. Forced controller termination can leave private gateway containers behind; on the next service start, only gateways carrying this deployment's instance label are removed. That instance id is derived from the persisted subscription secret for this state directory with its own HMAC domain, it is not the secret itself, and a container is removed only when its probe label also names the container itself, so another instance with a different state directory on the same host is not touched. Instance identity follows the state directory: do not copy a state directory to run a second instance on the same host, because the copy would be treated as the same deployment. Containers created before this label existed, or by a scan without an instance id, carry no instance label; they are logged as legacy on startup and are not removed automatically, so an operator can review them instead of deleting another instance's gateway by mistake. Bridge containers are not covered by this gateway path; they are recovered through their private run manifests. The independent bridge guard expires its lease after at most ten seconds of normal coordinator renewal.

Neither a hard crash nor a normal shutdown without a valid final snapshot has a verified final drained counter snapshot. A normal shutdown attempts one: the runtime stops the bridge, verifies its incarnation, and closes the epoch clean only after the run-UUID snapshot validates; this path has passed two live generations. A hard-crash epoch is never treated as zero traffic: the next start closes it at the last recorded counter sample. Controller-only crashes are finished from their final snapshot; hard bridge losses are recovered automatically as described below. Failover speed is configurable: `--health-interval` (seconds between checks, default 600, minimum 10) and `--health-failures` (consecutive failed checks before replacement, default 2). The defaults are the specified policy; for example `--health-interval 60 --health-failures 2` replaces a dead exit after about two minutes plus candidate probing, at the cost of more frequent checks and a higher chance of replacing an exit over a brief blip. A client traffic reset in 3x-ui is honored (rebased and audited; live-verified against a real 3x-ui v3.11.0 panel). Long-running load/failover validation on a real public host remains required before production.

## Crash reconciliation

If only the controller dies, the bridge stops by itself when its 10-second lease expires and writes its final snapshot; the next start finishes that epoch automatically. If the bridge itself is lost (host crash, OOM or `docker kill`), there are no verified final counters. The service no longer refuses to start: recovery closes the lost run at the last recorded counter sample, taken at most about five seconds before the loss, so traffic after that sample is not counted, a lower bound on real usage and never zero. It writes the decision to the ledger's `meter_audit` table (reason `missing or invalid final snapshot during bridge recovery`), pushes the totals to the panel (a failed push is logged and does not block startup), removes the run's leftovers and starts a fresh run. `vgb reconcile` (`python3 -m vpngate_bridge.reconcile`) remains for inspection (`--audit` lists past decisions) and for epochs recovery cannot close on its own; it refuses while a bridge container is still running.

## Certificate renewal

The bridge bind-mounts the certificate at container start. The Let's Encrypt deploy hook written by the installer reloads nginx and runs `systemctl try-restart vpngate-bridge`. A normal restart closes the accounting epoch cleanly and the new bridge serves the renewed certificate. The restart rescans exits, so subscriptions are briefly unavailable.

## Soak and failover measurement

`scripts/soak.sh up|load|down` runs the bridge for an hour on a shared host in its own namespace (own directory, panel, Docker network, images and loopback ports; teardown removes only what it created). `gateway/soak_load.py` drives TCP and UDP exit-IP probes through real sing-box clients over both protocols and kills the active gateway container on purpose.

Measured on a 1-CPU, 5.6 GB host (JP, one exit, 2026-11-30, bridge f0f7130): before the kill 100% of probes succeeded (load 0.1-0.35); after the kill all four streams (VLESS and Hysteria2, TCP and UDP) were down for 24 minutes (1445-1466 s) until the healer replaced the gateway, then 100% again on a different exit IP. That delay follows the specified healer (10-minute checks, replacement after two consecutive failures plus serial candidate probing); a swap through the management API is immediate. Memory stayed above 4 GB available and the host never went over load 1.9.
