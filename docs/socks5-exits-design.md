# SOCKS5 exits design for VPNGate Bridge

Status: design only — no code changed, nothing pushed.
Base tree: local commit `5f8e780` ("Add --countries filter for US-only relay selection")
on top of main `e0498ae`. Remote main also has the same tree as `786b443`
(the `--countries` push).

## 0. Goal

Let the service use SOCKS5 proxies as exits **alongside** VPNGate OpenVPN
relays, so the US supply is no longer limited to the ~2 VPNGate US relays.
The immediate supply is the existing ur.io pool (16 US exits, 8 states; see
§2). Every exit — VPNGate or SOCKS5 — is sold through the same subscription
and managed through the same 3x-ui panel (clients, quotas, expiry). Nothing
about 3x-ui changes.

Non-goals for this design:

- Per-client *different* exit sets (v1 gives every client the same top-N
  exits; see §7.4 for why, and the v2 path).
- Making 3x-ui itself speak SOCKS5 or OpenVPN (it stays a roster/accounting
  panel; the bridge stays the protocol converter).
- Any residential guarantee. A non-hosting classification is not proof of
  residential ownership; the existing hosting check stays the gate for both
  sources (§3).

## 1. How the service works today (as-is)

Pipeline: `fetcher` → `scanner`/`probe` → `DockerGateway` (disposable
OpenVPN container exposing a private SOCKS5) → `GatewayPool` →
`GatewayRouter` (host-private TCP relay) → `bridge.build_config` (sing-box
VLESS+WS+TLS and Hysteria2 inbounds, one `socks` outbound per country) →
`runtime.open_bridge` (leased sing-box container) → `subscription` (base64
link list per client) → 3x-ui panel (clients/traffic/expiry, polled every
5 s by `coordinator.LeaseCoordinator.tick`).

One active gateway **per country** is baked in everywhere:

| Place | Country-keyed assumption |
|---|---|
| `fetcher.Candidate` (`fetcher.py`) | `country` field; `parse_csv` groups by `CountryShort` |
| `scanner.scan` / `scan_ranked` (`scanner.py`) | returns `{country: (candidate, measurement)}`; `selection.choose` keeps one measurement per `expected_country` |
| `pool.GatewayPool` (`pool.py`) | `self._active` keyed by country code; `replace(candidate, ...)` activates one route per country; `ActiveRoute.country` |
| `ports.PortRegistry` (`ports.py`) | SQLite table `ports (country TEXT PRIMARY KEY, vless, hy2)`; `assign(country)` |
| `router.GatewayRouter` (`router.py`) | one private relay listener per country; manifest `routes.json` keyed by country; `countries()` returns `bridge.Country` per code; validates `[A-Z]{2}` codes and private IPv4 SOCKS hosts |
| `bridge.build_config` (`bridge.py`) | one VLESS + one Hysteria2 inbound per country, tags `vless-<CC>` / `hy2-<CC>`, one `socks` outbound `socks-<CC>`, route rules per country; validates `country.code` is `[A-Z]{2}` and `socks_host` is a private IPv4 address |
| `service.render` (`service.py`) | filters config inbounds by `tag.rsplit('-', 1)[1] in active` (country codes) |
| `subscription.subscription` (`subscription.py`) | parses tags `vless-<CC>` / `hy2-<CC>`, requires `[A-Z]{2}` and **both** protocols per country; link fragment is `<CC>-VLESS` / `<CC>-Hysteria2` |
| `healer.Healer` (`healer.py`) | health table keyed by `country`; 2 consecutive failures → replace from the VPNGate fetcher |

The panel side is exit-agnostic: `panel.PanelClient` (`panel.py`) carries
email/uuid/sub_id/enabled/expiry/total_bytes/panel_bytes; `meter`/`sync`/
`collector` account **per client email**, never per exit. That is why 3x-ui
needs no changes (§8).

## 2. The SOCKS5 exit source

### 2.1 Config file

New CLI flag `--socks5-exits <path>`, pointing at a JSON file owned by root,
mode `0600`, next to `panel.env` (e.g. `/etc/vpngate-bridge/socks5-exits.json`).
The file is the operator's curated list — it is the scope, not a discovery
feed. Schema (one object per exit):

```json
[
  {
    "id": "us-wa-tukwila-01",
    "country": "US",
    "region": "Washington",
    "city": "Tukwila",
    "proxy_url": "socks5h://<token>:x@<host>:<port>"
  }
]
```

- `id`: stable exit slug, ASCII `[a-z0-9]+(-[a-z0-9]+)*`, unique. It is the
  key for ports, health, tags and subscription labels (§5–§7). It never
  changes for a given proxy; replacing a dead exit means adding a new id.
- `country`: `[A-Z]{2}`. `--countries` (the existing `filter_countries` in
  `scanner.py`) applies to SOCKS5 exits too: group parsed exits by country
  first, then filter — one mental model, and the existing
  `tests/test_scanner.py` coverage for `filter_countries` is reused.
- `region` / `city`: free-text labels for the subscription (see §7.3).
- `proxy_url`: `socks5h://user:pass@host:port`. `user` is required (for
  ur.io this is the long-lived API token); `pass` may be any non-empty
  string (ur.io ignores it). `host` may be a DNS name or an IP; `port`
  1–65535. Anything else (other schemes, missing user, missing port) is a
  load-time error and the service refuses to start with that entry — fail
  closed, never silently skip a malformed entry.

### 2.2 From the ur.io pool file to this config

The operator-side pool file (`us-pool.jsonl`) is the **source**, not the
runtime config. Its records carry these fields (names only): `asn`,
`asn_org`, `city`, `client_id`, `create_time`, `description`, `exit_ip`,
`https_proxy_url`, `latency_ms`, `region`, `socks_proxy_url`. A small
operator-side conversion script (not part of the service) builds
`socks5-exits.json` from it:

1. Keep only US records.
2. **Drop the cloud-ASN records at conversion time** (the pool's aggregate
   is 5 of 16: Akamai, Microsoft, Amazon). ASN filtering is a heuristic,
   so the probe's hosting check (§3) remains the authoritative gate — a
   record that slips through conversion is still rejected at probe time.
3. Sort by `latency_ms` ascending (the sweep's full-fetch latency) so the
   fastest exits are tried first.
4. Assign stable `id` slugs (`us-<state>-<city>-<n>`) and copy
   `country`/`region`/`city`/`proxy_url` (from `socks_proxy_url`).
5. The recorded `exit_ip` is a **hint only** (for dedup and blacklist
   seeding). The probe measures the real exit IP; if it differs, the
   measured value wins and the pool file is stale.

The conversion script never prints proxy URLs. The runtime config file is
never committed to git (add to `.gitignore` alongside the existing state
files), never logged, and never returned by any API.

### 2.3 Loading, validation, reload

New module `vpngate_bridge/socks5.py`:

- `SocksExit` (frozen dataclass): `exit_id, country, region, city,
  proxy_host, proxy_port, username, password, hint_exit_ip` (hint may be
  empty).
- `parse_proxy_url(url) -> (host, port, username, password)` — strict
  `urllib.parse` validation as in §2.1. Rejects userinfo-free URLs,
  non-`socks5h` schemes, embedded credentials in any other form.
- `load_exits(path) -> list[SocksExit]` — reads JSON (max 1 MiB), validates
  every record, rejects duplicate ids / duplicate `(host, port)` pairs,
  rejects duplicate hint exit IPs. Raises `ValueError` on any problem.

Reload semantics: the service loads the file at startup. The healer
re-reads it on each 10-minute tick **into the standby pool only** (see §6):
a new file entry becomes a replacement candidate, but an active exit is
never reconfigured mid-run — the only config-change path stays the bridge
rebuild (`AccessRevoked` → `open_bridge`), which is what keeps the
accounting invariants. Deleting an entry for an active exit does not remove
the exit until the next restart or healer replacement.

### 2.4 Credential hygiene (mandatory)

- The file is `0600`, root-owned, outside the repo and outside the state
  directory backup set that could be copied elsewhere.
- **Never log a proxy URL, username, password, or token.** Log only
  `exit_id` and, after classification, the exit IP. `probe()` already
  avoids echoing the proxy argument in its errors (`ValueError('invalid
  SOCKS address')`); the new code must keep that property — in particular,
  `curl` stderr is already discarded (`stderr=subprocess.DEVNULL` in
  `probe._curl`), and the `--proxy-user` value must never appear in a
  raised message or a log line.
- The token is a long-lived credential: if it leaks, the whole ur.io
  account's proxy access is exposed. Rotation means editing the file and
  restarting (or waiting for healer replacement); document that.

## 3. Probing a SOCKS5 exit

### 3.1 What reuses unchanged

`probe.probe(candidate, proxy, api_key)` already speaks SOCKS5: it runs
`curl --socks5-hostname <proxy>` against `https://api.ipify.org/` three
times (liveness + exit-IP stability + latency), classifies the exit IP with
ipapi.is (with key) or whatsmyip.now (without), rejects `hosting is not
False`, rejects country mismatch, and measures download speed against
`speed.cloudflare.com`. It returns `selection.Measurement`, scored by
`selection.score` (latency 30% / speed 30% / stability 25% / uptime 15%).

For a SOCKS5 exit, the **same** function is the probe, with two deltas:

1. **Authentication.** `probe._curl` takes no credentials. Add an optional
   `proxy_auth: tuple[str, str] | None` parameter to `_curl` and `probe`,
   passed to curl as `--proxy-user user:pass`. The `proxy` argument stays a
   bare `host:port` string (its existing regex validation is unchanged), so
   credentials never travel inside the string that gets logged or validated.
2. **Candidate shape.** `probe` reads `candidate.country` and
   `candidate.uptime_ms`. A `SocksExit` is not a `fetcher.Candidate`
   (no OpenVPN `config`). Give `probe` a minimal protocol: it needs
   `expected_country` and `uptime_ms`. The cleanest change is a tiny
   adapter — construct the `Measurement` with `expected_country =
   exit.country` and `uptime_ms = 0` (see §3.2) — i.e. `probe` takes the
   expected country and uptime as explicit arguments instead of reading
   them off a `Candidate`. That is a small, testable refactor of
   `probe.probe` and its two call sites (`scanner.scan_ranked`,
   `pool.GatewayPool.replace`).

### 3.2 Measurement notes for static exits

- `uptime_ms = 0`: a static proxy has no uptime history. `score()` then
  contributes 0 for the 15% uptime term — honest, and it costs at most 0.15
  against VPNGate relays. Do **not** fake uptime from `create_time` age;
  age is not uptime.
- The sweep's `latency_ms` is a single my-ip-info fetch time, not the
  3-probe latency `probe` measures. Use it only for pre-sorting (§2.2);
  ranking for activation uses the live `Measurement`.
- `hosting` must be exactly `False` (`score` returns `None` otherwise), so
  the 5 cloud-ASN exits are rejected here even if conversion missed them.
  `ClassificationError` (metadata unavailable) still blacklists nothing —
  it only rejects the candidate, per `scanner.scan_ranked`'s existing
  distinction between `ClassificationError` and other `ProbeError`s.
- Exit-IP stability: `probe` already requires all three ipify answers to be
  identical; a rotating/shared proxy that changes exit IP mid-probe is
  rejected. That is the correct behaviour for a sellable exit.

### 3.3 Scanning the static pool

`scanner.scan_ranked(grouped, gateways, ...)` is written around
`gateways.open(candidate)` yielding a private SOCKS endpoint. For SOCKS5
exits the "gateway" is a null opener (see §4.2): `open(exit)` yields
`host:port` and does nothing on close. A `scan_socks5(exits, api_key,
blocked, ...)` function can share the eligibility core with `scan_ranked`
(blacklist networks, `/24` subnet rejection, duplicate-exit exclusion,
`exclude_exits`, stop-event handling) — implement it as a second entry
point in `scanner.py` that iterates a flat exit list instead of country
groups, calling the same `probe()` and the same `score()`/`choose()`
helpers. Do not fork the scoring or the blacklist logic.

## 4. Pool, gateway and routing

### 4.1 `ActiveRoute` becomes exit-keyed

`pool.ActiveRoute` gains fields and loses the country-key assumption:

```python
@dataclass(frozen=True)
class ActiveRoute:
    exit_id: str          # stable slug, e.g. 'us-wa-tukwila-01' or 'US' (VPNGate)
    kind: str             # 'vpngate' | 'socks5'
    country: str          # 'US' — still used for --countries filtering and grouping
    region: str           # '' for VPNGate relays (unknown), e.g. 'Washington'
    city: str             # '' for VPNGate relays
    label: str            # display label, e.g. 'US-WA-Tukwila-01'
    server_ip: str        # VPNGate relay IP; for socks5, the proxy host (or '' if DNS name)
    exit_ip: str          # measured exit IP
    socks_host: str       # router relay (private) for vpngate; proxy host for socks5
    socks_port: int
    socks_user: str | None   # socks5 only
    socks_pass: str | None   # socks5 only — never logged, never in routes.json
    vless_port: int
    hy2_port: int
```

`GatewayPool._active` is keyed by `exit_id`, not country. `replace()` and
`remove()` take an exit id. The country cap (`max_countries`) stays as the
VPNGate country cap; a new `--max-exits` (default 10) caps total active
exits and `--max-exits-per-country` (default 8) caps exits per country, so
one country cannot crowd out the rest.

### 4.2 No Docker container, no router hop for SOCKS5

`docker_gateway.DockerGateway.open(candidate)` starts a container and yields
`container-ip:1080`. A SOCKS5 exit needs none of that. Add a
`DirectGateway` (same `open(candidate)` context-manager protocol) whose
`open` yields `f'{proxy_host}:{proxy_port}'` and whose `__exit__` does
nothing. `GatewayPool` dispatches on candidate kind: `DockerGateway` for
`fetcher.Candidate`, `DirectGateway` for `SocksExit`.

`pool.replace` currently validates the yielded endpoint is a **private
IPv4** address — that check is correct for Docker gateways and must stay
for them, but it must branch on kind: for `socks5` the endpoint is a public
host (possibly a DNS name) and the check becomes "valid host, port 1–65535,
credentials present". The activation probe (`probe(candidate, endpoint,
api_key)`) is unchanged in shape; it is the same gate for both kinds.

### 4.3 The router carries VPNGate routes only

`router.GatewayRouter` exists to relay host-private TCP to Docker container
IPs (sing-box cannot reach container IPs directly in a useful way, and the
router gives stable private endpoints). A remote SOCKS5 proxy needs no
relay: sing-box dials it directly. So:

- `GatewayRouter.publish` / `countries()` / `routes.json` keep handling
  **VPNGate routes only**. `routes.json` must never contain SOCKS5
  credentials — it currently records `socks_host`/`socks_port`/`server_ip`/
  `exit_ip` per country, which is fine for VPNGate and must stay
  credential-free.
- `service.serve` builds the exit list for `open_bridge` by **merging**
  `router.countries()` (VPNGate, as `bridge.Country` today) with the
  pool's SOCKS5 routes (as new `bridge.Exit` records, §5). The router is
  no longer the single source of "what the bridge serves".

## 5. Bridge config: one outbound per exit

`bridge.py` is where the change is most visible, and it is small because
sing-box already uses `socks` outbounds (pinned sing-box v1.14.4,
`bridge/Dockerfile`, commit `c005f35300ce76427dc285481ec5695f5b179cd2`).

Generalise `bridge.Country` to an exit record (keep `Country` as an alias
for the VPNGate case or replace it with `Exit`; the design recommends a
single `Exit` dataclass):

```python
@dataclass(frozen=True)
class Exit:
    exit_id: str        # slug, unique, [a-z0-9-]+
    country: str        # [A-Z]{2}
    label: str          # display label, e.g. 'US-WA-Tukwila-01'
    socks_host: str     # private IPv4 (VPNGate relay) or public host/name (socks5)
    socks_port: int
    socks_user: str | None
    socks_pass: str | None
    vless_port: int
    hy2_port: int
```

`build_config(exits, clients, certificate_path, key_path, ...)` then, per
exit:

- VLESS inbound `vless-<exit_id>` and Hysteria2 inbound `hy2-<exit_id>`
  (same TLS, same `users` list — all clients are authorised on every exit
  in v1; §7.4).
- SOCKS outbound `socks-<exit_id>`: `{'type': 'socks', 'server':
  socks_host, 'server_port': socks_port, 'version': '5', 'network':
  'tcp'}`, plus `'username'`/`'password'` when the exit carries
  credentials. sing-box v1.14.4 supports `username`/`password` on `socks`
  outbounds — verify with `sing-box check -c` at build time (the existing
  `bridge/entrypoint.py` + `check` step in `runtime.open_bridge` already
  runs `sing-box check` before any container starts, so a bad outbound
  fails closed before listeners open).
- Route rule `{'inbound': ['vless-<exit_id>', 'hy2-<exit_id>'],
  'outbound': 'socks-<exit_id>'}`; final `{'action': 'reject'}` unchanged.

Validation changes in `build_config`:

- The `socks_host must be a private IPv4` check becomes kind-aware: a
  VPNGate exit's host must still be a private IPv4 address (unchanged);
  a SOCKS5 exit's host may be a public IP or DNS name (validate with
  `ipaddress` if it parses as an IP, else accept a hostname matching the
  existing `subscription_hostname` label grammar).
- `exit_id` uniqueness replaces the country-code uniqueness check; the
  `[A-Z]{2}` country check stays as a field check on `country`.
- Port-uniqueness across all exits (VLESS + HY2 + stats port) is unchanged.

## 6. Ports: keyed by exit, stable across replacement

`ports.PortRegistry` (`ports.py`) is keyed by country (`ports.country TEXT
PRIMARY KEY`). Change the key to the exit slug: same table shape, the key
column stores an exit id (`us-wa-tukwila-01`) for SOCKS5 exits and a country
code (`US`) for VPNGate routes. The `assign()` validation loosens from
`[A-Z]{2}` to the exit-slug grammar. The guarantee that matters — **a
replacement keeps the same public ports, so subscription links do not
change** — is preserved per exit id: when a dead exit is replaced, the
replacement takes over the *same* exit id's port pair (the pool assigns the
port pair to the exit id, and the healer's replacement reuses it; see §9).
In practice this means the exit id is the stable identity and the underlying
proxy can be swapped underneath it (e.g. `us-wa-tukwila-01` re-pointed at a
fresh proxy) without touching any client's subscription.

Port budget: `--first-port 20000 --last-port 60000` gives ~40k ports; each
exit needs 2. 16 US exits = 32 ports. Not a constraint.

## 7. Subscription: one link per exit per protocol, labelled

### 7.1 Tag and label grammar

- Inbound tags: `vless-<exit_id>` / `hy2-<exit_id>`, `exit_id` ASCII
  `[a-z0-9-]+`.
- `subscription.subscription` currently parses `vless-<CC>` /
  `hy2-<CC>` with `[A-Z]{2}` and requires both protocols per country. Change
  it to group by exit slug and require both protocols per exit. The link
  fragment becomes the human label: `<label>-VLESS` /
  `<label>-Hysteria2`, where `label` is derived deterministically from the
  exit slug (`us-wa-tukwila-01` → `US-WA-Tukwila-01`). Deterministic
  derivation keeps `subscription()` pure (no extra arguments); the mapping
  slug → label is documented in this file and unit-tested.
- `service.render` currently filters inbounds by
  `tag.rsplit('-', 1)[1] in active` (country codes). With exit slugs the
  suffix is a number, so `render` must parse the tag properly: strip the
  `vless-`/`hy2-` prefix and compare the whole slug against the active
  exit ids.

### 7.2 What a client receives

One subscription per client (unchanged: `subscription_http` + nginx serve
`/sub/<token>`, `client_token` HMAC per client). Its content is now 2 links
per active exit (VLESS + Hysteria2), each labelled with its location, e.g.
a US client with 8 active exits gets 16 links. Clients that support
subscription grouping (V2RayN, OpenClash, Passwall) show them as a labelled
list — this is exactly the user's "one subscription link containing ALL
qualified US exits, each labelled with its location".

### 7.3 Labels

The label comes from the exit record (`region`/`city` from the config
file), normalised to ASCII for the URL fragment (the slug derivation in
§7.1). Non-ASCII city names must be transliterated at conversion time, not
at subscription time — the runtime only ever sees ASCII slugs.

### 7.4 v1 scope: same top-N exits for every client

Today every client gets every active country, because the bridge has **one**
config and inbounds are shared across users. Giving different clients
different exit sets would need per-client inbounds (port explosion) or
per-client bridge containers (the `LeaseCoordinator`/`open_bridge` model is
one bridge per roster). So v1 = every authorised client gets the same
top-N exits (N = min(active exits, `--max-exits`), ordered by score;
latency is 30% of the score, so the fastest exits surface first). This
satisfies "per-user connection carries 5–10 nodes" as a uniform set.

A later v2 can do per-user assignment inside one sing-box config: route
rules support a `user` match field, so different users can be routed to
different outbounds from shared inbounds. That needs per-user exit
assignment in the coordinator and per-user subscription rendering — a
real extension, explicitly out of v1.

## 8. 3x-ui: the single place for clients/traffic/expiry — unchanged

Nothing changes on the panel side:

- Clients are created/managed in 3x-ui exactly as today (email, UUID,
  subId, 100 GB quota, expiry). The panel API route for adding clients does
  not exist in v3.11.0 (both `addClient` paths 404); the current
  direct-DB procedure (inbounds.settings + `clients` + `client_traffics` +
  `client_inbounds`, UUID/subId identical across all four) is unaffected by
  this design.
- `panel.Panel.clients()` / `PanelClient.authorized()` (quota + expiry) is
  the only roster source; `coordinator.LeaseCoordinator.tick` polls it
  every 5 s and revokes the bridge generation on any roster change.
  Exit churn never touches the roster: a healer replacement changes the
  bridge config, not the client list, so no `AccessRevoked` is triggered
  by rotation. (A rotation *does* rebuild the bridge config — see §9.3 —
  but the roster, and therefore the accounting epoch, is preserved across
  it by the existing `open_bridge` rebuild path.)
- Metering (`meter.CounterLedger`, `collector`, `sync.push_global_totals`)
  is per client email and per bridge epoch; exits are not metered
  separately. If per-exit traffic accounting is ever wanted, it is a new
  feature (sing-box stats are per-user, not per-outbound, in the current
  v2ray_api setup).
- Quota/expiry enforcement stays exactly as today: a client over quota or
  expired is excluded from `authorized()` and loses *all* exits at once.

## 9. Multi-exit, rotation and anti-flap

### 9.1 Activation (startup)

`service.serve` today: `fetch()` → `filter_countries` → `scan_ranked` →
activate in score order until `max_countries`. New flow:

1. VPNGate: as today (`fetch`, `filter_countries`, `scan_ranked`).
2. SOCKS5: `load_exits` → group by country → `filter_countries` →
   `scan_socks5` (same eligibility, §3.3).
3. Merge both ranked lists, sort globally by `score()`, and activate in
   order until `--max-exits` is reached, respecting
   `--max-exits-per-country` per country. A country with many SOCKS5 exits
   can therefore hold several active exits; a country with only VPNGate
   relays keeps its single relay.
4. If no exit of either kind qualifies, startup exits without listeners
   (same fail-closed behaviour as today: "no qualified VPNGate country
   available" becomes "no qualified exit available").

### 9.2 Source preference (cost)

VPNGate relays are free and unmetered; ur.io exits draw on the Pro quota
(10 TiB/mo + 30 GiB/day account-wide). Pure score ranking could fill every
slot with ur.io exits. Recommendation: keep at least one qualifying
VPNGate exit active when one exists (cheap capacity), and cap metered
exits with `--max-socks5-exits`. This is a policy knob, not a correctness
requirement, and it is off by default in the first slice (§11) — note it
as a follow-up, not a blocker.

### 9.3 Healer: exit-keyed health, same 2-failure rule, plus hysteresis

`healer.Healer` changes keying from `country` to `exit_id`:

- Health table: `(exit_id TEXT PRIMARY KEY, server, exit_ip, failures,
  pending)` — same shape, new key.
- `check_route(route)`: unchanged for VPNGate (curl through the router
  relay). For SOCKS5 it curls through the remote proxy **with
  `--proxy-user`** (the `_curl` auth parameter from §3.1) and checks the
  returned IP equals the route's measured `exit_ip`.
- `_observe` keeps the existing rule: a failure increments, a success
  resets to 0, `pending` is set at **2 consecutive failures** on the
  10-minute cycle. Two failures before any action is the first anti-flap
  layer, and it is already proven in the current code — keep it.
- Replacement source depends on the dead route's kind:
  - VPNGate: as today — re-`fetch()` and `scan` the same country,
    excluding active exits.
  - SOCKS5: re-read the config file (standby pool, §2.3) and re-run
    `scan_socks5` for that country, excluding active exits and
    blacklisted `/24`s. The best-scoring standby takes over the dead
    exit's **port pair** (same exit id? No — see below).
- **Identity on replacement.** Two options, and the design picks one:
  (a) the replacement keeps the dead exit's id and ports (the subscription
  links never change; the label now points at a different proxy — the
  label is a location, and the replacement is chosen from the same
  country/region, so the label stays truthful); (b) the replacement gets
  a new id and new ports (links change; every client must re-fetch, which
  they do automatically on subscription refresh, but in-flight
  connections break). Pick **(a)**: the exit id is the stable slot, the
  proxy behind it is replaceable. The `ActiveRoute` for that id is
  updated (new `server_ip`/`exit_ip`/credentials), the bridge config is
  rebuilt through the existing `open_bridge` path, and the old proxy's
  exit IP is blacklisted (see §9.4).
- **Rebuilding the bridge on rotation.** A route change today goes through
  `router.publish` → `open_bridge` rebuild (the `while not stop_event`
  loop re-enters `open_bridge` when the coordinator revokes or the
  runtime ends). Rotation must use that same path — never hot-patch a
  running sing-box config. The rebuild is the reason rotation is not
  instantaneous; that is acceptable (the healer cycle is 10 minutes and
  the other exits keep serving).

### 9.4 Anti-flap (hysteresis) — the full set

1. **2 consecutive failures** before replacement (existing, §9.3).
2. **Blacklist on removal**: the dead proxy's relay IP and exit IP go into
   `selection.Blacklist` (24 h TTL, `/24` for IPv4) — already the healer's
   behaviour for VPNGate; extend it to SOCKS5 exits. A blacklisted exit
   cannot be re-selected until the TTL expires.
3. **Standby ranking, not re-scan-on-every-failure**: the replacement
   comes from the last scan's ranked standby list when it is fresh (same
   healer tick), falling back to a fresh `scan_socks5` only when the
   standby list is empty. This avoids a full probe storm on every failure.
4. **Three-strikes extension**: if the same exit id fails 3 times within
   24 h (counted in the health table), extend its blacklist TTL to 7 days.
   This is the only new hysteresis mechanism; it is a small addition to
   `Healer._observe`/`tick`.
5. **Cooldown after a replacement**: do not replace the same exit id again
   within 30 minutes of its last replacement (a `replaced_at` timestamp in
   the health table). If it fails again inside the window, it is marked
   pending but the replacement is deferred — the exit stays up (degraded)
   rather than churning. This is the backstop against a flapping proxy
   taking the slot down repeatedly.
6. **Success resets**: any successful `check_route` resets `failures` to
   0 (existing `_observe` behaviour). No partial-credit counting.

### 9.5 What "dead" means for a SOCKS5 exit

`check_route` failing (curl error, timeout >10 s, or exit IP ≠ measured
exit IP) counts as one failure. Note the exit IP can change legitimately
if the provider re-assigns the proxy — that is *also* a failure for our
purposes (the sold exit is no longer the measured one), and the replacement
path handles it. The full `probe()` (with classification + speed) is only
run at activation/replacement time, not on every healer tick — the tick
check stays the cheap ipify call, as today.

## 10. VPNGate coexistence

- VPNGate relays work exactly as before, including `--countries US`.
  `fetch`/`scan_ranked`/`DockerGateway`/`GatewayRouter` are untouched
  except for the shared `probe()` refactor in §3.1 (explicit
  expected-country/uptime arguments) and the pool keying change in §4.1.
- The two sources are merged only at the ranked-list level (§9.1) and at
  the exit list handed to `open_bridge` (§4.3). No VPNGate code path
  learns about SOCKS5 credentials, and no SOCKS5 code path touches Docker.
- A deployment with no `--socks5-exits` flag behaves byte-for-byte like
  today (same country-keyed behaviour, same `routes.json`, same
  subscriptions). The flag is the only new surface.

## 11. First implementation slice (build this first)

Smallest end-to-end-verifiable increment — one SOCKS5 exit, US-only,
alongside the existing VPNGate path:

1. `vpngate_bridge/socks5.py`: `SocksExit`, `parse_proxy_url`,
   `load_exits` + unit tests (`tests/test_socks5.py`). No service wiring.
2. `probe.py`: optional `proxy_auth` on `_curl`/`probe`, and the
   expected-country/uptime arguments; update the two existing call sites.
   Extend `tests/test_probe.py`.
3. `scanner.py`: `scan_socks5` reusing the eligibility core; extend
   `tests/test_scanner.py`.
4. `pool.py` + a `DirectGateway`: `ActiveRoute` gains `exit_id`/`kind`/
   `label`/credential fields; `GatewayPool` keyed by exit id with the
   kind branch in `replace()`; VPNGate behaviour covered by existing
   `tests/test_pool.py` (updated, not weakened).
5. `bridge.py`: `Exit` dataclass, per-exit inbounds/outbounds/tags,
   kind-aware host validation, credential-bearing `socks` outbounds;
   extend `tests/test_bridge.py`.
6. `ports.py`: key by exit slug; extend `tests/test_ports.py`.
7. `subscription.py` + `service.render`: exit-slug tags and labels;
   extend `tests/test_subscription.py`.
8. `healer.py`: exit-keyed health + SOCKS5 replacement from the file;
   keep the 2-failure rule; extend `tests/test_healer.py`.
9. `service.py`: `--socks5-exits` flag, merged activation (§9.1),
   `render()` by exit slug. One new integration test in the style of
   `tests/test_service_live_check.py` if a live proxy is available.

**Verification checklist for the slice** (all must pass before calling it
done):

- [ ] Service starts with `--countries US --socks5-exits <file>` and one
  SOCKS5 exit activates; `sing-box check` passes.
- [ ] `curl` through the exit (via the VLESS link) returns a US IP that
  passes the hosting check; the exit IP equals the probe's measured IP.
- [ ] The subscription contains the exit's VLESS + Hysteria2 links with
  the location label; a real client (V2RayN/OpenClash) imports it.
- [ ] Killing the proxy (or blackholing it) makes the healer replace it
  after 2 failed checks; the subscription links (ports/label) do not
  change; the replacement is a different exit IP.
- [ ] The VPNGate relay still activates and serves alongside it.
- [ ] 3x-ui panel shows traffic for the test client after use; quota
  enforcement still works (client over quota loses all exits).
- [ ] No proxy URL, token, username or password appears in any log file
  or in `routes.json` (grep the state dir after a run).

## 12. Risks and open questions

1. **Credential exposure surface.** The ur.io token is long-lived and
   account-wide. The config file, process arguments, and logs must all be
   treated as secret-bearing. The `--socks5-exits` path itself is not
   secret, but its contents are. (Mitigation: §2.4; audit with the
   checklist in §11.)
2. **sing-box `socks` outbound auth.** Pinned v1.14.4 supports
   `username`/`password` on `socks` outbounds per the upstream schema;
   the build-time `sing-box check` in `runtime.open_bridge` is the
   verification gate. If the pinned version rejected it, the fallback is
   a local unauthenticated relay (a tiny TCP forwarder that injects the
   credentials) — do not silently drop auth.
3. **ur.io quota burn.** The Pro quota (10 TiB/mo + 30 GiB/day) is
   account-wide, while 3x-ui quotas are per client. A few heavy clients
   can exhaust the shared quota even while each stays under their own
   100 GB. There is no per-exit metering in v1 (§8). Mitigation: sum
   3x-ui client totals as a proxy for ur.io usage; confirm whether the
   ur.io API exposes a usage endpoint (not established from the code —
   check the ur.io connector doc before promising it).
4. **Proxy churn.** Shared ur.io proxies can die or be re-assigned; the
   pool file goes stale. The sweep (`sweep.py`) needs re-running
   periodically, and the conversion (§2.2) re-run after it. Nothing in
   the service auto-discovers new ur.io proxies — that is an operator
   job, by design.
5. **Latency tail.** The sweep showed 3 of 16 exits at 12 s+ (worst
   24.7 s). The probe's 10 s curl timeout rejects those at activation,
   and the score's latency term ranks the rest. If too few exits pass,
   the service starts with fewer exits rather than with slow ones —
   correct, but the operator should know the usable count may be < 16.
6. **Hostname vs IP for the socks server.** sing-box accepts DNS names
   in `socks` outbound `server`; the probe's curl `--socks5-hostname`
   also accepts them. DNS resolution happens on the bridge host, not
   inside the proxy — fine. If a proxy hostname ever resolves
   differently per query, the exit-IP check (§9.5) catches it.
7. **Bridge rebuild on rotation is not instant.** A replacement rebuilds
   the sing-box container; in-flight connections through the replaced
   exit drop, and the rebuild takes seconds. Other exits are unaffected.
   This is inherent to the current architecture and acceptable for a
   10-minute healer cycle.
8. **Per-user exit sets are v2** (§7.4). Do not promise them for v1.
9. **Exit-id stability vs proxy rotation.** If ur.io rotates the proxy
   behind a `socks_proxy_url` (same URL, new exit), the probe at
   replacement time measures the new IP and the slot continues. If the
   URL itself changes, the operator must update the config file — the
   service does not track ur.io-side changes.

## 13. Change inventory (files to touch)

| File | Change |
|---|---|
| `vpngate_bridge/socks5.py` (new) | `SocksExit`, `parse_proxy_url`, `load_exits` |
| `vpngate_bridge/probe.py` | optional `proxy_auth`; expected-country/uptime as arguments |
| `vpngate_bridge/scanner.py` | `scan_socks5`; share eligibility core with `scan_ranked` |
| `vpngate_bridge/pool.py` | `ActiveRoute` exit-keyed + kind/label/credentials; `GatewayPool` keyed by exit id; kind branch in `replace()` |
| `vpngate_bridge/docker_gateway.py` | unchanged; add `DirectGateway` (null opener) — new module or same file |
| `vpngate_bridge/router.py` | unchanged (VPNGate only); `service.py` merges router countries + socks5 routes |
| `vpngate_bridge/bridge.py` | `Exit` dataclass; per-exit inbounds/outbounds/tags; kind-aware host validation; credential-bearing socks outbounds |
| `vpngate_bridge/ports.py` | key by exit slug |
| `vpngate_bridge/subscription.py` | group by exit slug; label fragments |
| `vpngate_bridge/service.py` | `--socks5-exits`, `--max-exits`, `--max-exits-per-country`, `--max-socks5-exits`; merged activation; `render()` by exit slug |
| `vpngate_bridge/healer.py` | exit-keyed health; per-kind replacement; 3-strikes + 30-min cooldown |
| `vpngate_bridge/panel.py`, `meter.py`, `sync.py`, `collector.py`, `coordinator.py`, `runtime.py`, `lease.py` | **no change** (panel/accounting/lease paths are exit-agnostic) |
| `docs/deployment.md` | document `--socks5-exits`, the config file, reload semantics, and the exit-id/port stability guarantee |
| `tests/test_socks5.py` (new) + `test_probe.py`, `test_scanner.py`, `test_pool.py`, `test_bridge.py`, `test_ports.py`, `test_subscription.py`, `test_healer.py` | extend per §11 |
| `.gitignore` | exclude the socks5 exits config file |

## 14. What is genuinely hard (honest list)

- **Not hard:** probing a SOCKS5 exit (the existing `probe()` already
  speaks SOCKS5; only auth is missing), emitting a sing-box `socks`
  outbound (already the outbound type), keeping 3x-ui unchanged (it is
  exit-agnostic by construction).
- **Medium:** re-keying pool/ports/router/bridge/subscription/healer from
  country codes to exit ids. It touches six modules, but each change is
  mechanical, and the existing tests name exactly what must keep passing.
  The risk is a missed country-keyed assumption (e.g. `render()`'s
  `rsplit('-', 1)`), which is why §11's checklist includes a live
  mixed-source run.
- **Hardest:** the healer's per-kind replacement with hysteresis that
  genuinely does not flap — the failure modes only show up over days
  (a proxy that fails intermittently, a standby pool that goes stale, a
  replacement that is slower than the dead exit). The 2-failure rule +
  blacklist + cooldown is the best first answer, but it needs a soak
  period with real traffic before anyone claims it is stable.
- **Out of scope for code, but a real operational risk:** ur.io quota
  management and pool freshness (§12.3, §12.4). The service cannot fix
  those; the operator runbook must cover them.
