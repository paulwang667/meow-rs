# meow-iroh — residential edge tunnel + pool

Wire protocol + gateway adapter + edge agent + `residential-pool` group for the
residential edge pool (spec: `docs/specs/residential-edge-pool.md`). Phases 0,
1 and 2 are implemented.

The core invariant (proven end to end in tests): **the gateway never dials the
destination.** It opens an iroh stream to an edge; the edge opens the real TCP
connection from its own host, so the destination sees the edge's residential
IP.

## What is implemented

- `wire` — `meow-edge/1` frames: OPEN (domain/IPv4/IPv6 + port + trace) and
  REPLY (ok / ACL denied / dial failed / bad request / busy) for data streams;
  a HELLO control frame on a unidirectional stream for edge identity + observed
  egress IP. All with read/write helpers and unit tests.
- `acl` — mandatory edge-side SSRF boundary (loopback, private, link-local,
  CGNAT, cloud metadata, abuse ports). Production default is `StrictAcl`.
- `conn` — `IrohStreamConn`: iroh 1.7's owned `SendStream`/`RecvStream` adapted
  to `ProxyConn` (AsyncRead + AsyncWrite, `poll_shutdown` → QUIC `finish()`).
- `gateway` — `IrohGateway`: one shared endpoint + edge registry. Edges dial
  *in*; connections are filed by peer `EndpointId`. Includes:
  - **admission allow-list** — only endpoint ids declared as `type: iroh`
    proxies may connect (spec §5);
  - **egress registry** — each edge's self-observed public IP, reported in
    HELLO, recorded per edge (`edge_snapshot()`);
  - **lifecycle** — a watcher removes a disconnected edge so url-test stops
    selecting it;
  - **eager bind at startup** (`ensure_bound`) so edges can connect before the
    first proxied flow.
- `adapter` — `IrohAdapter`: the `type: iroh` outbound. UDP unsupported in v1.
- `edge` — the lightweight agent: persisted secret key (stable EndpointId),
  dials the gateway, sends HELLO with its egress IP, serves data streams,
  reconnects with exponential backoff. Each connection admits at most
  `max_streams` concurrent data streams (default 256): overflow streams get
  `REPLY_BUSY` immediately, and OPEN read / DNS resolve / TCP connect each have
  a timeout so a stuck request cannot pin a permit.
- `transport` — shared QUIC transport config for both endpoints: 256
  bidirectional streams by default (vs iroh's 100), 32 unidirectional control
  streams, and an explicit 32 MiB aggregate receive window per connection. The
  edge advertises `EDGE_STREAM_HEADROOM` (16) extra stream credits above its
  admission cap so overflow requests reach the admission gate and receive a
  fast `REPLY_BUSY` rather than stalling in the gateway's `open_bi`.
- `egress` — injectable egress probe. Default is a dependency-light plain-HTTP
  GET to a text echo service (`http://api.ipify.org`); no TLS client or new
  dependency. Tests inject a static value.
- `targeting` — parse routing intent from the proxy username
  (`acme-region-us-city-la-session-s123`) and filter edges by declared geo
  tags (`region`/`city`/`isp`). Fail-closed: named geo with no matching edge
  fails the dial instead of falling back to the pool.
- `sticky` — `(credential, session)` → edge bindings with a sliding TTL.
  Reaping is lazy on lookup; `start_reaper()` can be attached in async startup.
- `pool` — `ResidentialPoolGroup` (`type: residential-pool`): the one new
  routing layer — auth → targeting → sticky → pick → dial. Holds typed
  `Arc<IrohAdapter>` members so it can read geo tags, live online state and
  active-stream load. Non-sticky picks prefer the candidate with the fewest
  live streams (ties rotate by cursor); a `REPLY_BUSY` refusal only sets a
  short soft busy cooldown and moves on to the next candidate without
  counting as a breaker failure or consuming `retry_max`.

## Build

`iroh` is isolated from the kernel's BoringSSL TLS stack. It is enabled in
meow-app's `default`/`full` bundles; `minimal` leaves it out:

```bash
cargo build --release                 # default: iroh included
# explicit equivalent:
cargo build --release --features full
# size-capped minimal build (no iroh):
cargo build --release --no-default-features --features minimal
```

> iroh brings its own rustls/ring TLS stack. Including it in `default`/`full`
> raises the stripped binary size; ADR-0007 caps need re-baselining for those
> profiles. `minimal` keeps the original budget.

## Run

### 1. Gateway (a normal meow instance)

The gateway's stable identity comes from a 32-byte secret supplied via the
environment as 64 hex characters. The gateway's EndpointId is the public key
derived from it — hand that id to the edges.

```bash
export MEOW_IROH_GATEWAY_KEY=$(openssl rand -hex 32)
```

Config (`config.yaml`) — edges are ordinary proxies, so meow's existing
`selector` / `url-test` / `fallback` groups, health checks, REST API and
dashboard work unchanged. A `url-test` group gives you N-edge latency-based
selection:

```yaml
mixed-port: 1080
mode: rule
rules:
  - MATCH,residential

proxies:
  - name: edge-la-01
    type: iroh
    endpoint-id: <edge A's EndpointId, hex>
  - name: edge-ny-02
    type: iroh
    endpoint-id: <edge B's EndpointId, hex>

proxy-groups:
  - name: residential
    type: url-test
    url: https://www.gstatic.com/generate_204
    interval: 300
    tolerance: 50
    proxies: [edge-la-01, edge-ny-02]
```

Every `endpoint-id` listed is registered in the gateway's admission
allow-list: an edge that is not declared here cannot connect. The gateway
binds its endpoint at startup, so edges can dial in immediately. meow's
health-check sweep probes each edge through the tunnel (`dial_tcp` + HTTP GET
to the test URL), which derives the url-test ranking from real latency.

#### Geo targeting + sticky sessions (`residential-pool`)

For region/city selection and session stickiness, use `type: residential-pool`
instead of `url-test`. Declare `region`/`city`/`isp` tags on every edge and
encode intent in the client's proxy **username**:

```yaml
proxies:
  - name: edge-la-01
    type: iroh
    endpoint-id: <edge A EndpointId>
    region: us
    city: la
  - name: edge-ny-02
    type: iroh
    endpoint-id: <edge B EndpointId>
    region: us
    city: ny
  - name: edge-tokyo-01
    type: iroh
    endpoint-id: <edge C EndpointId>
    region: jp
    city: tokyo

proxy-groups:
  - name: residential
    type: residential-pool
    targeting: true        # default true — fail-closed geo filtering
    sticky-ttl: 600        # seconds, sliding; 0 disables stickiness
    sticky-strict: true    # fail closed if a bound edge dies (default false)
    retry-max: 2           # try up to 2 edges per non-sticky dial (default 1)
    cb-failure-threshold: 3  # dial failures before an edge's circuit opens (0 = off)
    cb-cooldown-secs: 30   # seconds before a half-open probe is allowed
    proxies: [edge-la-01, edge-ny-02, edge-tokyo-01]
```

**Retry + circuit breaker (Phase 3).** A dial/handshake failure on one edge
(e.g. it cannot open a stream or refuses the OPEN) is transparently retried on
up to `retry-max` distinct candidates. Retry happens only in the OPEN→REPLY
handshake — **before any application byte is committed** — so it is safe
regardless of the HTTP method (which is not visible at the SOCKS5 layer).
Sticky sessions are the exception: a bound edge that fails surfaces the error
rather than silently moving the session to another IP (spec §6.2). Each edge
has an independent circuit: `cb-failure-threshold` consecutive dial failures
open it (the edge is then excluded from candidates), and after
`cb-cooldown-secs` a single half-open probe decides recovery. Circuit state is
visible in `GET /api/iroh/sticky` under each group's `breakers`.

Clash `proxies:` entry (the username carries targeting + session; any
Clash/Mihomo/browser works):

```yaml
- name: residential
  type: socks5
  server: gw.example.com
  port: 1080
  username: "acme-region-us-city-la-session-s123"
  password: "<credential>"
```

- `region-us-city-la` → only edges tagged `us`/`la` are candidates. No match
  → the dial fails (fail-closed, never the whole pool).
- `session-s123` → that `(credential, session)` is pinned to one edge with a
  sliding 600s TTL, so a login/cart flow keeps one exit IP. Drop the session
  segment for round-robin.
- Compound values use `_`/`.` (`region-us_west`), not `-`.
- Every member of a `residential-pool` **must** be a `type: iroh` edge with at
  least one geo tag when `targeting: true`; the config loader rejects otherwise.

```bash
./target/debug/meow -f config.yaml
```

### 2. Edge (on each NAT-ed residential desktop)

```bash
./target/debug/meow iroh-edge \
  --gateway-id <gateway's EndpointId, hex> \
  --key /path/to/edge.key
```

On first run it generates and persists a 32-byte secret at `--key` (mode
0600); its public key is the edge's stable EndpointId. The edge logs its **full**
EndpointId at startup (`iroh edge online — put this full id in the gateway's
endpoint-id …`). To print it on demand without dialing the gateway:

```bash
./target/debug/meow iroh-edge-id --key /path/to/edge.key
# 47afd86a55d533db1ee2b3fd2b664fb97d10e6e44d9f922ce2e959fcbb739967
```

Put that full hex value in the gateway's `endpoint-id` field above — the
8-character short id shown in some log lines is **not** enough. The edge needs
no public IP, no inbound port, and no port forwarding. It probes its own egress
IP over plain HTTP and reports it in HELLO; use an internal echo endpoint if
`api.ipify.org` is blocked.

### 3. Verify

```bash
curl -fsS --proxy socks5h://127.0.0.1:1080 \
  https://www.gstatic.com/generate_204 \
  -w 'http_code=%{http_code}\n'
```

To confirm the exit IP is an edge's, compare `https://api.ipify.org` output
from the Clash client vs. directly from an edge host. The gateway never dials
the target, so the destination always sees an edge's address.

### 4. REST diagnostics (`default`/`full` builds)

A gateway built with the default or `full` feature set serves read-only
diagnostics on the normal `external-controller` (same Bearer secret / CORS as
every other API route):

```bash
curl -H "Authorization: Bearer $SECRET" http://127.0.0.1:9090/api/iroh/edges
curl -H "Authorization: Bearer $SECRET" http://127.0.0.1:9090/api/iroh/admission
curl -H "Authorization: Bearer $SECRET" http://127.0.0.1:9090/api/iroh/sticky
curl -H "Authorization: Bearer $SECRET" http://127.0.0.1:9090/api/iroh/audit
curl -H "Authorization: Bearer $SECRET" http://127.0.0.1:9090/api/iroh/meters
curl -H "Authorization: Bearer $SECRET" http://127.0.0.1:9090/api/iroh/egress
curl -H "Authorization: Bearer $SECRET" http://127.0.0.1:9090/api/iroh/alerts
```

- `GET /api/iroh/edges` — gateway EndpointId, admission mode, configured
  `relay_urls` (empty = n0 default), connected edge count, and each edge's
  `endpoint_id`, self-observed `egress_ip`, `connected_secs` and live
  `active_streams` (P1-2). `enabled: false` means no gateway is configured in
  this process (no `type: iroh` proxy was parsed).
- `GET /api/iroh/admission` — the full admission list including registered
  edges that are currently offline: `endpoint_id`, `label`, `token_required`
  (SEC-01), and `connected`. `admission_enabled: false` means accept-any mode
  and the list is empty.
- `GET /api/iroh/sticky` — every live `residential-pool`'s `targeting`, TTL,
  `retry_max`, `sticky_strict`, `(credential, session) → edge` bindings with
  `expires_in_ms`, and per-edge breaker state. Built from the tunnel's current
  route table, so a config reload removes stale pools automatically.
- `GET /api/iroh/audit` — bounded ring of recent dial attempts: timestamp,
  credential, session, target, selected edge, outcome, and error class (never
  a password, token, or payload).
- `GET /api/iroh/meters` — per-credential `requests`, `bytes_out`, `bytes_in`.
- `GET /api/iroh/egress` — each edge's self-observed public IP, observation and
  change timestamps, drift count, and other edges sharing the same IP.
- `GET /api/iroh/alerts` — bounded alert log: `edge_offline`, `exit_drift`,
  `duplicate_exit`, `breaker_open`, `high_relay_ratio`, `sticky_fail_closed`,
  `quota_exceeded`, `auth_banned`, `billing_backpressure`,
  `billing_unavailable`. Each entry carries a process-stable `id` and an
  `acked` flag. `POST /api/iroh/alerts/{id}/ack` acknowledges one alert
  (404 once evicted); acknowledgement is in-memory and resets on restart.

The GET views are pure snapshots: they never refresh a sliding TTL or re-pick
an edge. ROUTE-01 adds write endpoints (all inheriting the controller's Bearer
policy). Admission add/revoke persists to the runtime admission state file —
`MEOW_IROH_ADMISSION_FILE`, defaulting to `~/.meow/gateway-admission.json`
(0600, SHA-256 token digests only, never cleartext tokens) — so both survive a
restart and config reloads; a recorded revoke outranks the YAML declaration
until the operator re-admits the edge. The YAML config is never rewritten.
Kick and sticky invalidation remain process-only:

```bash
curl -X POST -H "Authorization: Bearer $SECRET" -H 'Content-Type: application/json' \
  -d '{"endpoint_id":"<full-id>","label":"edge-la","token":"<secret>"}' \
  http://127.0.0.1:9090/api/iroh/edges/allow
curl -X POST -H "Authorization: Bearer $SECRET" http://127.0.0.1:9090/api/iroh/edges/<full-id>/kick
curl -X DELETE -H "Authorization: Bearer $SECRET" http://127.0.0.1:9090/api/iroh/edges/<full-id>
curl -X DELETE -H "Authorization: Bearer $SECRET" http://127.0.0.1:9090/api/iroh/sticky/residential/acme/s123
curl -X POST -H "Authorization: Bearer $SECRET" http://127.0.0.1:9090/api/iroh/alerts/1/ack
```

Builds without the `iroh` feature do not register these routes (404).

#### Gateway operator console (`/gateway`)

Builds with the `iroh` feature also serve a self-contained operator console at
`http://<controller>/gateway` (no build step, no external assets). It lives
outside `/ui` so an `external-ui` clash dashboard cannot shadow it. Like `/ui`
the HTML shell is unauthenticated, but it locks behind the controller API
secret and sends it as `Authorization: Bearer` on every call; the secret is
kept in `sessionStorage` for the current tab only (never localStorage, never a
query parameter). With no controller secret configured it enters directly and
shows a "无鉴权模式" chip.

Tabs: 概览 (gateway id, admission mode, relay URLs, KPI cards, latest alerts),
节点 (live edges merged with the full admission list — offline admitted nodes
stay visible and revocable — plus egress/breaker state; add-admission form,
Kick, revoke), 会话绑定 (per-pool sticky bindings with TTL countdown and
invalidate, breaker table), 审计 (client-side filter over the audit ring),
计量 (per-credential bytes/quota bars + CSV/JSON export), 告警 (decoded alert
kinds with per-alert acknowledgement and unacknowledged counts), 出口 (egress
observation, drift and duplicate exits). Destructive actions go through a
confirm dialog with focus trap and focus restore; tabs expose
`role="tab"`/`aria-selected` with arrow-key navigation. Admission add/revoke is
the same persisted mutation the REST endpoints perform (never rewrites YAML);
Kick and sticky invalidation are process-only.

REST and console coverage:

```bash
cargo test -p meow-api --features iroh --lib iroh::tests
node --test crates/meow-api/tests/gateway_ui_test.cjs
```

`ui.rs` -> `static/gateway.html` is served unauthenticated at `/gateway` and
`/gateway/`; `gateway_ui_is_served_unauthenticated_even_with_secret` also
asserts the diagnostics API stays 401-gated. The node test checks the inline
script parses, all tabs/panels exist, and the secret only travels via the
Bearer header from sessionStorage.

### 5. Self-hosted relay / wss fallback (UP-02/UP-03)

By default gateway and edge use the public n0 relay fleet. To pin both sides
to your own relay (or to a `wss://` WebSocket/TLS front on port 443), set the
same URL list on the gateway config and on each edge:

```yaml
proxies:
  - name: edge-la
    type: iroh
    endpoint-id: <full-edge-id>
    relay-urls:
      - https://relay.example.com
      - wss://relay-backup.example.com/bridge
```

Gateway process (first `type: iroh` node installs the shared runtime):

```bash
export MEOW_IROH_RELAY_URLS='https://relay.example.com,wss://relay-backup.example.com/bridge'
```

Residential edge:

```bash
meow iroh-edge --gateway-id <gateway-id> --key edge.key \
  --relay-url https://relay.example.com \
  --relay-url wss://relay-backup.example.com/bridge
# --relay-url falls back to MEOW_IROH_RELAY_URLS when omitted.
```

`relay-urls:` on the node takes precedence over the environment variable.
Invalid URLs (unsupported scheme or missing host) are a hard config error —
never a silent fallback to the public relay fleet. `GET /api/iroh/edges`
reports the gateway's configured `relay_urls` (empty = n0 default). Note that
this wires the **client-side** configuration entry; running an authenticated
relay server and its WebSocket front remains a deployment task.

## Stream admission and timeouts (P1)

One edge↔gateway connection carries every tunneled connection of that edge.
The default iroh transport allowed only 100 concurrent bidirectional streams;
both endpoints now build their QUIC transport with the shared
`transport::transport_config` helper (256 bidi streams, 32 uni control
streams, 32 MiB total receive window). The edge uses
`transport::edge_transport_config(max_streams)`, which advertises
`max_streams + 16` stream credits so an overflow stream can still be opened
and immediately refused with `REPLY_BUSY`.

- **Edge admission**: each connection admits up to `max_streams` active data
  streams. An overflow stream is refused immediately with `REPLY_BUSY` (code 4,
  `wire::REPLY_BUSY`) instead of hanging waiting for a stream credit. Permits
  are RAII and released on normal close, refusal, timeout, cancellation or
  write error.
- **Timeouts**: reading OPEN (5s), DNS resolution (5s, async
  `tokio::net::lookup_host` with the resolved-IP ACL check preserved) and the
  outbound TCP connect (10s). A timed-out stream replies with a refusal and
  releases its permit.
- **Configuration**:

  | Variable / field | Purpose |
  |---|---|
  | `MEOW_EDGE_MAX_STREAMS` | edge stream admission cap and transport stream limit (default `256`, allowed `1..=8192`) |
  | `edge.json` `max_streams` | optional per-edge cap; older configs without it default to `256` |
  | `MEOW_IROH_MAX_STREAMS` | gateway endpoint transport stream limit (default `256`) |

- **Status**: `edge-status.json` now also reports `active_streams`,
  `max_streams` and `busy_rejects`; older status files missing these fields
  deserialize with zero defaults. Covered by `tests/e2e_admission.rs` (130
  concurrent streams, BUSY refusal and recovery, OPEN timeout permit release).

### Load-aware selection and busy failover (P1-2)

`REPLY_BUSY` is a healthy-but-full signal, not a failure:

- **Distinct error**: the gateway maps `WireError::Refused { code: REPLY_BUSY }`
  to `MeowError::EdgeBusy`, so callers can tell saturation apart from dial or
  ACL failures (`MeowError::is_edge_busy()`).
- **Active-stream accounting**: every successful `IrohGateway::dial` attaches
  an `ActiveStreamGuard` to the returned `IrohStreamConn`. Its `Drop` decrements
  the per-edge counter on normal close, reset, copy error or cancellation, so
  `IrohAdapter::active_streams()` returns to zero when tunnels end.
- **Load-aware picks**: non-sticky selection orders candidates by
  `(soft-busy, active_streams, rotation cursor)`. The least-loaded edge wins;
  equal loads keep the previous round-robin alternation. Sticky bindings still
  win over load.
- **BUSY handling**: a `REPLY_BUSY` never trips the per-edge circuit breaker
  and records no failure; it sets a short soft cooldown (`1s`) so the edge is
  deprioritized in favor of idle candidates, and clears any half-open probe
  slot (the edge answered, so it is reachable). A non-sticky dial moves to the
  next candidate without consuming the `retry_max` budget — even
  `retry_max: 1` fails over past a full edge (each candidate is tried at most
  once). Sticky dials keep the session's exit pinned for the request.
- **Diagnostics**: `GET /api/iroh/edges` includes `active_streams` per edge;
  `GET /api/iroh/metrics/prometheus` exposes `meow_edge_active_streams{edge=…}`
  and `meow_edge_busy_replies_total{edge=…}` (edge ids shortened as elsewhere).
  Covered by `tests/e2e_pool_busy.rs` (BUSY failover at `retry_max: 1` without
  opening the breaker, active counters returning to zero) plus breaker/pool
  unit tests.

### Edge hot-path tuning (P1-3)

- **Upstream `TCP_NODELAY`**: the edge enables `TCP_NODELAY` on every outbound
  TCP connection right after connect, so small interactive request bytes are
  not delayed by Nagle behind unacknowledged data. A failed `set_nodelay` is
  logged at debug level and does not fail the stream.
- **Tiered copy buffers**: each direction starts with an inline 4 KiB scratch
  buffer (mostly-idle residential streams stay allocation-free) and upgrades
  once to a 32 KiB heap buffer after relaying 128 KiB, matching the kernel
  relay's bulk throughput while keeping per-stream setup memory low.
- **Teardown linger**: after one direction reaches EOF the surviving direction
  gets `EdgeTimeouts::teardown` (default `EDGE_TEARDOWN_LINGER`, 30s) of idle
  time; the window resets whenever it transfers more bytes, so a legitimately
  half-closed stream that keeps downloading is never truncated. If the
  surviving direction stays silent for the full window, the copy ends, both
  halves are dropped and the stream permit is released. `Duration::ZERO`
  disables the bound.

Covered by `tests/e2e_hotpath.rs` (512 KiB two-way echo crossing the bulk
upgrade threshold, half-close linger releasing the only admission permit and
admitting a new stream) plus `edge::tests` unit tests for `TCP_NODELAY` and
the scratch upgrade.

### Multi-connection benchmark (P1-4 input)

The decision benchmark for carrying an edge's streams over 1 vs 2 QUIC
connections (200 concurrent 512 KiB echo streams on loopback) — scripts,
commands and the full result tables — is in
[`docs/benchmarks/p1-4-edge-multi-connection.md`](../../docs/benchmarks/p1-4-edge-multi-connection.md).
Summary: two connections gave +20–25% loopback throughput at +7–10% CPU per
byte and +12–16% peak RSS while CPU stayed below 4 of 8 cores. **Decision
(2026-12-24): P1-4 is not planned** — the loopback gain does not justify the
complexity or extra memory, and residential uplinks make the single
connection's capacity far from the bottleneck in practice. Revisit only if a
real edge is seen saturating one connection with spare CPU and uplink.

## Remote billing (P2-1)

Gateways deployed apart from the controller settle through the controller's
`/api/v1/billing/ingest/{reserve,finalize,release}` routes with a dedicated
ingest token. Enable the remote sink by exporting these variables before
starting `meow` (with the `iroh` feature):

| Variable | Purpose |
|---|---|
| `MEOW_BILLING_ENDPOINT` | controller base URL (`https://cp.example.com:9091`); unset disables the sink |
| `MEOW_BILLING_TOKEN` / `MEOW_BILLING_TOKEN_FILE` | dedicated ingest token (file trailing newline trimmed; keep it 0600) |
| `MEOW_BILLING_CA_CERT` | PEM CA bundle used to verify the controller certificate |
| `MEOW_BILLING_SPOOL` | durable spool log (JSON Lines), default `billing-spool.json` |
| `MEOW_BILLING_TIMEOUT_MS` | per-request HTTP timeout, default `2000` |
| `MEOW_BILLING_RETRY_INTERVAL_SECS` | spool replay interval, default `5` |
| `MEOW_BILLING_WORKERS` | parallel settlement delivery workers, default `4` |
| `MEOW_BILLING_MAX_SPOOL` | maximum spooled operations, default `20000` |
| `MEOW_BILLING_FAIL_CLOSED` | `1`/`true` refuses dials when authorization is unavailable |

`finalize`/`release` enqueue and return immediately; a fixed worker pool
delivers them in parallel, spools transient failures and replays at-least-once
(`trace_id` keeps settlement idempotent), while `reserve` stays synchronous on
its own priority worker and defaults to the P1 fail-open degradation unless
`MEOW_BILLING_FAIL_CLOSED` is set. The spool is an append-only JSON Lines log
(0600 in a 0700 directory): each spooled operation is one append + fsync, acks
are appended in batches, and the log is compacted when dead records outnumber
live ones or the backlog drains, so steady-state spool I/O is O(1) per
operation regardless of backlog size. On startup a torn trailing record is
truncated, a legacy JSON-array spool is migrated in place, and an unreadable
file is moved aside as `.corrupt`. Covered by `tests/remote_billing.rs`.

**Edge authorization (P2-2).** At startup and every
`MEOW_BILLING_RETRY_INTERVAL_SECS` tick the maintenance worker polls
`GET /api/v1/billing/ingest/edges/authorized` and installs the active
owner-agreement edge set process-wide. `ResidentialPoolGroup` (and sticky
bindings) only select edges in that set; a revocation is visible on the next
poll and an empty set refuses all dials. Until the first successful poll
enforcement is off (preserving legacy deployments); after that a failed poll
keeps the last known set instead of re-admitting revoked edges. Covered by
`tests/remote_authorization.rs`.

**Risk guardrails (P2-3).** A pre-dial reserve rejected by the controller's
risk controls (`429 {"error":"risk_rejected"}`, e.g. daily reserve cap or
concurrent tunnel limit) is mapped to `BillingError::RiskRejected` and
refuses the dial with the same `QuotaExceeded` audit/alert as other
authorization rejections — no `fail_closed` flag is required. Settlement-side
limits (identity graph same-subject blocks, per-edge daily credit cap, tunnel
byte cap, burst/velocity/circular-flow checks) are enforced by the ledger and
return no provider points; the gateway still receives 200. Covered by
`tests/remote_billing.rs` and `tests/e2e_billing.rs`.

**Differentiated pricing (P2-4).** Gateways keep reporting raw gateway facts
(`bytes_out`/`bytes_in`, `billable_bytes`, start/end timestamps); the controller
prices each settlement with the versioned rate card in effect at
`start_ts_ms`, applying consumer tier and provider region/time/quality integer
basis-point coefficients (optionally pricing downlink `bytes_in` only). The
applied `rate_version`, `rated_bytes` and coefficients are stored on the ledger
entries, so no gateway configuration changes are needed and historical events
replay with their original rate. See `docs/specs/meow-billing-p2-plan.md` §8.

**Authenticity & compliance (P2-5).** The gateway authorization poll
(`GET /api/v1/billing/ingest/edges/authorized`) also returns the controller's
`blocked_domains`, which the billing worker installs process-wide. `dial_tcp`
checks the target host (exact or suffix-aligned subdomain, case/trailing-dot
insensitive) before quota and billing; a blocked target writes a `Blocked` audit
outcome and is refused without freezing points. Edge egress IPs are reported
out of band with `POST /api/v1/billing/ingest/edges/{edge_id}/egress`
(dedicated ingest token, body `{"egress_ip": "..."}`); the controller classifies
the address offline and returns the masked eligibility view. Ineligible edges
disappear from the authorized poll response and settlement releases their holds
as `compliance:ineligible`. See `docs/specs/meow-billing-p2-plan.md` §9.

**Operations metrics (P2-6).** `GET /api/iroh/metrics/prometheus` also exposes
the remote sink's ingest backlog and failure counters:
`meow_billing_ingest_pending` (spooled operations awaiting replay),
`meow_billing_ingest_spooled_total`, `meow_billing_ingest_delivered_total`,
`meow_billing_ingest_dropped_total` and `meow_billing_ingest_errors_total`.
All are zero when remote billing is not installed. Controller-side pending /
mature, risk/compliance rejections and ingest HTTP failures are on
`GET /api/v1/billing/metrics/prometheus`; periodic reconcile drift alerts and
daily reports are described in `docs/runbooks/billing.md` and
`docs/specs/meow-billing-p2-plan.md` §10.

## One-step onboarding (P3, phase 1)

`meow iroh-join <invite-url-or-code> --controller <https://cp...> --accept [--install-service]`
generates a stable edge key (`~/.meow/edge.key`, 0600), calls the controller's
public `POST /api/v1/billing/join` with the full EndpointId and observed egress
IP, and writes `~/.meow/edge.json` (0600) containing the gateway bootstrap and
a per-edge `report_token`. Then `meow iroh-edge --config ~/.meow/edge.json`
runs with zero flags, and a dedicated OS thread reports egress IP changes to
`POST /api/v1/billing/ingest/edges/{edge_id}/egress` every 300s using that
scoped token. `--egress-probe-url` / `MEOW_IROH_EGRESS_PROBE_URL` overrides the
plain-HTTP echo endpoint (default `http://api.ipify.org`). See
`docs/specs/edge-onboarding-plan.md` (§7 specifies fenestra as the phase-2 native GUI framework) and `docs/runbooks/billing.md` §8.

## Local control IPC (P3, phase 2)

`control.rs` exposes a listener-free 0700/0600 file IPC: `meow-iroh::control`
writes `~/.meow/edge-status.json` every second and consumes
`~/.meow/edge-command.json` (`pause` / `resume` / `stop`) on a dedicated OS
thread. Override the directory with `MEOW_IROH_CONTROL_DIR`. The CLI provides
`meow iroh-edge-control status|pause|resume|stop`; the fenestra desktop panel
(`crates/meow-edge-gui`) uses the same library API directly. No token, key or
EndpointId is written to the status file.

## Tests

```bash
cargo test -p meow-iroh
```

- `tests/e2e_tunnel.rs` — Phase 0: single edge, OPEN → local dial → echo →
  half-close; plus the "unconnected edge rejected" case.
- `tests/e2e_pool.rs` — Phase 1: two edges register concurrently, each reports
  a distinct egress IP, traffic routes through each, a disconnected edge is
  removed from the registry, and an unregistered edge is refused at admission.
- `tests/e2e_pool_phase2.rs` — Phase 2: three tagged edges; `residential-pool`
  picks by username targeting, carries a real tunnel through the selected edge,
  keeps sticky sessions on one edge, and fails closed on an unmatched region.
- `tests/e2e_pool_phase3.rs` — Phase 3: transparent retry, per-edge circuit
  breaker, and strict sticky fail-closed under injected failures.
- `tests/e2e_token_auth.rs` — SEC-01: valid/bad/legacy token admission.
- `tests/e2e_admission.rs` — P1: 130 concurrent streams ride one edge
  connection, overflow returns `REPLY_BUSY` and recovers after a stream closes,
  and an OPEN read timeout releases the admission permit.
- `tests/e2e_pool_busy.rs` — P1-2: a full edge's `REPLY_BUSY` fails over to a
  healthy candidate even at `retry_max: 1`, does not open the breaker, is
  counted in metrics, and active-stream counters return to zero on drop.
- `tests/e2e_hotpath.rs` — P1-3: 512 KiB two-way bulk echo and half-close
  teardown linger releasing the stream permit.
- `tests/e2e_observability.rs` — OBS-01/02: a real pool dial writes an audit
  event and increments the per-credential byte/request meters.
- `tests/e2e_realnode_readiness.rs` — UP-01/04: offline models of the real-node
  checks — egress-probe IP == destination-observed exit IP, id stability across
  reloads, reconnect under the same id after kick, N-edge × M-flow concurrency
  with no cross-talk/leak, and breaker open→half-open→closed recovery. Also
  asserts the OBS-04 relay-ratio window is fed from the live iroh link type.
- `tests/e2e_realnode_relay.rs` — UP-01~04: the same invariants over a REAL
  in-process iroh-relay server (real TLS/QUIC/real relay transport). Edge↔gateway
  dials use a relay-only `EndpointAddr`; UP-04 additionally removes both ends'
  IP transports so a direct path is impossible (modelling a NAT-ed home PC),
  and asserts the live relay-ratio window is predominantly relay. UP-02 injects
  an access-control policy and proves an un-admitted EndpointId is denied at
  the relay. UP-03 covers `wss://` config acceptance and the relay handshake.

`e2e_realnode_readiness.rs` is fully offline (relay-disabled endpoints over
loopback UDP, local echo target, injected probe values). `e2e_realnode_relay.rs`
is **not** mocked: it spawns a real relay and exercises the real relay path;
only the physical two-home / public-relay / UDP-443-block / long-soak form is
left to `deploy/iroh-relay/verify-realnode.sh`.

The REST views are covered in `meow-api` with the feature enabled:

```bash
cargo test -p meow-api --features iroh --lib iroh::tests
```

## Constraints / next phases

- **UDP is unsupported** in v1 (`dial_udp` returns a typed error); DNS should
  be handled specially. Full UDP ASSOCIATE is a later phase.
- **Sticky on bound-edge loss**: by default the pool drops a dead binding and
  re-picks (availability first). Set `sticky-strict: true` on the
  `residential-pool` group to fail closed instead — the session stays pinned
  to its edge and a dial on a dead/failing edge returns an error rather than
  moving the session to a different exit IP (spec §6.2).
- **Implemented** (spec §9 Phase 3): retry + per-edge circuit breaker, edge
  token admission (SEC-01), client credential hardening (SEC-02), strict
  sticky (ROUTE-02), read + write REST endpoints (ROUTE-01), auditing/metering,
  drift/duplicate-exit detection, alert log, and relay/wss configuration
  entries (UP-02/03). The authenticated relay + wss deployment templates and
  the real-node runbook live in `deploy/iroh-relay/`. Real-relay acceptance
  runs over an in-process iroh-relay server in `tests/e2e_realnode_relay.rs`
  (UP-01~04); offline models are in `tests/e2e_realnode_readiness.rs`. Still
  pending: actually deploying relays in ≥2 regions and running the physical
  PC / UDP-443-block / hour-long-soak checks — see
  `docs/specs/launch-readiness-checklist.md`.
- **Allow-list semantics**: the admission set is process-global and grows as
  configs are parsed; a config reload that removes an edge does not evict its
  id from the in-memory list (restart the gateway to shrink it). Repeated ids
  are idempotent.
- **Secrets**: the gateway key stays in the environment; edge keys stay on
  disk. Neither is written into config.
- iroh API is pinned to `=1.7.0` (NodeId→EndpointId-style churn is real); all
  iroh calls live in this crate so an upgrade is localized.
