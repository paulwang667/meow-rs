# Spec: Residential edge pool with an iroh-backed central gateway

Status: Draft (design proposal, 2026-12-21)
Supersedes the *data-plane* questions in `cluster-control-plane.md`. That spec
still applies as the **management plane** (config distribution, fleet health,
audit) for the gateways and edge agents described here.

## 1. What changed, and the one invariant that matters

The earlier design asked "how do we operate a fleet of meow instances". This
one asks a different question: *how do we turn NAT-ed desktop PCs with residential
IPs into an exit pool that Clash clients can consume through one gateway*.

The invariant that drives the entire design:

> The central gateway **never** opens the connection to the target. It forwards
> a request over a tunnel to an edge node; the edge node opens the real TCP
> connection from its own network. The target therefore sees the edge node's
> residential IP as the source.

Everything else follows from this. If the gateway dialed the target itself, the
exit IP would be the gateway's — the whole point would be lost.

`iroh` is the tunnel between gateway and edges. It fits because edges sit behind
home NAT/CGNAT and cannot be reached inbound: iroh gives a stable cryptographic
identity (EndpointId), QUIC/TLS 1.3 end-to-end encryption, NAT hole punching with
relay fallback, and cheap multiplexed streams on one connection.

## 2. Goals / non-goals

Goals:

- Clash clients connect to one gateway address (SOCKS5 / HTTP) and exit through
  a chosen residential edge.
- Edge nodes need no public IP, no inbound port, no port forwarding.
- Gateway schedules edges by geography/ISP, health, and load; supports sticky
  sessions for multi-step workflows.
- Exit IP is genuinely the edge's; detect duplicate exits behind one NAT.
- Gateway and edge are operable: registry, health, audit, metering, drift alert.

Non-goals:

- General UDP relay (DNS handled specially; full UDP ASSOCIATE is later).
- Multi-gateway shared pools in v1 (one gateway instance owns its edges).
- Enrolling devices without the owner's explicit authorization (see §10).

## 3. Architecture

```
Clash / client
   │  SOCKS5 or HTTP (username carries targeting + session)
   ▼
┌─────────────────────── central gateway (public, stable EndpointId) ──────┐
│  proxy entry: auth → targeting → ACL → schedule → sticky → open stream  │
│  control plane: edge registry / session store / audit / metering        │
│  iroh endpoint: Router ALPN meow-edge/1, one long connection per edge   │
└───────────────────────────────┬───────────────────────────────────────────┘
                                │  iroh QUIC (hole-punched direct, relay fallback)
                                │  one bi stream per proxied connection
                                ▼
┌──────────── edge agent (desktop PC behind NAT) ────────┐
│  iroh endpoint (persisted secret key → stable EndpointId)│
│  on OPEN: TcpStream::connect(target) from THIS host      │
│  bidirectional copy, half-close, STATS                  │
└───────────────────────────────┬───────────────────────────┘
                                ▼  target site sees the residential IP
                           target website
```

Connection direction: **the edge dials the gateway** and holds one long-lived
connection. The gateway is the `accept` side (public address / registered on a
relay). Every proxied connection is a new bidirectional QUIC stream on that
connection, opened by the gateway. This inverts normal proxy dialing and is what
makes NAT-ed edges reachable.

## 4. iroh suitability — capabilities and constraints

Verified against iroh 1.x docs (1.4.0 current):

Fits:

- **Stable identity**: EndpointId = Ed25519 public key. Persist the SecretKey on
  each edge so its identity survives restarts; register only EndpointIds in the
  gateway DB and resolve via address lookup. This matches the "store just the id"
  guidance in the iroh endpoint docs.
- **NAT traversal**: ~9/10 configurations reach a direct path; relay fallback
  for CGNAT/UDP-blocked networks. The relay carries only ciphertext; it does not
  change the exit IP, because the exit is determined by the edge's local dial,
  not by the tunnel path.
- **Multiplexing**: one connection per edge, one `open_bi`/`accept_bi` stream per
  proxied connection — cheap streams, no per-request handshake, no head-of-line
  blocking between sessions. Exactly the model used by iroh-tunnel.
- **ALPN routing**: a single endpoint can serve multiple protocols; we reserve
  `meow-edge/1`.
- **API shape**: `Router::builder(endpoint).accept(ALPN, handler).spawn()`, or a
  hand-written accept loop with `Endpoint::builder(presets::N0).alpns(...)`.

Constraints to design around:

- **API churn**: 1.0 renamed NodeId→EndpointId, NodeAddr→EndpointAddr,
  discovery→address_lookup, magicsock→socket. Pin the iroh version (start at
  1.4.x) and record it; do not follow main.
- **Relay in production**: public n0 relays are rate-limited with no SLA. Use
  self-hosted `iroh-relay` (public IP + DNS + ACME) in ≥2 regions, or a managed
  dedicated/authenticated relay. Authenticated relays prevent unknown endpoints
  from consuming the relay.
- **UDP requirement**: iroh's direct path needs UDP. Where UDP 443 is blocked the
  relay keeps things alive; a wss fallback (as in proxygw) is a phase-2 hedge.
- **ALPN visibility**: the ALPN string is in the clear in ClientHello. Use a
  neutral ALPN and do any real version/handshake negotiation in the first frame
  if protocol fingerprinting matters.
- **Stream laziness**: `open_bi` alone does not wake the peer's `accept_bi` — the
  gateway must write the OPEN frame first.

## 5. Wire protocol on ALPN `meow-edge/1`

Two kinds of streams on the edge↔gateway connection:

1. **Control stream** — one long-lived bi stream opened by the edge at connect:
   `HELLO` (edge id, token, version, capabilities, egress probe) →
   `HELLO_ACK` (epoch, settings); periodic `STATS`; `PROBE`/`PROBE_RESULT`;
   `KICK` from gateway (shutdown / revoked / disabled); `PING`/`PONG`.

2. **Data stream** — one bi stream per proxied connection, opened by the gateway:
   - Gateway writes an OPEN header first:
     `ver(1) | addr_type(1) | addr(v) | port(2) | trace_id(16) | flags(1)`
   - Edge replies on the same stream's reverse direction with
     `code(1) | msg_len(2) | msg` (`0` ok, `1` ACL denied, `2` dial failed,
     `3` bad request, `4` busy — the edge stream admission is full).
   - Then raw bytes flow both ways; `finish()` propagates TCP half-close in each
     direction independently; stream reset = error, not EOF.
   - Gateway applies backpressure by not reading until credit is available.
   - Transport/stream limits: both endpoints use the shared QUIC transport
     config (default 256 concurrent bidi streams, 32 uni control streams,
     32 MiB aggregate receive window). The edge keeps a per-connection semaphore
     of the configurable cap (`max_streams` / `MEOW_EDGE_MAX_STREAMS`,
     1..=8192, default 256) and advertises 16 extra stream credits at the QUIC
     layer, so an overflow stream opens, gets `REPLY_BUSY` immediately without
     parsing the OPEN, and releases its credit. OPEN read (5s), DNS resolve (5s,
     async with resolved-IP ACL recheck) and TCP connect (10s) are bounded;
     timeouts refuse the stream and release its admission permit. The upstream
     socket enables `TCP_NODELAY`; each copy direction starts with an inline
     4 KiB buffer and upgrades to 32 KiB after 128 KiB of traffic. After one
     direction reaches EOF the surviving direction is bounded by an idle
     teardown linger (default 30s, reset on progress), so a silent half-close
     cannot pin the stream permit. The gateway maps `REPLY_BUSY` to
     `MeowError::EdgeBusy` and counts the refusal per edge; it never treats a
     busy edge as a dial failure (P1-2).

Admission: gateway checks the edge's EndpointId against a registry and a token
(sha256 stored, constant-time compare, revocable). Ignore any HELLO from an
unknown id. Never log tokens.

## 6. Gateway design

### 6.1 Proxy entry (Clash-facing)

- Listen on mixed SOCKS5 + HTTP port. Clash `proxies:` entry:
  ```yaml
  - name: residential
    type: socks5            # or http
    server: gw.example.com
    port: 1080
    username: "acme-region-us-city-la-session-s123"
    password: "<credential>"
  ```
- Targeting and session are encoded in the username (the Nefo pattern). This
  keeps targeting client-agnostic — any Clash/Mihomo, browser, or script works.
- Auth: username/password (argon2id hash), plus optional source-CIDR allow-list.
  Wrong credentials from one IP repeatedly → temporary ban before Argon2 to
  protect CPU.

### 6.2 Scheduling

Pipeline per request: auth → resolve targeting → ACL → filter candidates →
sticky lookup → pick edge → circuit-breaker/rate-limit → OPEN.

- Candidate filter: region/city/ISP tag match, online, not circuit-broken,
  has capacity (inflight below limit).
- Strategies: `least_inflight` (preferred — reflects real load), `weighted`,
  `random`, `fastest` (by recent probe latency). Implemented today: non-sticky
  picks order candidates by `(soft-busy, active_streams, rotation cursor)`, so
  the least-loaded edge wins and equal loads keep round-robin alternation.
  Active streams are counted with an RAII guard on every gateway-opened tunnel.
- **Busy (`REPLY_BUSY`)**: edge stream admission full is a healthy-but-full
  signal, not a failure. It records no breaker failure, opens no circuit, sets a
  short soft cooldown (`1s`) so the edge sorts last, and a non-sticky dial moves
  to the next candidate without consuming `retry_max` (even `retry_max: 1`
  fails over; each candidate is tried at most once). Sticky sessions stay
  pinned to their bound exit for the request.
- **Sticky sessions**: `session=<id>` in username maps `(credential, session)` →
  edge EndpointId with a sliding TTL; sticky wins over least-inflight. Needed
  for login / cart / multi-step flows. On bound-edge loss: fail with 502 rather
  than silently moving the session (configurable), to avoid breaking continuity.
- **fail-closed**: if the targeted group has no live edge, return 503 (SOCKS5
  `0x04`) and never fall back to the whole pool. This prevents a targeting
  mistake from leaking traffic to the wrong geography.
- **Transparent retry**: only before the first response byte is committed;
  retry idempotent methods (GET/HEAD/OPTIONS/PUT/DELETE) on a different edge;
  never replay POST/PATCH.

### 6.3 Exit registry

Per edge: EndpointId, tags (country/city/ASN/ISP), egress IPv4/IPv6,
`duplicate_of` (same public IP behind one NAT), inflight, latency, version,
transport (direct/relay), health, last_seen. Edges probe their own egress IP via
an echo service; the gateway never substitutes the tunnel peer address.

### 6.4 Integration with meow (recommended path)

Reuse meow as the gateway core rather than writing a new proxy stack:

- **New outbound adapter `iroh`** in `meow-proxy` (the documented extension
  point: implement `ProxyAdapter`, add `AdapterType`, register in config). Its
  `connect` opens an iroh bi stream to one edge and returns that stream as the
  proxy connection — the stream *is* the tunneled TCP session. UDP relay is
  unsupported in v1 (returns a typed error).
- **Edges appear as ordinary proxies** in `proxies:`, so meow's existing
  `selector` / `url-test` / `fallback` groups, health checks, delay tests, proxy
  providers, REST API (`/proxies`, `/group/{name}/delay`) and dashboard work
  unchanged.
- **A new `residential-pool` group** handles what generic groups cannot:
  targeting filters and per-(credential, session) stickiness. This is the only
  genuinely new routing logic.
- Config for one edge:
  ```yaml
  proxies:
    - name: edge-la-01
      type: iroh
      endpoint-id: 7f3a...c1        # stable EndpointId
      token-ref: env/EDGE_LA_01     # never inline the secret
  proxy-groups:
    - name: residential-us
      type: residential-pool
      proxies: [edge-la-01, edge-ny-02]
      targeting: true
      sticky-ttl: 600
  ```
- Gateway still exposes the standard meow `external-controller`, so the
  management plane from `cluster-control-plane.md` can drive it. Default/full
  builds mount two read-only diagnostics on it (`minimal` excludes iroh):
  `GET /api/iroh/edges` (gateway id, admission mode, connected edges, reported
  egress IPs) and `GET /api/iroh/sticky` (live `residential-pool` bindings with
  remaining TTL). Both are snapshots from the gateway registry / live route
  table; they never refresh a sticky TTL or re-pick an edge.

Alternative if targeting/stickiness must not touch the kernel: a standalone
gateway service that depends on `meow-tunnel`/`meow-proxy` as libraries and owns
entry/auth/scheduling itself. More code, cleaner separation. Recommendation:
start with the meow-core path; extract later only if the group extension proves
constrained.

## 7. Edge agent design

A small dedicated binary on each desktop (not the full meow kernel — the edge
needs a dialer, not a rule engine):

1. Load/generate a SecretKey; persist it → stable EndpointId.
2. `Endpoint::bind(presets::N0)` with our relay config; `connect(gateway_id, ALPN)`.
3. Open the control stream, `HELLO`, keep `PING`/`STATS` running.
4. For each accepted data stream: acquire a per-connection admission permit
   (overflow → `REPLY_BUSY`), read OPEN → validate target against local ACL →
   resolve asynchronously → `TcpStream::connect` (with `TCP_NODELAY`) →
   bidirectional copy with tiered 4 KiB→32 KiB buffers and independent
   half-close propagation → release the permit on any exit path.
   OPEN read, DNS, connect and the post-half-close teardown linger are bounded
   by timeouts.
5. Reconnect with exponential backoff (1s→30s); reset after a stable period.

Local ACL is mandatory: refuse loopback, private ranges, link-local, cloud
metadata (169.254.169.254) and abuse ports (25/135/139/445/6379). This is the
SSRF boundary — a residential node must never be used to reach its own LAN.

## 8. Observability and metering

- Per-request trace_id end-to-end; counters: requests, bytes, open failures,
  retries, sticky hits/misses, circuit opens, auth bans.
- Per-edge: inflight, bytes, probe latency, direct/relay ratio, exit IP changes.
- REST snapshots: `/api/iroh/edges` exposes the live edge registry (gateway
  id, admission mode, egress IP, connection age, live `active_streams`);
  `/api/iroh/sticky` exposes each live pool's sticky bindings and remaining TTL.
  Both are read-only and inherit the controller's Bearer policy. Prometheus
  (`/api/iroh/metrics/prometheus`) additionally exports
  `meow_edge_active_streams{edge=…}` and `meow_edge_busy_replies_total{edge=…}`.
  The edge's local `edge-status.json` also reports `active_streams`,
  `max_streams` and `busy_rejects` for GUI and troubleshooting views.
- Alerts: edge offline, exit IP changed (residential IPs can rotate), duplicate
  exit spike, relay-fallback ratio high, sticky-binding failures.
- Metering by credential (bytes in/out) — the basis for quotas/billing if needed.

## 9. Delivery phases

| Phase | Scope | Exit criteria | Status |
|-------|-------|---------------|--------|
| 0 | Two endpoints, one ALPN, OPEN→dial→copy; one gateway + one edge on a LAN | curl through SOCKS5 gateway exits via the edge's IP | **Implemented** (`crates/meow-iroh`; `iroh` in meow-app `default`/`full`, not `minimal`). Offline proof in `crates/meow-iroh/tests/e2e_tunnel.rs`; run instructions in `crates/meow-iroh/README.md`. |
| 1 | Gateway entry + registry + `iroh` adapter + basic selector group | Clash connects; N edges selected by url-test; exit IP verified | **Implemented** (`crates/meow-iroh`): eager gateway bind at startup, admission allow-list, HELLO egress registry, disconnect cleanup, multi-edge e2e in `tests/e2e_pool.rs`. Standard selector/url-test groups are reused verbatim. |
| 2 | Targeting + sticky + fail-closed + ACL + self-hosted relay | Region targeting and sticky session work; relay tested under blocked UDP | **Implemented** (targeting/sticky/fail-closed): `residential-pool` group, username targeting, sliding-TTL sticky, fail-closed; e2e in `tests/e2e_pool_phase2.rs`. ACL shipped in Phase 0. Self-hosted relay + wss fallback still pending. |
| 3 | Auditing, metering, retry/circuit breaker, drift & exit-change alerts | Failure injection: edge loss, retry idempotency, no wrong-geo leak | **In progress** — retry + per-edge circuit breaker **Implemented** (`crates/meow-iroh/src/breaker.rs`, `pool.rs`; failure-injection e2e in `tests/e2e_pool_phase3.rs`, breaker state on `GET /api/iroh/sticky`). Auditing, metering, drift & exit-change alerts still pending. |

## 10. Security and authorization

- **Owner consent is a prerequisite.** Only enroll desktops the owner has
  explicitly authorized for this use. Enrolling third-party machines without
  consent (e.g. via bundled SDKs) is illegal in most jurisdictions and is out of
  scope for this design.
- Edge token = per-node, revocable; relay should be authenticated so unknown
  EndpointIds cannot consume capacity.
- Gateway protects credentials (argon2id), rate-limits auth failures, and
  enforces ACL + fail-closed so a bad rule cannot route traffic to an
  unintended geography.
- Respect ISP terms and target-site ToS; log the minimum needed for abuse
  handling and keep it append-only.

## 11. Key risks

- **iroh API churn** → pin version; isolate all iroh calls in one adapter module
  so an upgrade is localized.
- **Relay dependency / UDP blocking** → self-host authenticated relays; keep a
  wss fallback in phase 2/3.
- **Residential IP churn** → re-probe egress, alert on change, invalidate sticky
  bindings tied to the old IP.
- **Exit IP truthfulness** → edge-side probe + `duplicate_of`; never infer from
  the tunnel.
- **Sticky vs load balance** → sticky deliberately overrides least-inflight;
  document it, and provide a sticky blacklist for abusive sources/targets.
