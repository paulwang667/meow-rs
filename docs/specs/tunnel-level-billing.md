# Tunnel-level consumer billing

Status: Implemented (2026-12-30)
Scope: `meow-common::billing`, `meow-tunnel::billing`, `meow-tunnel::tcp`

## 1. Problem

Consumer settlement previously lived only inside
`ResidentialPoolGroup::dial_tcp` (`meow-iroh/src/pool.rs`). Consumer
credentials dialed through any other outbound — `DIRECT`, a `VLESS`/Trojan/SS
client node, or a plain `Selector` member — forwarded traffic unmetered even
though inbound authentication had accepted the credential.

## 2. Design

The reserve/finalize lifecycle is sunk one layer down into the tunnel TCP
route (`meow-tunnel/src/tcp.rs`), which every TCP flow crosses after rule
matching:

1. `prepare_billing(&metadata, proxy)` runs before dialing:
   - no process-wide sink installed → unmetered (`Ok(None)`);
   - no `metadata.in_user` → unmetered;
   - `proxy` is `Reject` / `RejectDrop` → unmetered;
   - the selected adapter (walking `unwrap_proxy` through selection groups)
     is `residential-pool` → unmetered here, because the pool already
     reserves/settles internally (no double billing);
   - `in_user` is resolved against the controller-pushed consumer snapshot
     (`consumer_auth::resolve_credential_hash`). An active credential yields
     its authoritative `cred_<hex>` hash. A `cred_`-prefixed user that no
     longer resolves while consumer auth is enabled is refused with
     `RiskRejected` (revoked credential never downgrades to unmetered). Static
     users (e.g. VLESS `users: paul`) and anonymous flows stay unmetered;
   - the settlement edge id is resolved automatically from the controller's
     `GET /api/v1/billing/ingest/edges/authorized` feed (the deterministic
     `owner_id == "platform-datacenter"` edge already reviewed as eligible),
     or from an optional `MEOW_BILLING_EGRESS_EDGE_ID` override; without
     either, the reserve cannot be attributed and the flow is refused.
   - `sink.reserve(trace_id, credential_hash, DEFAULT_RESERVE_POINTS)` runs
     on the blocking pool (the remote sink performs a controller round trip).
     The returned `BillingReservation` releases the hold on drop, so every
     failed dial or cancelled task releases automatically.
2. On a successful dial the outbound connection is wrapped in
   `TunnelBillingConn`, which disarms the reservation and forwards all I/O and
   `ProxyConn` hooks. When the wrapper drops (relay ends), it reads the
   tunnel's `ConnCounters` and calls `sink.finalize(BillingEvent)` once with
   `credential_hash`, `edge_id`, `trace_id`, `start_ts_ms/end_ts_ms`, and
   `bytes_out/bytes_in`.

Authorization errors (`InsufficientPoints`, `Suspended`, `RiskRejected`)
always refuse the dial. Other reserve errors follow the sink's fail-closed
policy: refuse when `sink.fail_closed()` is true (default for remote sinks),
otherwise degrade to unmetered forwarding with a debug log.

`TunnelBillingConn` is only attached after a successful dial, so a failed
connection produces `release`, never a zero-byte `finalize`.

## 3. Settlement attribution (zero local config)

`meow-billing`'s ledger attributes provider credit from `BillingEvent.edge_id`
at `start_ts_ms`. Non-iroh outbounds have no edge of their own, so the gateway
reads the platform-owned egress edge from the existing authorized-edge sync:
`refresh_authorized_edges` selects the lowest `edge_id` with
`owner_id == "platform-datacenter"` and installs it via
`meow_common::billing::set_synced_egress_edge_id`. Operators manage this
purely from `/console` by binding the edge owner and passing compliance
review; no `MEOW_BILLING_EGRESS_EDGE_ID` environment variable is required.
An explicit 64-hex `MEOW_BILLING_EGRESS_EDGE_ID` override remains supported.

The gateway's minimal `MEOW_BILLING_*` configuration is therefore five
variables: `ENDPOINT`, `TOKEN_FILE`, `CA_CERT`, `SPOOL`, `FAIL_CLOSED=true`
(the last one also defaults `AUTH_FAIL_CLOSED`). All performance tuning uses
built-in defaults.

Client-facing `portal_endpoint` / `portal_port` (used by
`GET /api/v1/account/connection` and the generated Clash template with
`tls: true` + `sni`) are managed from `/console` via
`GET/PUT /api/v1/billing/consumption/portal` (admin only), persisted to
`portal.json` in the billing data directory. Runtime updates take effect
without editing `controller.json` or restarting the controller; a saved
`portal.json` overrides the static config on restart.

## 4. Shared sink registry

`set_billing_sink` / `billing_sink` moved from `meow-iroh::observability` to
`meow-common::billing`, with the old functions kept as re-exports. This lets
`meow-tunnel` read the same process-wide sink without a crate dependency cycle.
Startup wiring is unchanged: `meow-app` calls
`meow_iroh::install_remote_billing_from_env()` when `MEOW_BILLING_ENDPOINT` is
set.

## 5. Verification

`cargo test -p meow-tunnel --lib billing::tests` covers:

- `consumer_flow_reserves_and_settles_once`: DIRECT outbound reserves with the
  authoritative credential hash, settles one event with tunnel byte counters
  and the configured egress edge id, and never releases;
- `failed_dial_releases_reservation`: dropped pre-dial state releases the hold;
- `residential_pool_and_static_users_are_not_double_billed`: `residential-pool`
  (direct or wrapped in a `Selector`) and static/anonymous users are unmetered
  at the tunnel layer;
- `revoked_consumer_credential_is_refused_static_users_unmetered`: revoked
  `cred_` users are refused, targeting suffixes resolve, static users pass;
- `insufficient_points_refuses_before_dial`: authorization failures refuse
  without settling;
- `egress_edge_id_requires_64_hex_chars`: edge id validation;
- `console_synced_egress_edge_needs_no_local_env`: controller-synced egress
  edge authorizes settlement without a local environment variable;
- `meow-iroh::remote_billing::tests::select_platform_egress_edge_prefers_platform_owner_deterministically`;
- `meow-billing/tests/account_api.rs::console_manages_portal_endpoint_without_restart`:
  admin-only portal update, host validation, persistence and connection
  template reflection.
