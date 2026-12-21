# Spec: Cluster control plane for multiple meow instances

Status: Draft (design proposal, 2026-12-21)
Scope: an **external** control plane that manages many meow instances. No
changes to the meow kernel are required — `external-controller` is already a
complete enough actuator.

## 1. Background and principles

meow-rs is a proxy kernel. `docs/vision.md` puts GUI applications out of scope
and defines the built-in web dashboard (`/ui`) as the supported UI. That
dashboard is **single-instance**: it talks to one `external-controller`.

A fleet of meow instances needs a control plane: registration, config
distribution, bulk operations, aggregated monitoring, and audit. This spec
designs that control plane as a separate service so the kernel stays small.

Design principles:

1. **Kernel unchanged.** Reuse the existing REST API as the actuator. Every
   action the control plane takes maps to a real endpoint (see §6).
2. **Secrets stay at the edge.** An instance's API `secret` is never stored in
   the control plane in agent mode (§3.2).
3. **Config distribution is a rollout, not a PUT.** meow's `PUT /configs` is a
   cold reload: it cancels tracked TCP flows and publishes a new route table.
   Fleet-wide config changes must be staged, canaried, and reversible (§5).
4. **Degrade gracefully.** Partial failure is normal; each instance reports
   its own result.

## 2. Goals / non-goals

Goals:

- Register and health-check N instances, including NAT-ed / dynamic-IP ones.
- Keep a versioned, validated golden config per instance group, with diff,
  canary rollout, and one-click rollback.
- Fan out operational actions (group switch, mode, DNS flush, provider /
  subscription refresh) with per-instance results.
- Aggregate traffic, connection, node-health, and log data; detect drift.
- RBAC and an append-only audit log of every mutating action.

Non-goals:

- Replacing meow's routing engine or re-implementing rule/proxy parsing.
- A desktop/tray application — the control plane is a web service + UI.
- Connection-preserving (hot) config reload — that is M3 in the kernel roadmap.
- Managing the host OS of each instance (package install, TUN setup, etc.).

## 3. Architecture

```
Browser (admin UI)
    |  HTTPS
    v
Control plane service
  +------------------+------------------+-------------------+
  | instance registry| config center    | operation engine  |
  | heartbeat/health | template/version | fan-out / canary  |
  +------------------+------------------+-------------------+
  | aggregation store| RBAC / audit log |
  +------------------+------------------+
    |  mTLS / WebSocket (agent mode)  or  HTTPS (direct mode)
    v
[meow instance + optional agent] x N
```

### 3.1 Direct mode (pull)

The control plane calls each instance's `external-controller` directly. Zero
intrusion, but requires the controller to be reachable and the secret to be
hoisted into the control plane. Acceptable for a small, flat, trusted network.

### 3.2 Agent mode (push) — recommended

A small agent runs beside each meow process. It opens one mTLS long-lived
connection **outbound** to the control plane and multiplexes:

- `heartbeat` — version, config version/hash, mode, uptime, traffic totals.
- `command` — a forwarded REST call to localhost `external-controller`; the
  agent holds the secret locally and adds the `Authorization: Bearer` header.
- `metrics` — batched `/statistics` + `/connections` + `/logbook` samples.

Benefits: works behind NAT, no inbound port opened on instances, secrets never
leave the host. Cost: one extra process to deploy per instance. The agent can
be a tiny Rust binary reusing the existing `meow-cli` controller client.

Both modes share the same control-plane API; the transport is an implementation
detail selected per instance.

## 4. Instance registry and health

Instance record: `id`, `name`, `tags` (region/role), `transport` (direct/agent),
`endpoint`, `controller_version`, `config_version`, `state`, `last_seen`.

State machine: `unknown → online → degraded → offline`. `online` requires a
fresh heartbeat. `degraded` means heartbeat is fresh but a recent health probe
(node delay test or `/logbook` warning) failed. TTL expiry moves to `offline`.
Only `online` instances are eligible for bulk operations unless explicitly
overridden.

## 5. Config center and rollout (the core)

### 5.1 Golden config

- A **template** is a YAML document with typed variables (e.g. `{{uuid}}`,
  `{{listen_port}}`, `{{region}}`). Variables are resolved per instance from
  its tags/attributes, so nodes are not identical copies.
- Every save produces an immutable **version** keyed by content hash. Store the
  rendered YAML, not just the template, so a rollout is byte-reproducible.
- `GET /configs` and `GET /proxies` on the instance are polled periodically to
  detect **drift** (someone edited the file locally). Drift is reported, never
  silently overwritten.

### 5.2 Validation before distribution

1. Render template → YAML.
2. Validate with the same parser the kernel uses (`meow -t` semantics) in the
   control plane, or on the instance via a dry-run endpoint if available.
3. Reject if secret would change — `PUT /configs` explicitly refuses a changed
   `secret`, so the control plane must not include the secret in a distributed
   config; keep it as a per-instance bootstrap value.

### 5.3 Rollout workflow

```
edit → render+validate → canary (1 instance) → observe health → full fleet
                                                      |
                                                  fail → rollback
```

- Distribution uses `PUT /configs` with `{"payload": "<base64 YAML>"}`; then
  `POST /api/config/save` to persist it on the instance.
- Because `PUT /configs` is a **cold reload** (drops tracked TCP flows) and the
  kernel serializes mutations through `CONFIG_MUTATION`, the control plane must
  queue mutations **per instance** and space fleet-wide rollouts (respect a
  configurable maintenance window).
- Canary: pick one instance from the group, wait for a heartbeat carrying the
  new `config_version`, check node delay and `/logbook` for errors. Only then
  continue.
- Rollback: re-PUT the previous version's payload. Store the last-known-good
  version per instance so rollback is one click.

### 5.4 Config distribution matrix

| Operation | Kernel endpoint | Notes |
|-----------|-----------------|-------|
| Apply config | `PUT /configs` | base64 payload or path; `?force=true` skips semantic checks |
| Persist config | `POST /api/config/save` | writes in-memory raw config to file |
| Add/remove subscription | `POST/DELETE /api/subscriptions` | carries URL tokens — redact in audit |
| Refresh subscription | `POST /api/subscriptions/{name}/refresh` | network I/O, may take a minute |
| CRUD proxy group | `GET/POST /api/proxy-groups`, `PUT/DELETE .../{name}` | - |
| Select group node | `PUT /api/proxy-groups/{name}/select` | reverts on restart unless saved |
| Refresh provider | `PUT /providers/proxies/{name}` | - |
| Provider health check | `GET /providers/proxies/{name}/healthcheck` | - |

## 6. Bulk operations

An operation = `(action, target group, payload, concurrency, stop-on-error)`.
The engine fans out over selected instances, records a per-instance result
(`ok` / `error` + message), and never assumes atomicity across the fleet.

Supported actions: mode switch (`PATCH /configs`), group select, DNS flush
(`POST /cache/dns/flush`), fake-IP flush, provider refresh, subscription
refresh, connection close (`DELETE /connections`), config apply, log-level.

## 7. Aggregated monitoring

- Short-term: subscribe to each instance's `/traffic` SSE stream and
  `/statistics` snapshot; aggregate fleet totals and per-node carry.
- Long-term: batch samples into a time-series store (Prometheus/VictoriaMetrics
  or a simple TSDB). Note: the kernel's `/metrics` endpoint is gated on 64-bit
  atomics and returns 501 on such targets; do not depend on it as the sole
  source — use `/statistics` + `/traffic`.
- Health: `/connections` (active count), `/logbook` (notable events, survives
  restart), node delay via `/proxies/{name}/delay`.
- Alerting rules on: instance offline, drift detected, canary failure, node
  delay spike, subscription expiry (`/providers/proxies` usage/expiry).

## 8. Security

- **Auth**: control plane has its own RBAC (viewer / operator / admin). Every
  mutating action requires operator+ and is audited.
- **Secrets**: in direct mode, instance secrets are stored encrypted (KMS or
  sealed secret) and never returned by the API; audit logs redact them. In
  agent mode they never leave the instance.
- **Transport**: mTLS between agent and control plane; HTTPS for the UI and
  direct-mode calls. Reuse the kernel's constant-time Bearer comparison model.
- **Audit log**: append-only `(actor, action, target, timestamp, diff, result)`.
  Subscription URLs carry tokens — store only host + hash, never the full URL.

## 9. Data model

| Table | Key fields |
|-------|-----------|
| `instances` | id, name, tags, transport, endpoint, version, config_version, state, last_seen |
| `config_templates` | id, name, body, variables |
| `config_versions` | id, template_id, rendered_yaml, hash, created_by, created_at |
| `rollouts` | id, version_id, group, strategy, canary_result, status, started/finished |
| `instance_results` | rollout_id, instance_id, result, message |
| `audit_log` | actor, action, target, diff, result, timestamp |

## 10. Control-plane API (sketch)

```
GET    /api/v1/instances                 list + health
POST   /api/v1/instances                 register
GET    /api/v1/instances/{id}/status     live status snapshot
POST   /api/v1/templates                 save template
POST   /api/v1/templates/{id}/render     render for an instance
POST   /api/v1/rollouts                  start a rollout (canary → fleet)
GET    /api/v1/rollouts/{id}             progress + per-instance results
POST   /api/v1/rollouts/{id}/rollback    back to last-known-good
POST   /api/v1/operations                bulk action (mode/select/flush/...)
GET    /api/v1/metrics/fleet             aggregated traffic/health
GET    /api/v1/audit                     query audit log
```

## 11. Delivery phases

| Phase | Scope | Exit criteria |
|-------|-------|---------------|
| 0 | Direct mode MVP: registry, fleet status, bulk mode/select/flush, audit | N instances visible; one bulk operation with per-instance results |
| 1 | Config center: templates, versions, diff, canary rollout, rollback | Canary+rollback cycle works against real instances |
| 2 | Agent mode: mTLS agent, NAT traversal, edge-held secrets | Instance behind NAT registers and accepts commands |
| 3 | Drift detection, alerting, time-series retention, RBAC hardening | Drift and canary failure raise alerts; audit complete |

## 12. Risks and mitigations

- **Cold reload drops connections** → maintenance window, canary, off-peak
  scheduling; document that fleet apply is disruptive by design.
- **Config drift** → periodic read-back comparison; alert, never auto-overwrite.
- **Secret exposure in direct mode** → encrypted storage, redacted audit, prefer
  agent mode.
- **Version skew** → record kernel version per instance; gate rollouts that need
  a newer API than an instance supports.
- **Fan-out thundering herd** → bounded concurrency and per-instance mutation
  queues; the kernel already serializes config mutations internally.
