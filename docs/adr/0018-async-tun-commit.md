# ADR-0018: Asynchronous TUN commit — unblocking CONFIG_MUTATION during listener bring-up

Status: proposed

## Context

The config-mutation path (`PUT/PATCH /configs`, warm lanes) awaits a TUN
listener restart inside `spawn_tun_from_raw`, holding the
`CONFIG_MUTATION` lane for the whole readiness wait (`TUN_RELOAD_STARTUP_TIMEOUT`:
30 s off-Windows, 300 s on Windows; issue #543). During that window every
other config-mutation API call queues behind the same lane — including
`POST /api/config/save`, which needs only the document write guard.

The startup path already proves the fix shape (#625): spawn the listener
as a detached task, await readiness outside any lane, then publish under
`CONFIG_MUTATION` with a committed-config re-validation
(`publish_tun_if_committed`) and tear stale generations down without
touching the slot. This ADR ports that shape to the reload path.

## Constraints (why it is not a one-line move)

1. **Commit atomicity (issue #974).** Every commit must land whole or not
   at all; a request cancelled mid-commit may not leave a half-published
   document. The lane is the serialisation primitive, so the TUN
   reconcile today runs inside `run_owned_mutation`.
2. **Failure rollback.** A failed (re)spawn rolls `tun.enable` back inside
   the committed document; tests lock this
   (`put_configs_tun_param_change_reconciles_running_listener`).
3. **One live lwIP core.** `PREVIOUS_CORE` gates a successor stack build
   on the predecessor's teardown, so `stop_tun` must precede the spawn.
4. **Binding continuity (issue #695).** The candidate's global-route
   binding must never lapse across `stop_tun` → spawn.
5. **DNS port handoff.** A spawning TUN whose hijack shape binds
   `127.0.0.1:53` may collide with a retiring standalone `dns.listen`
   socket; the retire must happen before the spawn.

## Decision

Split the TUN transition into three phases:

**Phase A (pre-lane, no lock).** Decide `tun_will_spawn` and the
`stop_tun`/DNS-retire decisions exactly as today, then perform
`stop_tun` and `spawn_tun_from_raw` **before** entering the mutation
lane, guarded by a new dedicated `TUN_TRANSITION` mutex that serialises
TUN lifecycle against sibling mutations. The spawned listener runs
detached; its readiness wait happens outside the lane.

**Phase B (lane-held commit).** The commit section installs the
document, routing and DNS exactly as today, but stores the TUN outcome
as a *pending* handle record instead of awaiting readiness. `enable`
rollback-on-failure becomes a background reconcile: if Phase A already
failed, roll `enable` back inside the lane as today; if Phase A spawned
but readiness is still pending, commit `enable: true` optimistically
and let Phase C correct it.

**Phase C (post-commit, lane-held re-check).** Once readiness resolves
(success or failure), a small task takes `CONFIG_MUTATION` briefly and
re-runs `publish_tun_if_committed`-style validation against the
committed document:

- ready + committed config still asks for this generation → install the
  handle (`install_tun_handle`), flush adopted binding;
- ready + committed config moved on (a sibling mutation restarted or
  disabled TUN meanwhile) → `teardown_tun_handle` without touching the
  slot;
- failed/timed-out → `teardown_tun_handle`, roll `enable` back in the
  committed document, logbook `tun_failed`.

Phase C's window is bounded (a few lane-critical milliseconds); the
wait itself no longer holds the lane at all.

## Contract changes (breaking for tests)

1. `PUT/PATCH /configs` with a TUN transition may return **before the
   listener is ready** when bring-up is slow; dashboards must poll
   `GET /listeners` / `GET /configs` for `enable` + `has_tun()`. A
   failed bring-up still rolls `enable` back — but **asynchronously**
   (within Phase C), so a request can answer 204 while the rollback
   lands moments later. Tests asserting `enable == false` immediately
   after the response must wait for the logbook event or poll with a
   timeout.
2. `POST /api/config/save` during Phase A no longer queues behind the
   bring-up wait; it still serialises with the commit itself through
   the lane.
3. A `tun.enable: false` commit racing a still-bringing-up
   predecessor now tears the predecessor down through Phase C's stale
   check rather than `stop_tun` in Phase A (Phase A runs before the lane,
   so the disable commit's own Phase A sees the old slot and stops it
  as today; only a commit that lands *during* Phase C relies on the
  stale check).

## Risks and mitigations

| Risk | Mitigation |
|------|------------|
| Two mutations race Phase A spawns | `TUN_TRANSITION` mutex serialises; second waits then re-checks `tun_will_spawn` against the live slot before spawning |
| Binding lapses across stop→spawn | binding is pre-installed per candidate (issue #695) and adopted by whichever listener spawns; Phase A holds it across its own stop→spawn |
| lwIP double core | `PREVIOUS_CORE` gate already fails closed; Phase C stale teardown awaits `core_done` |
| `enable` optimistic commit vs failed spawn | Phase C rolls back within the lane before any reader can observe stale state beyond a short window; logbook records both |
| Windows PowerShell DNS restore on rollback | Phase C teardown reuses `stop_tun`'s reap bound (10 s) as today |

## Tests

- Keep `put_configs_tun_param_change_reconciles_running_listener` but
  adapt: the restart still fires; assert via polling `has_tun()`/logbook
  instead of immediate `enable == false`.
- New: sibling mutation during Phase A must not deadlock (TUN bring-up
  blocked by a blackholed device probe, PUT save concurrently → save
  answers before bring-up timeout).
- New: Phase C stale teardown — commit disable while predecessor still
  bringing up; assert predecessor torn down and slot empty.
- New: optimistic commit then failure — spawn task dies post-ready;
  assert `enable` rolled back within Phase C window.

## Alternatives considered

- **Keep waiting in-lane, raise lane fairness** (token bucket for
  mutation calls): rejected — does not remove the blocked window, only
  thins it.
- **Per-resource locks instead of one lane**: rejected — issue #974's
  atomicity needs one serialisation point for the document write guard.
- **Queue mutation calls behind TUN with a short budget then fail the
  request**: rejected — turns a slow TUN into API 503s.
