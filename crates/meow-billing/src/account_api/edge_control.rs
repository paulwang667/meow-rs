//! Owner-scoped control. Only changes of intent hit the durable store.
//! A device authenticates itself, never an arbitrary caller-specified edge.
use super::{account_actor, audit, bearer_token, require_account};
use crate::account::{EdgeHold, DEVICE_TOKEN_PREFIX};
use crate::api::{now_ms, ApiError, BillingApiState};
use crate::onboarding::hash_invite_code;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::HashMap, sync::Arc};

const ONLINE_MS: u64 = 35_000;
type Live = Arc<Mutex<HashMap<String, Report>>>;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Heartbeat {
    connected: bool,
    local_paused: bool,
    remote_paused: bool,
    uptime_secs: u64,
    bytes_relayed: u64,
    active_streams: u64,
}

struct Report {
    binding: EdgeHold,
    seen: u64,
    status: Heartbeat,
}

pub(super) fn router() -> Router<BillingApiState> {
    Router::new()
        .route("/api/v1/account/edge-heartbeat", post(heartbeat))
        .route("/api/v1/account/edge-control", get(list).post(set_hold))
        .layer(Extension(Live::default()))
}

async fn heartbeat(
    State(state): State<BillingApiState>,
    Extension(live): Extension<Live>,
    headers: HeaderMap,
    Json(status): Json<Heartbeat>,
) -> Result<Json<Value>, ApiError> {
    let (device, hold) = bearer_token(&headers)
        .filter(|t| t.starts_with(DEVICE_TOKEN_PREFIX))
        .and_then(|t| state.accounts.device_control(&hash_invite_code(t)))
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let edge = device
        .edge_id
        .as_deref()
        .and_then(|id| state.ownership.get(id))
        .filter(|e| e.active && e.owner_id == device.owner_id)
        .ok_or(ApiError(StatusCode::FORBIDDEN, "inactive_edge"))?;
    let paused = hold.is_some_and(|h| h.matches(&edge));
    let binding = EdgeHold {
        owner_id: edge.owner_id,
        edge_id: edge.edge_id.clone(),
        accepted_ts_ms: edge.accepted_ts_ms,
    };
    live.lock().insert(
        edge.edge_id.clone(),
        Report {
            binding,
            seen: now_ms(),
            status,
        },
    );
    Ok(Json(json!({"edge_id":edge.edge_id, "paused":paused})))
}

async fn list(
    State(state): State<BillingApiState>,
    Extension(live): Extension<Live>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, false)?;
    let holds = state.accounts.snapshot().edge_holds;
    let now = now_ms();
    let records = state.ownership.list();
    let mut reports = live.lock();
    reports.retain(|_, r| now.saturating_sub(r.seen) < 86_400_000);
    let edges: Vec<_> = records
        .into_iter()
        .filter(|e| e.owner_id == scope.owner_id && e.active)
        .map(|e| {
            let report = reports.get(&e.edge_id).filter(|r| r.binding.matches(&e));
            let online = report.is_some_and(|r| now.saturating_sub(r.seen) <= ONLINE_MS);
            let paused = holds.iter().any(|h| h.matches(&e));
            let pending = report.map_or(paused, |r| {
                r.status.remote_paused != paused || (paused && r.status.active_streams != 0)
            });
            json!({"edge_id":e.edge_id,"accepted_ts_ms":e.accepted_ts_ms,"online":online,
               "paused":paused,"pending":pending,"seen_ts_ms":report.map(|r|r.seen),
               "status":report.map(|r|&r.status)})
        })
        .collect();
    Ok(Json(json!({"edges":edges})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    edge_id: String,
    accepted_ts_ms: u64,
    paused: bool,
}

async fn set_hold(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Json(cmd): Json<Command>,
) -> Result<Json<Value>, ApiError> {
    // Outdated terms must not prevent a user stopping contribution.
    let scope = require_account(&headers, &state, !cmd.paused)?;
    let edge = state
        .ownership
        .get(&cmd.edge_id)
        .filter(|e| {
            e.active && e.owner_id == scope.owner_id && e.accepted_ts_ms == cmd.accepted_ts_ms
        })
        .ok_or(ApiError(StatusCode::NOT_FOUND, "edge_not_found"))?;
    state
        .accounts
        .update(&mut |s| {
            s.edge_holds
                .retain(|h| h.edge_id != edge.edge_id || h.owner_id != edge.owner_id);
            if cmd.paused {
                s.edge_holds.push(EdgeHold {
                    edge_id: edge.edge_id.clone(),
                    owner_id: edge.owner_id.clone(),
                    accepted_ts_ms: edge.accepted_ts_ms,
                });
            }
            Ok(())
        })
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "account_storage_error"))?;
    audit(
        &state,
        &account_actor(&scope),
        "billing.account.edge.control",
        &edge.edge_id,
        "ok",
        Some(json!({"paused":cmd.paused})),
    );
    Ok(Json(json!({"paused":cmd.paused})))
}
