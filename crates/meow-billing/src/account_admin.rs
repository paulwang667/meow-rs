//! Operator-facing administration of natural-person accounts and appeal
//! tickets, mounted inside `billing_router` so it shares the existing RBAC
//! middleware and append-only audit sink.
//!
//! Contact *digests* and token *digests* never leave this surface: only masked
//! contact hints and device metadata are exposed to `/console`.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{
    audit, now_ms, require, ApiError, BillingApiState, BillingRole, CurrentPrincipal,
};

const MAX_LIST_LIMIT: usize = 200;
const MAX_RESOLUTION_LEN: usize = 2000;

/// Routes merged into `billing_router` before its RBAC layer.
pub(crate) fn account_admin_routes() -> Router<BillingApiState> {
    Router::new()
        .route("/api/v1/billing/user-accounts", get(get_user_accounts))
        .route(
            "/api/v1/billing/user-accounts/{account_id}/devices/{device_id}",
            delete(delete_user_device),
        )
        .route("/api/v1/billing/appeals", get(get_appeals))
        .route(
            "/api/v1/billing/appeals/{ticket_id}/resolve",
            post(post_appeal_resolve),
        )
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    limit: Option<usize>,
    status: Option<String>,
    reason: Option<String>,
}

fn clamp_limit(limit: Option<usize>) -> usize {
    limit.unwrap_or(100).clamp(1, MAX_LIST_LIMIT)
}

/// `GET /api/v1/billing/user-accounts?limit=` — viewer lists natural-person
/// accounts with masked contact hints and device metadata only.
async fn get_user_accounts(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    let limit = clamp_limit(query.limit);
    let ts = now_ms();
    let snap = state.accounts.snapshot();
    let total = snap.accounts.len();
    let mut accounts: Vec<Value> = snap
        .accounts
        .iter()
        .map(|account| {
            let devices: Vec<Value> = snap
                .devices
                .iter()
                .filter(|d| d.account_id == account.account_id)
                .map(|d| {
                    json!({
                        "device_id": d.device_id,
                        "edge_id": d.edge_id,
                        "label": d.label,
                        "created_ts_ms": d.created_ts_ms,
                        "last_seen_ts_ms": d.last_seen_ts_ms,
                        "revoked_ts_ms": d.revoked_ts_ms,
                    })
                })
                .collect();
            json!({
                "account_id": account.account_id,
                "owner_id": account.owner_id,
                "subject_id": account.subject_id,
                "status": if account.is_active() { "active" } else { "closed" },
                "created_ts_ms": account.created_ts_ms,
                "closed_ts_ms": account.closed_ts_ms,
                "terms_version": account.terms_version,
                "terms_accepted_ts_ms": account.terms_accepted_ts_ms,
                "claimed": account.claimed_from_wallet_hash.is_some(),
                "contacts": account.contacts.iter().map(|c| json!({
                    "contact_id": c.contact_id,
                    "channel": c.channel,
                    "masked": c.masked,
                    "added_ts_ms": c.added_ts_ms,
                })).collect::<Vec<_>>(),
                "devices": devices,
                "active_sessions": snap.sessions.iter()
                    .filter(|s| s.account_id == account.account_id && s.is_active(ts))
                    .count(),
                "active_pairing_codes": snap.pairing_codes.iter()
                    .filter(|c| c.account_id == account.account_id
                        && c.used_ts_ms.is_none() && ts < c.expires_ts_ms)
                    .count(),
                "open_appeals": snap.appeals.iter()
                    .filter(|a| a.account_id == account.account_id && a.status == "open")
                    .count(),
            })
        })
        .collect();
    accounts.sort_by(|a, b| {
        let a_ts = a["created_ts_ms"].as_u64().unwrap_or(0);
        let b_ts = b["created_ts_ms"].as_u64().unwrap_or(0);
        b_ts.cmp(&a_ts)
    });
    accounts.truncate(limit);
    Ok(Json(
        json!({ "total": total, "limit": limit, "accounts": accounts }),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveAppealRequest {
    status: String,
    resolution: String,
}

/// `POST /api/v1/billing/appeals/{ticket_id}/resolve` — operator/admin closes
/// an appeal with a written resolution, recorded in the audit log.
async fn post_appeal_resolve(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(ticket_id): Path<String>,
    Json(body): Json<ResolveAppealRequest>,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Operator)?;
    if ticket_id.len() > 128 || ticket_id.chars().any(char::is_control) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_ticket_id"));
    }
    if body.status != "resolved" && body.status != "rejected" {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_appeal_status"));
    }
    let resolution = body.resolution.trim();
    if resolution.is_empty()
        || resolution.len() > MAX_RESOLUTION_LEN
        || resolution.chars().any(char::is_control)
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_resolution"));
    }
    let ts = now_ms();
    let status = body.status.clone();
    let resolution = resolution.to_owned();
    let mut found = false;
    state
        .accounts
        .update(&mut |snapshot| {
            let ticket = snapshot
                .appeals
                .iter_mut()
                .find(|a| a.ticket_id == ticket_id)
                .ok_or("appeal not found")?;
            if ticket.status != "open" {
                return Err("appeal already resolved".into());
            }
            ticket.status = status.clone();
            ticket.resolution = Some(resolution.clone());
            ticket.resolved_by = Some(actor.id.clone());
            ticket.resolved_ts_ms = Some(ts);
            found = true;
            Ok(())
        })
        .map_err(|_| ApiError(StatusCode::CONFLICT, "appeal_resolve_conflict"))?;
    if !found {
        return Err(ApiError(StatusCode::CONFLICT, "appeal_resolve_conflict"));
    }
    audit(
        &state,
        &actor.id,
        "billing.account.appeal.resolve",
        &ticket_id,
        "ok",
        Some(json!({ "status": status })),
    );
    Ok(Json(
        json!({ "ticket_id": ticket_id, "status": status, "resolved_ts_ms": ts }),
    ))
}

/// `DELETE /api/v1/billing/user-accounts/{account_id}/devices/{device_id}?reason=`
/// — admin revokes a single device credential without touching the ledger.
async fn delete_user_device(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path((account_id, device_id)): Path<(String, String)>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Admin)?;
    if account_id.len() > 128
        || device_id.len() > 128
        || account_id.chars().any(char::is_control)
        || device_id.chars().any(char::is_control)
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "invalid_account_or_device",
        ));
    }
    let reason = query.reason.unwrap_or_default();
    if reason.len() > 500 || reason.chars().any(char::is_control) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_reason"));
    }
    let ts = now_ms();
    let mut edge_id: Option<String> = None;
    state
        .accounts
        .update(&mut |snapshot| {
            let device = snapshot
                .devices
                .iter_mut()
                .find(|d| d.account_id == account_id && d.device_id == device_id)
                .ok_or("device not found")?;
            if device.revoked_ts_ms.is_none() {
                device.revoked_ts_ms = Some(ts);
            }
            edge_id = device.edge_id.clone();
            Ok(())
        })
        .map_err(|_| ApiError(StatusCode::NOT_FOUND, "device_not_found"))?;
    audit(
        &state,
        &actor.id,
        "billing.account.device.revoke",
        &device_id,
        "ok",
        Some(json!({ "account_id": account_id, "edge_id": edge_id })),
    );
    Ok(Json(json!({
        "account_id": account_id,
        "device_id": device_id,
        "revoked_ts_ms": ts,
    })))
}

/// `GET /api/v1/billing/appeals?status=open|resolved|rejected|all` — viewer
/// lists appeal tickets without any contact or token material.
async fn get_appeals(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    let limit = clamp_limit(query.limit);
    let status = query.status.unwrap_or_else(|| "all".into());
    let snap = state.accounts.snapshot();
    let mut appeals: Vec<Value> = snap
        .appeals
        .iter()
        .filter(|a| status == "all" || a.status == status)
        .map(|a| {
            let owner_id = snap
                .accounts
                .iter()
                .find(|account| account.account_id == a.account_id)
                .map(|account| account.owner_id.clone());
            json!({
                "ticket_id": a.ticket_id,
                "account_id": a.account_id,
                "owner_id": owner_id,
                "kind": a.kind,
                "detail": a.detail,
                "status": a.status,
                "created_ts_ms": a.created_ts_ms,
                "resolution": a.resolution,
                "resolved_by": a.resolved_by,
                "resolved_ts_ms": a.resolved_ts_ms,
            })
        })
        .collect();
    let total = appeals.len();
    appeals.sort_by(|a, b| {
        let a_ts = a["created_ts_ms"].as_u64().unwrap_or(0);
        let b_ts = b["created_ts_ms"].as_u64().unwrap_or(0);
        b_ts.cmp(&a_ts)
    });
    appeals.truncate(limit);
    Ok(Json(
        json!({ "total": total, "limit": limit, "appeals": appeals }),
    ))
}
