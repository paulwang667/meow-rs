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

use crate::account_experience::{
    notify_active_accounts, push_notification, Announcement, MAX_ANNOUNCEMENTS,
    NOTIFICATION_ANNOUNCEMENT, NOTIFICATION_APPEAL_RESOLVED, NOTIFICATION_TERMS_UPDATED,
};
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
        .route(
            "/api/v1/billing/announcements",
            get(get_announcements).post(post_announcement),
        )
        .route(
            "/api/v1/billing/announcements/{version}/activate",
            post(post_activate_announcement),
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
    review: Option<axum::Extension<crate::geo_ops::Review>>,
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
    let mut result = json!({ "total": total, "limit": limit, "accounts": accounts });
    if review.is_some() {
        result["geo_review_enabled"] = json!(true);
    }
    Ok(Json(result))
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
            let recipient = ticket.account_id.clone();
            push_notification(
                snapshot,
                &recipient,
                NOTIFICATION_APPEAL_RESOLVED,
                if status == "resolved" {
                    "申诉已结案"
                } else {
                    "申诉已驳回"
                },
                &resolution,
                Some("/portal"),
                ts,
            );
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
            snapshot.revoke_device_sessions(&device_id, ts);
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

/// `GET /api/v1/billing/announcements` — viewer lists versioned publications.
async fn get_announcements(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    let ts = now_ms();
    let items: Vec<Value> = state
        .accounts
        .snapshot()
        .announcements
        .iter()
        .map(|a| {
            json!({
                "version": a.version,
                "kind": a.kind,
                "title": a.title,
                "summary": a.summary,
                "notice_ts_ms": a.notice_ts_ms,
                "effective_ts_ms": a.effective_ts_ms,
                "published_ts_ms": a.published_ts_ms,
                "published_by": a.published_by,
                "requires_reaccept": a.requires_reaccept,
                "active": a.active,
                "effective": a.effective_ts_ms <= ts,
            })
        })
        .collect();
    Ok(Json(
        json!({ "total": items.len(), "announcements": items }),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishAnnouncementRequest {
    version: String,
    /// `terms` | `points_rules` | `announcement`.
    kind: String,
    title: String,
    summary: String,
    /// Notice / transition period in milliseconds before the version takes effect.
    #[serde(default)]
    notice_period_ms: u64,
    #[serde(default)]
    requires_reaccept: bool,
}

fn validate_text(text: &str, max: usize) -> bool {
    !text.trim().is_empty() && text.len() <= max && !text.chars().any(char::is_control)
}

/// `POST /api/v1/billing/announcements` — admin publishes a versioned terms,
/// points-rules or notice update with a transition period. Announces it in the
/// user inbox immediately; terms/points-rules become binding at `effective_ts_ms`.
async fn post_announcement(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Json(body): Json<PublishAnnouncementRequest>,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Admin)?;
    if body.version.len() > 64
        || body.version.chars().any(char::is_control)
        || !["terms", "points_rules", "announcement"].contains(&body.kind.as_str())
        || !validate_text(&body.title, 200)
        || !validate_text(&body.summary, 2000)
        || body.notice_period_ms > 30 * 86_400_000
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_announcement"));
    }
    if body.kind != "terms" && body.requires_reaccept {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_announcement"));
    }
    let ts = now_ms();
    let effective_ts_ms = ts.saturating_add(body.notice_period_ms);
    let mut sent = 0usize;
    state
        .accounts
        .update(&mut |snap| {
            if snap.announcements.len() >= MAX_ANNOUNCEMENTS {
                return Err("announcement_limit_reached".into());
            }
            if snap.announcements.iter().any(|a| a.version == body.version) {
                return Err("announcement_version_exists".into());
            }
            snap.announcements.push(Announcement {
                version: body.version.clone(),
                kind: body.kind.clone(),
                title: body.title.clone(),
                summary: body.summary.clone(),
                notice_ts_ms: ts,
                effective_ts_ms,
                published_ts_ms: ts,
                published_by: actor.id.clone(),
                requires_reaccept: body.requires_reaccept,
                active: true,
            });
            sent = notify_active_accounts(
                snap,
                NOTIFICATION_ANNOUNCEMENT,
                &body.title,
                &body.summary,
                Some("/portal"),
                ts,
            );
            Ok(())
        })
        .map_err(|e| match e.as_str() {
            "announcement_version_exists" => {
                ApiError(StatusCode::CONFLICT, "announcement_version_exists")
            }
            _ => ApiError(StatusCode::CONFLICT, "announcement_limit_reached"),
        })?;
    audit(
        &state,
        &actor.id,
        "billing.announcement.publish",
        &body.version,
        "ok",
        Some(json!({ "kind": body.kind, "effective_ts_ms": effective_ts_ms, "notified": sent })),
    );
    Ok(Json(json!({
        "version": body.version,
        "effective_ts_ms": effective_ts_ms,
        "notified": sent,
    })))
}

/// `POST /api/v1/billing/announcements/{version}/activate` — admin activates
/// a pending publication early, notifying users that it is now binding.
async fn post_activate_announcement(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(version): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Admin)?;
    let ts = now_ms();
    let mut activated = false;
    state
        .accounts
        .update(&mut |snap| {
            let item = snap
                .announcements
                .iter_mut()
                .find(|a| a.version == version)
                .ok_or("announcement not found")?;
            if !item.active {
                return Err("announcement inactive".into());
            }
            item.effective_ts_ms = ts;
            let kind = if item.kind == "terms" {
                NOTIFICATION_TERMS_UPDATED
            } else {
                NOTIFICATION_ANNOUNCEMENT
            };
            let title = item.title.clone();
            let body = format!("{} 已生效，请查看变更内容。", item.version);
            notify_active_accounts(snap, kind, &title, &body, Some("/portal"), ts);
            activated = true;
            Ok(())
        })
        .map_err(|_| ApiError(StatusCode::NOT_FOUND, "announcement_not_found"))?;
    if !activated {
        return Err(ApiError(StatusCode::NOT_FOUND, "announcement_not_found"));
    }
    audit(
        &state,
        &actor.id,
        "billing.announcement.activate",
        &version,
        "ok",
        Some(json!({ "effective_ts_ms": ts })),
    );
    Ok(Json(json!({ "version": version, "effective_ts_ms": ts })))
}
