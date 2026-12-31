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

mod household;
mod resident;
mod shadow;

type Preview = Arc<Mutex<shadow::Book>>;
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

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsReport {
    applied: meow_common::contribution::ContributionLimits,
    daily_bytes: u64,
    monthly_bytes: u64,
    blocked: bool,
}

struct Report {
    limits: Option<LimitsReport>,
    binding: EdgeHold,
    seen: u64,
    status: Heartbeat,
}

pub(super) fn router() -> Router<BillingApiState> {
    Router::new()
        .route("/api/v1/account/geo-consent", post(geo_consent))
        .route("/api/v1/account/edge-heartbeat", post(heartbeat))
        .route("/api/v1/account/edge-control", get(list).post(set_hold))
        .route("/api/v1/account/household", post(household::change))
        .route("/api/v1/account/resident-heartbeat", post(resident::beat))
        .layer(Extension(resident::Residents::default()))
        .layer(Extension(Preview::default()))
        .layer(Extension(Live::default()))
}

async fn heartbeat(
    pilot: Option<Extension<crate::geo::GeoPilot>>,
    State(state): State<BillingApiState>,
    Extension(live): Extension<Live>,
    headers: HeaderMap,
    Json(status): Json<Heartbeat>,
) -> Result<Json<Value>, ApiError> {
    let (device, hold, profile, family) = bearer_token(&headers)
        .filter(|t| {
            t.starts_with(DEVICE_TOKEN_PREFIX)
                || t.starts_with(meow_common::android_binding::HEARTBEAT_PREFIX)
        })
        .and_then(|t| state.accounts.device_control(&hash_invite_code(t)))
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let edge = device
        .edge_id
        .as_deref()
        .and_then(|id| state.ownership.get(id))
        .filter(|e| e.active && e.owner_id == device.owner_id)
        .ok_or(ApiError(StatusCode::FORBIDDEN, "inactive_edge"))?;
    let profile = profile.filter(|p| p.binding.matches(&edge));
    let limits = profile.as_ref().map(|p| p.limits).unwrap_or_default();
    let applied = headers
        .get("x-meow-contribution")
        .and_then(|h| serde_json::from_slice::<LimitsReport>(h.as_bytes()).ok());
    let legacy = applied.is_none() && limits != Default::default();
    let paused = family.is_some_and(|h| h.matches(&edge))
        || hold.is_some_and(|h| h.matches(&edge))
        || profile.is_some_and(|p| p.group_paused)
        || legacy;
    let binding = EdgeHold {
        owner_id: edge.owner_id.clone(),
        edge_id: edge.edge_id.clone(),
        accepted_ts_ms: edge.accepted_ts_ms,
    };
    live.lock().insert(
        edge.edge_id.clone(),
        Report {
            limits: applied,
            binding,
            seen: now_ms(),
            status,
        },
    );
    let mut result = json!({"edge_id":edge.edge_id, "paused":paused});
    if !legacy && headers.contains_key("x-meow-contribution") {
        result["limits"] = json!(limits);
    }
    // Never let a slow or unreadable eligibility file prevent a pause response.
    // The device only gets presentation fields, not the owner's consent revision.
    if let Some(Extension(pilot)) = pilot {
        let display = tokio::task::spawn_blocking(move || {
            let view = pilot.view(&edge, paused, &state, &state.accounts.snapshot())?;
            let mut summary = json!({});
            for k in [
                "version",
                "country",
                "kind",
                "verified_at",
                "valid_until",
                "admission",
                "consented",
                "credit_enabled",
            ] {
                summary[k] = view.get(k)?.clone();
            }
            Some(summary)
        });
        if let Ok(Ok(Some(summary))) =
            tokio::time::timeout(std::time::Duration::from_millis(150), display).await
        {
            result["geo"] = summary;
        }
    }
    Ok(Json(result))
}

async fn list(
    Extension(residents): Extension<resident::Residents>,
    Extension(preview): Extension<Preview>,
    pilot: Option<Extension<crate::geo::GeoPilot>>,
    State(state): State<BillingApiState>,
    Extension(live): Extension<Live>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, false)?;
    let accounts = state.accounts.snapshot();
    let holds = &accounts.edge_holds;
    let now = now_ms();
    let records = state.ownership.list();
    let family = accounts
        .households
        .iter()
        .find(|h| h.members[0].owner_id == scope.owner_id)
        .cloned();
    let mut beats = [None; 2];
    let edges: Vec<_> = {
        let mut monitors = residents.lock();
        monitors.retain(|_, (_, ts, _)| now.saturating_sub(*ts) < 86400000);
        let mut reports = live.lock();
        reports.retain(|_, r| now.saturating_sub(r.seen) < 86_400_000);
        records
        .into_iter()
        .filter(|e| e.owner_id == scope.owner_id && e.active)
        .map(|e| {
            let report = reports.get(&e.edge_id).filter(|r| r.binding.matches(&e));
            let online = report.is_some_and(|r| now.saturating_sub(r.seen) <= ONLINE_MS);
            let manual=holds.iter().any(|h| h.matches(&e));
            let profile=accounts.edge_profiles.iter().find(|p|p.binding.matches(&e));
            let applied=report.and_then(|r|r.limits.as_ref());
            let legacy=report.is_some() && applied.is_none() && profile.is_some_and(|p|p.limits!=Default::default());
            let health=monitors.get(&e.edge_id).filter(|(b,_,_)|b.matches(&e));
            let fresh_health=health.filter(|(_,ts,_)|now.saturating_sub(*ts)<=ONLINE_MS);
            let family_hold=accounts.household_paused(&e);
            let paused = family_hold || manual || profile.is_some_and(|p|p.group_paused) || legacy;
            let pending = report.map_or(paused, |r| {
                r.status.remote_paused != paused || (paused && r.status.active_streams != 0)
            });
            if let Some(i)=family.as_ref().and_then(|h|h.members.iter().position(|b|b.matches(&e))){
                if !paused && !pending && online && health.is_none_or(|(_,_,data)|data.eligible() && fresh_health.is_some())
                    && applied.is_some_and(|a|!a.blocked && a.applied==profile.map(|p|p.limits).unwrap_or_default()){
                    beats[i]=report.filter(|r|r.status.connected && !r.status.local_paused).map(|r|r.seen);
                }
            }
            let item = json!({"household_paused":family_hold,
               "resident":health.map(|(_,ts,data)|json!({"health":data.health,"arch":data.arch,"seen_ts_ms":ts,"online":fresh_health.is_some()})),
               "edge_id":e.edge_id,"accepted_ts_ms":e.accepted_ts_ms,"online":online,
               "paused":paused,"pending":pending,"seen_ts_ms":report.map(|r|r.seen),
               "manual_paused":manual, "legacy_hold":legacy,"limits_status":applied,
               "profile":profile.map(|p|json!({"name":p.name,"group":p.group,"limits":p.limits,"group_paused":p.group_paused})),
               "status":report.map(|r|&r.status)});
            (e,paused,item)
        })
        .collect()
    };
    let household = if let Some(h) = family {
        let exit = if let Some(Extension(ref p)) = pilot {
            let p = p.clone();
            let api = state.clone();
            let members = h.members.clone();
            tokio::task::spawn_blocking(move || p.household_exit(&members, &api, now / 1000))
                .await
                .unwrap_or_default()
        } else {
            None
        };
        let mut book = preview.lock();
        let (reason, index, epoch) = book.observe(&h.id, exit.as_deref(), beats, now, h.paused);
        let can_return = book.can_return(&h.id, epoch, now);
        Some(
            json!({"id":h.id,"revision":h.revision,"can_return":can_return,"primary":h.members[0].edge_id,"standby":h.members[1].edge_id,
            "primary_ts":h.members[0].accepted_ts_ms,"standby_ts":h.members[1].accepted_ts_ms,
           "paused":h.paused,"holder":index.map(|i|&h.members[i].edge_id),"state":reason,"epoch":epoch,"dispatch":false,"credit":false}),
        )
    } else {
        None
    };
    let edges = if let Some(Extension(pilot)) = pilot {
        tokio::task::spawn_blocking(move || {
            edges
                .into_iter()
                .map(|(e, paused, mut item)| {
                    if let Some(v) = pilot.view(&e, paused, &state, &accounts) {
                        item["geo"] = v;
                    }
                    item
                })
                .collect::<Vec<_>>()
        })
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "geo_read_error"))?
    } else {
        edges.into_iter().map(|(_, _, item)| item).collect()
    };
    Ok(Json(json!({"edges":edges,"household":household})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    edge_id: String,
    accepted_ts_ms: u64,
    paused: bool,
}

async fn set_hold(
    pilot: Option<Extension<crate::geo::GeoPilot>>,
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
    if let Some(pilot) = pilot {
        pilot.invalidate(&edge.edge_id);
    }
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GeoConsent {
    edge_id: String,
    accepted_ts_ms: u64,
    version: String,
    revision: Option<String>,
    enabled: bool,
}

async fn geo_consent(
    State(state): State<BillingApiState>,
    pilot: Option<Extension<crate::geo::GeoPilot>>,
    headers: HeaderMap,
    Json(cmd): Json<GeoConsent>,
) -> Result<Json<Value>, ApiError> {
    let Extension(pilot) = pilot.ok_or(ApiError(StatusCode::NOT_FOUND, "geo_disabled"))?;
    let scope = require_account(&headers, &state, cmd.enabled)?;
    if cmd.enabled && cmd.version != meow_common::geo::POLICY {
        return Err(ApiError(StatusCode::CONFLICT, "geo_version"));
    }
    let e = state
        .ownership
        .get(&cmd.edge_id)
        .filter(|e| {
            e.active && e.owner_id == scope.owner_id && e.accepted_ts_ms == cmd.accepted_ts_ms
        })
        .ok_or(ApiError(StatusCode::NOT_FOUND, "edge_not_found"))?;
    let enabled = cmd.enabled;
    let binding = e.clone();
    tokio::task::spawn_blocking(move || {
        pilot.set_consent(&binding, enabled, cmd.revision.as_deref())
    })
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "geo_storage_error"))??;
    audit(
        &state,
        &account_actor(&scope),
        "billing.account.geo.consent",
        &e.edge_id,
        "ok",
        Some(json!({"enabled":enabled,"version":cmd.version,"accepted_ts_ms":e.accepted_ts_ms})),
    );
    Ok(Json(json!({"enabled":enabled})))
}
