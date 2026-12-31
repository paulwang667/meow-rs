//! Account-scoped preferences. Nothing here grants a lease, issues a consumer
//! credential, changes a legacy dial template or writes to the ledger.
use super::{account_actor, audit, require_account};
use crate::account::{EdgeHold, EdgeProfile, RegionPreference};
use crate::api::{now_ms, ApiError, BillingApiState};
use crate::onboarding::{issue_scoped, validate_endpoint_id, InviteBootstrap, NewInvite};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
    Extension, Json, Router,
};
use meow_common::contribution::ContributionLimits;
use serde::Deserialize;
use serde_json::{json, Value};

pub(super) fn router() -> Router<BillingApiState> {
    Router::new()
        .route("/api/v1/account/region", post(region))
        .route("/api/v1/account/edge-profile", post(profile))
        .route("/api/v1/account/edge-group", post(group))
        .route("/api/v1/account/device-invite", post(invite))
}

pub(super) fn countries() -> impl Iterator<Item = &'static str> {
    include_str!("../../../../deploy/controller/geo-shadow/countries.txt").split_whitespace()
}

fn storage(_: String) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, "account_storage_error")
}

async fn region(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Json(choice): Json<Option<RegionPreference>>,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    if choice
        .as_ref()
        .is_some_and(|p| !countries().any(|c| c == p.country))
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_region"));
    }
    state
        .accounts
        .update(&mut |s| {
            if let Some(p) = &choice {
                s.region_preferences
                    .insert(scope.account_id.clone(), p.clone());
            } else {
                s.region_preferences.remove(&scope.account_id);
            }
            Ok(())
        })
        .map_err(storage)?;
    Ok(Json(
        json!({"preference":choice,"dispatch":false,"credit":false,"availability":"unknown"}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PersonalInvite {
    edge_id: String,
    #[serde(default)]
    platform: Option<String>,
}

async fn invite(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Json(req): Json<PersonalInvite>,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    let gateway_id = state
        .experience
        .self_invite_gateway_id
        .clone()
        .ok_or(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "invite_bootstrap_unavailable",
        ))?;
    if !validate_endpoint_id(&req.edge_id) || state.ownership.get(&req.edge_id).is_some() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "new_device_required"));
    }
    let now = now_ms();
    // Reuse the existing invitation limits, never create a referral or new owner.
    let snap = state.accounts.snapshot();
    let account = snap
        .find_account(&scope.account_id)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    if now.saturating_sub(account.created_ts_ms) < state.experience.self_invite_min_account_age_ms {
        return Err(ApiError(StatusCode::FORBIDDEN, "invite_account_too_new"));
    }
    let (today, total) = super::self_invite_usage(&snap, &scope.account_id, now);
    if today >= state.experience.self_invite_daily_limit
        || total >= state.experience.self_invite_total_limit
    {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "invite_limit_exceeded",
        ));
    }
    use crate::onboarding::InviteScope;
    let kind = match req.platform.as_deref() {
        None | Some("standard") => InviteScope::Personal,
        Some("android") => InviteScope::Android,
        _ => return Err(ApiError(StatusCode::BAD_REQUEST, "unknown_device_platform")),
    };
    let (code, inv) = issue_scoped(
        state.invites.as_ref(),
        NewInvite {
            owner_id: scope.owner_id.clone(),
            subject_id: scope.subject_id.clone(),
            credential_hash: None,
            account_id: None,
            edge_id: Some(req.edge_id),
            bootstrap: InviteBootstrap {
                gateway_id,
                relay_urls: vec![],
                tos_url: None,
                consent_text: None,
            },
            ttl_secs: Some(600),
            max_uses: Some(1),
            agreement_version: None,
        },
        &account_actor(&scope),
        now,
        kind,
    )
    .map_err(|_| ApiError(StatusCode::CONFLICT, "invite_issue_failed"))?;
    if let Err(err) = state.accounts.update(&mut |s| {
        let (today, total) = super::self_invite_usage(s, &scope.account_id, now);
        if today >= state.experience.self_invite_daily_limit
            || total >= state.experience.self_invite_total_limit
            || s.find_account(&scope.account_id).is_none()
        {
            return Err("unavailable".into());
        }
        if s.self_invite_issuances.len() >= crate::account_experience::MAX_SELF_INVITE_ISSUANCES {
            s.self_invite_issuances.remove(0);
        }
        s.self_invite_issuances.push(super::SelfInviteIssuance {
            id: crate::account_experience::generate_issuance_id(),
            account_id: scope.account_id.clone(),
            code_hash: inv.code_hash.clone(),
            ts_ms: now,
        });
        Ok(())
    }) {
        let _ = crate::onboarding::revoke_invite(
            state.invites.as_ref(),
            &inv.code_hash,
            "device_invite_failed",
            &account_actor(&scope),
            now,
        );
        return Err(storage(err));
    }
    audit(
        &state,
        &account_actor(&scope),
        "billing.account.device.invite",
        &inv.code_hash,
        "ok",
        None,
    );
    Ok(Json(
        json!({"invite_code":code,"expires_ts_ms":inv.expires_ts_ms}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    edge_id: String,
    accepted_ts_ms: u64,
    name: String,
    group: String,
    limits: ContributionLimits,
}

async fn profile(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Json(req): Json<Settings>,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    if !req.limits.valid()
        || [&req.name, &req.group].iter().any(|s| {
            s.trim() != s.as_str() || s.chars().count() > 32 || s.chars().any(char::is_control)
        })
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_edge_settings"));
    }
    let edge = state
        .ownership
        .get(&req.edge_id)
        .filter(|e| {
            e.active && e.owner_id == scope.owner_id && e.accepted_ts_ms == req.accepted_ts_ms
        })
        .ok_or(ApiError(StatusCode::NOT_FOUND, "edge_not_found"))?;
    let binding = EdgeHold {
        edge_id: req.edge_id,
        owner_id: scope.owner_id.clone(),
        accepted_ts_ms: req.accepted_ts_ms,
    };
    state
        .accounts
        .update(&mut |s| {
            if s.edge_profiles
                .iter()
                .any(|p| p.binding == binding && p.group_paused && p.group != req.group)
            {
                return Err("group_paused".into());
            }
            let group_paused = s.edge_profiles.iter().any(|p| {
                p.binding.owner_id == scope.owner_id
                    && p.group == req.group
                    && p.group_paused
                    && state
                        .ownership
                        .get(&p.binding.edge_id)
                        .is_some_and(|e| e.active && p.binding.matches(&e))
            });
            s.edge_profiles.retain(|p| {
                p.binding.edge_id != binding.edge_id || p.binding.owner_id != binding.owner_id
            });
            s.edge_profiles.push(EdgeProfile {
                binding: binding.clone(),
                name: req.name.clone(),
                group: req.group.clone(),
                group_paused,
                limits: req.limits,
            });
            Ok(())
        })
        .map_err(|e| {
            if e == "group_paused" {
                ApiError(StatusCode::CONFLICT, "group_paused")
            } else {
                storage(e)
            }
        })?;
    audit(
        &state,
        &account_actor(&scope),
        "billing.account.edge.settings",
        &edge.edge_id,
        "ok",
        None,
    );
    Ok(Json(json!({"saved":true})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Group {
    group: String,
    members: Vec<Member>,
    paused: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    edge_id: String,
    accepted_ts_ms: u64,
}

async fn group(
    pilot: Option<Extension<crate::geo::GeoPilot>>,
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Json(req): Json<Group>,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, !req.paused)?;
    if req.group.is_empty() || req.members.is_empty() || req.members.len() > 256 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_group"));
    }
    state
        .accounts
        .update(&mut |s| {
            let profiles: Vec<_> = s
                .edge_profiles
                .iter_mut()
                .filter(|p| {
                    p.binding.owner_id == scope.owner_id
                        && p.group == req.group
                        && state
                            .ownership
                            .get(&p.binding.edge_id)
                            .is_some_and(|e| e.active && p.binding.matches(&e))
                })
                .collect();
            if profiles.len() != req.members.len()
                || profiles.iter().any(|p| {
                    !req.members.iter().any(|m| {
                        m.edge_id == p.binding.edge_id
                            && m.accepted_ts_ms == p.binding.accepted_ts_ms
                    })
                })
            {
                return Err("changed".into());
            }
            for p in profiles {
                p.group_paused = req.paused;
            }
            Ok(())
        })
        .map_err(|e| {
            if e == "changed" {
                ApiError(StatusCode::CONFLICT, "group_changed")
            } else {
                storage(e)
            }
        })?;
    for m in &req.members {
        if let Some(p) = &pilot {
            p.invalidate(&m.edge_id);
        }
        audit(
            &state,
            &account_actor(&scope),
            "billing.account.edge.group",
            &m.edge_id,
            "ok",
            Some(json!({"paused":req.paused})),
        );
    }
    Ok(Json(json!({"updated":req.members.len()})))
}
