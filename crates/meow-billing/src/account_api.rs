//! HTTP surface for the unified account system (Phase A of
//! `docs/specs/account-system-design.md`). Mounted without the operator RBAC
//! middleware: ordinary users never register or enter an OTP.
//!
//! `POST /api/v1/billing/join` establishes the account and issues a `dev-`
//! device credential. An already-authorized `dev-` / legacy `wlt-` / `acc-`
//! caller mints a short-lived single-use `pair-` code, which a new device or
//! browser exchanges at `POST /api/v1/account/pair` for an `acc-` access token
//! plus an `HttpOnly` refresh cookie. Contacts are optional notice/appeal
//! hints and are never a login factor. Operator RBAC tokens are rejected here
//! and on the `wallet/*` endpoints.

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

use crate::account::{
    generate_access_token, generate_account_id, generate_consumer_credential_hash,
    generate_pairing_code, generate_proxy_pass, generate_refresh_token, hash_contact, mask_contact,
    validate_consumer_credential_hash, validate_contact, AccountScope, AppealTicket,
    ConsumerCredential, Contact, PairingCode, RefreshSession, ACCESS_TOKEN_PREFIX,
    ACCESS_TOKEN_TTL_MS, CURRENT_PLATFORM_TERMS_VERSION, CURRENT_PRIVACY_VERSION,
    DEVICE_TOKEN_PREFIX, MAX_ACTIVE_PAIRING_CODES, PAIRING_CODE_PREFIX, PAIRING_CODE_TTL_MS,
    REFRESH_TOKEN_PREFIX, REFRESH_TOKEN_TTL_MS,
};
use crate::api::{now_ms, ApiError, BillingApiState, BillingAuditRecord};
use crate::ledger::{consumer_account, provider_account};
use crate::model::{BillingError, EntryKind, EntryState, LedgerEntry};
use crate::onboarding::{hash_invite_code, WALLET_TOKEN_PREFIX};
use crate::risk::utc_day;

const REFRESH_COOKIE: &str = "meow_rfr";
const MAX_CONTACTS: usize = 3;
const MAX_APPEALS: usize = 50;
const MAX_APPEAL_DETAIL: usize = 2000;

/// Public account router (no operator RBAC Bearer middleware).
pub fn account_router(state: BillingApiState) -> Router {
    Router::new()
        .route("/api/v1/account/terms", get(get_terms))
        .route("/api/v1/account/pair", post(post_pair))
        .route("/api/v1/account/pairing-codes", post(post_pairing_code))
        .route("/api/v1/account/refresh", post(post_refresh))
        .route("/api/v1/account/logout", post(post_logout))
        .route("/api/v1/account/me", get(get_me))
        .route("/api/v1/account/wallet", get(get_wallet))
        .route("/api/v1/account/transfers", post(post_transfer))
        .route(
            "/api/v1/account/credentials",
            get(get_credentials).post(post_credential),
        )
        .route(
            "/api/v1/account/credentials/{credential_hash}/rotate",
            post(post_rotate_credential),
        )
        .route(
            "/api/v1/account/credentials/{credential_hash}",
            delete(delete_credential),
        )
        .route("/api/v1/account/claim", post(post_claim))
        .route("/api/v1/account/terms/accept", post(post_accept_terms))
        .route(
            "/api/v1/account/contacts",
            get(get_contacts).post(post_contact),
        )
        .route(
            "/api/v1/account/contacts/{contact_id}",
            delete(delete_contact),
        )
        .route("/api/v1/account/devices", get(get_devices))
        .route("/api/v1/account/devices/{device_id}", delete(delete_device))
        .route("/api/v1/account/sessions", get(get_sessions))
        .route(
            "/api/v1/account/sessions/{session_id}",
            delete(delete_session),
        )
        .route(
            "/api/v1/account/appeals",
            get(get_appeals).post(post_appeal),
        )
        .route("/api/v1/account/close", post(post_close))
        .with_state(state)
}

fn audit(
    state: &BillingApiState,
    actor: &str,
    action: &str,
    target: &str,
    result: &str,
    diff: Option<Value>,
) {
    state.audit.append(BillingAuditRecord {
        actor: actor.to_owned(),
        action: action.to_owned(),
        target: target.to_owned(),
        result: result.to_owned(),
        diff,
    });
}

fn refresh_cookie(token: &str, max_age_secs: u64) -> Option<HeaderValue> {
    HeaderValue::from_str(&format!(
        "{REFRESH_COOKIE}={token}; Path=/api/v1/account; HttpOnly; Secure; SameSite=Strict; Max-Age={max_age_secs}"
    ))
    .ok()
}

fn with_refresh_cookie(resp: impl IntoResponse, token: &str, max_age_secs: u64) -> Response {
    let mut resp = resp.into_response();
    if let Some(value) = refresh_cookie(token, max_age_secs) {
        resp.headers_mut().insert(header::SET_COOKIE, value);
    }
    resp
}

fn refresh_token_from_headers(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let part = part.trim();
        if let Some(value) = part
            .strip_prefix(REFRESH_COOKIE)
            .and_then(|v| v.strip_prefix('='))
        {
            if !value.is_empty()
                && value.len() < 128
                && !value.chars().any(char::is_control)
                && value.starts_with(REFRESH_TOKEN_PREFIX)
            {
                return Some(value.to_owned());
            }
        }
    }
    None
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(str::trim)
}

/// Reject cross-origin cookie refresh/logout requests even if a browser
/// were to relax `SameSite=Strict`. Non-browser callers without `Origin`
/// (curl, integration tests) are unaffected.
fn same_origin(headers: &HeaderMap) -> bool {
    let Ok(origin) = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .ok_or(())
    else {
        return true;
    };
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(rest) = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    else {
        return false;
    };
    let origin_host = rest.split('/').next().unwrap_or("");
    origin_host.eq_ignore_ascii_case(host)
}

fn require_account(
    headers: &HeaderMap,
    state: &BillingApiState,
    require_terms: bool,
) -> Result<AccountScope, ApiError> {
    let raw = bearer_token(headers).ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    if !raw.starts_with(ACCESS_TOKEN_PREFIX) {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let scope = state
        .accounts
        .snapshot()
        .resolve_access(&hash_invite_code(raw), now_ms())
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    if require_terms {
        let snap = state.accounts.snapshot();
        if snap
            .find_account(&scope.account_id)
            .is_none_or(|acc| !acc.accepts_current_terms())
        {
            return Err(ApiError(StatusCode::FORBIDDEN, "terms_required"));
        }
    }
    Ok(scope)
}

fn account_actor(scope: &AccountScope) -> String {
    format!("account:{}", scope.account_id)
}

/// Identity resolved from an already-authorized credential that may mint a
/// pairing code. `dev-` and `acc-` already know their account; legacy `wlt-`
/// resolves it from `owner_id` on first use.
struct PairingIssuer {
    account_id: Option<String>,
    owner_id: String,
    subject_id: String,
    device_id: Option<String>,
}

fn pairing_issuer(headers: &HeaderMap, state: &BillingApiState) -> Option<PairingIssuer> {
    let raw = bearer_token(headers)?;
    let digest = hash_invite_code(raw);
    let ts = now_ms();
    if raw.starts_with(DEVICE_TOKEN_PREFIX) {
        return state
            .accounts
            .snapshot()
            .resolve_device(&digest)
            .map(|scope| PairingIssuer {
                account_id: Some(scope.account_id),
                owner_id: scope.owner_id,
                subject_id: scope.subject_id,
                device_id: Some(scope.device_id),
            });
    }
    if raw.starts_with(ACCESS_TOKEN_PREFIX) {
        return state
            .accounts
            .snapshot()
            .resolve_access(&digest, ts)
            .map(|scope| PairingIssuer {
                account_id: Some(scope.account_id),
                owner_id: scope.owner_id,
                subject_id: scope.subject_id,
                device_id: None,
            });
    }
    if raw.starts_with(WALLET_TOKEN_PREFIX) {
        return state
            .invites
            .wallet_scope(&digest)
            .map(|scope| PairingIssuer {
                account_id: None,
                owner_id: scope.owner_id,
                subject_id: scope.subject_id,
                device_id: None,
            });
    }
    None
}

#[derive(Serialize)]
struct TermsView {
    terms_version: &'static str,
    privacy_version: &'static str,
    terms_url: &'static str,
    privacy_url: &'static str,
}

async fn get_terms() -> Json<TermsView> {
    Json(TermsView {
        terms_version: CURRENT_PLATFORM_TERMS_VERSION,
        privacy_version: CURRENT_PRIVACY_VERSION,
        terms_url: "/terms.html",
        privacy_url: "/terms.html#privacy",
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairingCodeRequest {
    #[serde(default)]
    label: Option<String>,
}

/// `POST /api/v1/account/pairing-codes` — mint a short-lived, single-use
/// cross-device pairing code from an authorized `dev-`/`wlt-`/`acc-` token.
/// The plaintext code is returned once; only its SHA-256 digest is persisted.
async fn post_pairing_code(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Json(body): Json<PairingCodeRequest>,
) -> Result<Json<Value>, ApiError> {
    let issuer = pairing_issuer(&headers, &state)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let ts = now_ms();
    let code = generate_pairing_code();
    let code_hash = hash_invite_code(&code);
    let expires_ts_ms = ts.saturating_add(PAIRING_CODE_TTL_MS);
    let mut account_id_out: Option<String> = None;
    state
        .accounts
        .update(&mut |snapshot| {
            snapshot
                .pairing_codes
                .retain(|c| c.used_ts_ms.is_none() && ts < c.expires_ts_ms);
            let account_id = match &issuer.account_id {
                Some(id) => id.clone(),
                None => {
                    snapshot.ensure_account_for_owner(&issuer.owner_id, &issuer.subject_id, ts)?
                }
            };
            let account = snapshot
                .find_account(&account_id)
                .ok_or("account missing")?;
            if account.owner_id != issuer.owner_id || account.subject_id != issuer.subject_id {
                return Err("owner/subject mismatch".into());
            }
            let active = snapshot
                .pairing_codes
                .iter()
                .filter(|c| c.account_id == account_id)
                .count();
            if active >= MAX_ACTIVE_PAIRING_CODES {
                return Err("pairing code limit reached".into());
            }
            snapshot.pairing_codes.push(PairingCode {
                code_hash: code_hash.clone(),
                account_id: account_id.clone(),
                owner_id: issuer.owner_id.clone(),
                subject_id: issuer.subject_id.clone(),
                created_ts_ms: ts,
                expires_ts_ms,
                used_ts_ms: None,
                issued_by_device_id: issuer.device_id.clone(),
            });
            account_id_out = Some(account_id);
            Ok(())
        })
        .map_err(|_| ApiError(StatusCode::CONFLICT, "pairing_code_conflict"))?;
    let account_id =
        account_id_out.ok_or(ApiError(StatusCode::CONFLICT, "pairing_code_conflict"))?;
    audit(
        &state,
        &format!("account:{account_id}"),
        "billing.account.pairing_code.issue",
        &account_id,
        "ok",
        body.label.as_deref().map(|label| json!({ "label": label })),
    );
    Ok(Json(json!({
        "pairing_code": code,
        "expires_in_ms": PAIRING_CODE_TTL_MS,
        "expires_ts_ms": expires_ts_ms,
        "account_id": account_id,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairRequest {
    pairing_code: String,
}

#[derive(Serialize)]
struct PairResponse {
    access_token: String,
    token_type: &'static str,
    expires_in_ms: u64,
    account_id: String,
    owner_id: String,
    subject_id: String,
    must_accept_terms: bool,
    terms_version: &'static str,
}

/// `POST /api/v1/account/pair` — exchange a single-use `pair-` code for an
/// `acc-` session. No OTP, password, email or phone number is involved.
async fn post_pair(
    State(state): State<BillingApiState>,
    Json(body): Json<PairRequest>,
) -> Result<Response, ApiError> {
    let code = body.pairing_code.trim();
    if !code.starts_with(PAIRING_CODE_PREFIX) || code.len() > 128 {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "invalid_pairing_code"));
    }
    let ts = now_ms();
    let access_token = generate_access_token();
    let refresh_token = generate_refresh_token();
    let access_hash = hash_invite_code(&access_token);
    let refresh_hash = hash_invite_code(&refresh_token);
    let mut view: Option<PairResponse> = None;
    state
        .accounts
        .update(&mut |snapshot| {
            let idx = snapshot
                .pairing_codes
                .iter()
                .position(|c| c.code_hash == hash_invite_code(code) && c.is_usable(ts))
                .ok_or("invalid pairing code")?;
            let pairing = snapshot.pairing_codes[idx].clone();
            let account = snapshot
                .find_account(&pairing.account_id)
                .ok_or("account missing")?;
            let (account_id, owner_id, subject_id, must_accept_terms) = (
                account.account_id.clone(),
                account.owner_id.clone(),
                account.subject_id.clone(),
                !account.accepts_current_terms(),
            );
            snapshot.pairing_codes[idx].used_ts_ms = Some(ts);
            snapshot.sessions.push(RefreshSession {
                session_id: generate_account_id(),
                account_id: account_id.clone(),
                refresh_token_hash: refresh_hash.clone(),
                access_token_hash: access_hash.clone(),
                created_ts_ms: ts,
                access_expires_ts_ms: ts.saturating_add(ACCESS_TOKEN_TTL_MS),
                refresh_expires_ts_ms: ts.saturating_add(REFRESH_TOKEN_TTL_MS),
                revoked_ts_ms: None,
            });
            view = Some(PairResponse {
                access_token: access_token.clone(),
                token_type: "Bearer",
                expires_in_ms: ACCESS_TOKEN_TTL_MS,
                account_id,
                owner_id,
                subject_id,
                must_accept_terms,
                terms_version: CURRENT_PLATFORM_TERMS_VERSION,
            });
            Ok(())
        })
        .map_err(|_| ApiError(StatusCode::UNAUTHORIZED, "invalid_pairing_code"))?;
    let response = view.ok_or(ApiError(StatusCode::UNAUTHORIZED, "invalid_pairing_code"))?;
    audit(
        &state,
        &format!("account:{}", response.account_id),
        "billing.account.pair",
        &response.account_id,
        "ok",
        None,
    );
    Ok(with_refresh_cookie(
        Json(response),
        &refresh_token,
        REFRESH_TOKEN_TTL_MS / 1000,
    ))
}

async fn post_refresh(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if !same_origin(&headers) {
        return Err(ApiError(StatusCode::FORBIDDEN, "cross_origin_refresh"));
    }
    let token = refresh_token_from_headers(&headers)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let ts = now_ms();
    let session = state
        .accounts
        .snapshot()
        .resolve_refresh(&hash_invite_code(&token), ts)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let access_token = generate_access_token();
    let refresh_token = generate_refresh_token();
    let access_hash = hash_invite_code(&access_token);
    let refresh_hash = hash_invite_code(&refresh_token);
    let must_accept_terms = state
        .accounts
        .snapshot()
        .find_account(&session.account_id)
        .is_none_or(|acc| !acc.accepts_current_terms());
    state
        .accounts
        .update(&mut |snapshot| {
            let old = snapshot
                .sessions
                .iter_mut()
                .find(|s| s.session_id == session.session_id)
                .ok_or("session missing")?;
            old.revoked_ts_ms = Some(ts);
            snapshot.sessions.push(RefreshSession {
                session_id: generate_account_id(),
                account_id: session.account_id.clone(),
                refresh_token_hash: refresh_hash.clone(),
                access_token_hash: access_hash.clone(),
                created_ts_ms: ts,
                access_expires_ts_ms: ts.saturating_add(ACCESS_TOKEN_TTL_MS),
                refresh_expires_ts_ms: ts.saturating_add(REFRESH_TOKEN_TTL_MS),
                revoked_ts_ms: None,
            });
            Ok(())
        })
        .map_err(|_| ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    Ok(with_refresh_cookie(
        Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in_ms": ACCESS_TOKEN_TTL_MS,
            "must_accept_terms": must_accept_terms,
            "terms_version": CURRENT_PLATFORM_TERMS_VERSION,
        })),
        &refresh_token,
        REFRESH_TOKEN_TTL_MS / 1000,
    ))
}

async fn post_logout(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if !same_origin(&headers) {
        return Err(ApiError(StatusCode::FORBIDDEN, "cross_origin_refresh"));
    }
    if let Some(token) = refresh_token_from_headers(&headers) {
        let ts = now_ms();
        let _ = state.accounts.update(&mut |snapshot| {
            if let Some(session) = snapshot
                .sessions
                .iter_mut()
                .find(|s| s.refresh_token_hash == hash_invite_code(&token))
            {
                session.revoked_ts_ms = Some(ts);
            }
            Ok(())
        });
    }
    Ok(with_refresh_cookie(Json(json!({ "ok": true })), "", 0))
}

#[derive(Serialize)]
struct ContactView {
    contact_id: String,
    channel: String,
    masked: String,
    verified: bool,
    added_ts_ms: u64,
}

#[derive(Serialize)]
struct MeView {
    account_id: String,
    owner_id: String,
    subject_id: String,
    contacts: Vec<ContactView>,
    terms_version: Option<String>,
    terms_accepted_ts_ms: Option<u64>,
    must_accept_terms: bool,
    created_ts_ms: u64,
    claimed: bool,
}

fn contact_view(c: &Contact) -> ContactView {
    ContactView {
        contact_id: c.contact_id.clone(),
        channel: c.channel.clone(),
        masked: c.masked.clone(),
        verified: c.verified,
        added_ts_ms: c.added_ts_ms,
    }
}

async fn get_me(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
) -> Result<Json<MeView>, ApiError> {
    let scope = require_account(&headers, &state, false)?;
    let snap = state.accounts.snapshot();
    let account = snap
        .find_account(&scope.account_id)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    Ok(Json(MeView {
        account_id: account.account_id.clone(),
        owner_id: account.owner_id.clone(),
        subject_id: account.subject_id.clone(),
        contacts: account.contacts.iter().map(contact_view).collect(),
        terms_version: account.terms_version.clone(),
        terms_accepted_ts_ms: account.terms_accepted_ts_ms,
        must_accept_terms: !account.accepts_current_terms(),
        created_ts_ms: account.created_ts_ms,
        claimed: account.claimed_from_wallet_hash.is_some(),
    }))
}

#[derive(Serialize)]
struct UnifiedProviderView {
    owner_id: String,
    today_contributed: i64,
    total_earned: i64,
    balance: i64,
    hold: i64,
    pending: i64,
    available: i64,
    entry_count: usize,
}

#[derive(Serialize)]
struct UnifiedConsumerView {
    credential_hash: String,
    label: String,
    source: String,
    balance: i64,
    hold: i64,
    pending: i64,
    available: i64,
    entry_count: usize,
}

#[derive(Serialize)]
struct UnifiedEntryView {
    side: &'static str,
    account_id: String,
    seq: u64,
    ts_ms: u64,
    kind: EntryKind,
    amount: i64,
    state: EntryState,
    edge_id: String,
    billable_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mature_ts_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    counterparty: Option<String>,
}

fn transfer_counterparty(state: &BillingApiState, entry: &LedgerEntry) -> Option<String> {
    if entry.kind != EntryKind::Transfer {
        return None;
    }
    state
        .ledger
        .transfer_receipt(&entry.event_id)
        .map(|receipt| {
            if entry.amount < 0 {
                receipt.to
            } else {
                receipt.from
            }
        })
}

#[derive(Serialize)]
struct UnifiedWalletView {
    account_id: String,
    owner_id: String,
    subject_id: String,
    providers: Vec<UnifiedProviderView>,
    consumers: Vec<UnifiedConsumerView>,
    total_available: i64,
    total: usize,
    limit: usize,
    entries: Vec<UnifiedEntryView>,
}

#[derive(Debug, Deserialize)]
struct WalletQuery {
    limit: Option<usize>,
}

/// `GET /api/v1/account/wallet` — a single `subject_id`-scoped wallet view
/// aggregating contribution (`provider:<owner_id>`) and bound consumption
/// (`consumer:<credential_hash>`) ledgers. Never mutates the ledger or the
/// identity graph, and never exposes plaintext credentials or contact hints.
async fn get_wallet(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Query(q): Query<WalletQuery>,
) -> Result<Json<UnifiedWalletView>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    let snap = state.accounts.snapshot();
    let account = snap
        .find_account(&scope.account_id)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let mut owners = BTreeSet::new();
    owners.insert(account.owner_id.clone());
    let mut credentials: BTreeMap<String, (String, String)> = BTreeMap::new();
    for link in state.risk.list() {
        if link.subject_id != scope.subject_id {
            continue;
        }
        match link.kind.as_str() {
            "owner" => {
                owners.insert(link.value);
            }
            "credential" => {
                credentials
                    .entry(link.value)
                    .or_insert_with(|| ("已绑定凭证".to_owned(), "bound".to_owned()));
            }
            _ => {}
        }
    }
    for cred in snap
        .consumer_credentials
        .iter()
        .filter(|cred| cred.account_id == scope.account_id)
    {
        credentials.insert(
            cred.credential_hash.clone(),
            (cred.label.clone(), cred.source.clone()),
        );
    }

    let today = utc_day(now_ms());
    let mut providers = Vec::new();
    let mut consumers = Vec::new();
    let mut merged: Vec<UnifiedEntryView> = Vec::new();
    let mut total_available: i64 = 0;

    for owner in &owners {
        let id = format!("provider:{owner}");
        let snapshot = state.ledger.account(&id).map(|(_, snap)| snap);
        let entries = state.ledger.entries(&id, None, None);
        let mut view = UnifiedProviderView {
            owner_id: owner.clone(),
            today_contributed: 0,
            total_earned: 0,
            balance: 0,
            hold: 0,
            pending: 0,
            available: 0,
            entry_count: entries.len(),
        };
        if let Some(snapshot) = snapshot {
            view.balance = snapshot.balance;
            view.hold = snapshot.hold;
            view.pending = snapshot.pending;
            view.available = snapshot.available;
        }
        for entry in &entries {
            if entry.kind == EntryKind::Credit {
                view.total_earned = view.total_earned.saturating_add(entry.amount);
                if utc_day(entry.ts_ms) == today {
                    view.today_contributed = view.today_contributed.saturating_add(entry.amount);
                }
            }
            merged.push(UnifiedEntryView {
                side: "provider",
                account_id: id.clone(),
                seq: entry.seq,
                ts_ms: entry.ts_ms,
                kind: entry.kind,
                amount: entry.amount,
                state: entry.state,
                edge_id: entry.edge_id.clone(),
                billable_bytes: entry.billable_bytes,
                reason: entry.reason.clone(),
                mature_ts_ms: entry.mature_ts_ms,
                counterparty: transfer_counterparty(&state, entry),
            });
        }
        total_available = total_available.saturating_add(view.available);
        providers.push(view);
    }

    for (credential_hash, (label, source)) in &credentials {
        let id = format!("consumer:{credential_hash}");
        let snapshot = state.ledger.account(&id).map(|(_, snap)| snap);
        let entries = state.ledger.entries(&id, None, None);
        let mut view = UnifiedConsumerView {
            credential_hash: credential_hash.clone(),
            label: label.clone(),
            source: source.clone(),
            balance: 0,
            hold: 0,
            pending: 0,
            available: 0,
            entry_count: entries.len(),
        };
        if let Some(snapshot) = snapshot {
            view.balance = snapshot.balance;
            view.hold = snapshot.hold;
            view.pending = snapshot.pending;
            view.available = snapshot.available;
        }
        for entry in &entries {
            merged.push(UnifiedEntryView {
                side: "consumer",
                account_id: id.clone(),
                seq: entry.seq,
                ts_ms: entry.ts_ms,
                kind: entry.kind,
                amount: entry.amount,
                state: entry.state,
                edge_id: entry.edge_id.clone(),
                billable_bytes: entry.billable_bytes,
                reason: entry.reason.clone(),
                mature_ts_ms: entry.mature_ts_ms,
                counterparty: transfer_counterparty(&state, entry),
            });
        }
        total_available = total_available.saturating_add(view.available);
        consumers.push(view);
    }

    merged.sort_by(|a, b| b.ts_ms.cmp(&a.ts_ms).then_with(|| b.seq.cmp(&a.seq)));
    let total = merged.len();
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let entries = merged.into_iter().take(limit).collect();
    Ok(Json(UnifiedWalletView {
        account_id: account.account_id.clone(),
        owner_id: account.owner_id.clone(),
        subject_id: account.subject_id.clone(),
        providers,
        consumers,
        total_available,
        total,
        limit,
        entries,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferRequest {
    credential_hash: String,
    amount: i64,
    idempotency_key: String,
}

/// `POST /api/v1/account/transfers` — move spendable points from this
/// account's `provider:<owner>` into one of its `consumer:<cred>` accounts.
/// Only the same subject is allowed; no self-service reversal exists.
async fn post_transfer(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Json(body): Json<TransferRequest>,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    if !state.consumption_enabled {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "consumption_disabled",
        ));
    }
    validate_consumer_credential_hash(body.credential_hash.trim())
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_credential_hash"))?;
    if body.idempotency_key.is_empty()
        || body.idempotency_key.len() > 128
        || !body
            .idempotency_key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_idempotency_key"));
    }
    let snap = state.accounts.snapshot();
    let account = snap
        .find_account(&scope.account_id)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    if !snap.consumer_credentials.iter().any(|cred| {
        cred.account_id == scope.account_id
            && cred.credential_hash == body.credential_hash
            && !cred.disabled
    }) {
        return Err(ApiError(StatusCode::NOT_FOUND, "credential_not_found"));
    }
    let linked = state.risk.list().iter().any(|link| {
        link.kind == "credential"
            && link.value == body.credential_hash
            && link.subject_id == scope.subject_id
    });
    if !linked {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "credential_subject_conflict",
        ));
    }
    let from = provider_account(&account.owner_id);
    let to = consumer_account(&body.credential_hash);
    let event_id = format!("xfer:{}", body.idempotency_key);
    let fee = state.transfer_policy.fee_for(body.amount);
    let is_new = state.ledger.transfer_receipt(&event_id).is_none();
    let receipt = state
        .ledger
        .transfer(
            &from,
            &to,
            body.amount,
            fee,
            &event_id,
            now_ms(),
            state.transfer_policy,
        )
        .map_err(|err| match err {
            BillingError::TransferLimitExceeded(_) => {
                ApiError(StatusCode::TOO_MANY_REQUESTS, "transfer_limit_exceeded")
            }
            BillingError::InsufficientPoints => {
                ApiError(StatusCode::CONFLICT, "insufficient_points")
            }
            BillingError::Suspended(_) => ApiError(StatusCode::CONFLICT, "account_suspended"),
            BillingError::InvalidAmount(_) => ApiError(StatusCode::BAD_REQUEST, "invalid_amount"),
            _ => ApiError(StatusCode::INTERNAL_SERVER_ERROR, "transfer_failed"),
        })?;
    if receipt.from != from || receipt.to != to {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "duplicate_transfer_conflict",
        ));
    }
    if is_new {
        audit(
            &state,
            &account_actor(&scope),
            "billing.account.transfer",
            &event_id,
            "ok",
            Some(json!({
                "from": from,
                "to": to,
                "amount": receipt.amount,
                "fee": receipt.fee,
            })),
        );
    }
    let provider_available = state
        .ledger
        .account(&from)
        .map_or(0, |(_, snap)| snap.available);
    let consumer_available = state
        .ledger
        .account(&to)
        .map_or(0, |(_, snap)| snap.available);
    Ok(Json(json!({
        "transfer_id": receipt.transfer_id,
        "from": receipt.from,
        "to": receipt.to,
        "amount": receipt.amount,
        "fee": receipt.fee,
        "provider_available": provider_available,
        "consumer_available": consumer_available,
    })))
}

#[derive(Serialize)]
struct ConsumerCredentialView {
    credential_hash: String,
    label: String,
    source: String,
    created_ts_ms: u64,
    subject_linked: bool,
    disabled: bool,
    can_dial: bool,
}

async fn get_credentials(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    let links = state.risk.list();
    let credentials: Vec<ConsumerCredentialView> = state
        .accounts
        .snapshot()
        .consumer_credentials
        .iter()
        .filter(|cred| cred.account_id == scope.account_id)
        .map(|cred| ConsumerCredentialView {
            credential_hash: cred.credential_hash.clone(),
            label: cred.label.clone(),
            source: cred.source.clone(),
            created_ts_ms: cred.created_ts_ms,
            subject_linked: links.iter().any(|link| {
                link.kind == "credential"
                    && link.value == cred.credential_hash
                    && link.subject_id == scope.subject_id
            }),
            disabled: cred.disabled,
            can_dial: cred.is_active(),
        })
        .collect();
    Ok(Json(json!({ "credentials": credentials })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialRequest {
    #[serde(default)]
    credential_hash: Option<String>,
    #[serde(default)]
    label: Option<String>,
}

/// `POST /api/v1/account/credentials` — self-issue a fresh irreversible
/// `cred_<hex>` identifier or bind an existing one to this account's
/// `subject_id`. Linking the identity graph is what makes the provider and
/// consumer sides share a subject, so `same_subject` blocks self-trades.
/// A credential already owned by another subject is rejected fail-closed.
async fn post_credential(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Json(body): Json<CredentialRequest>,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    let label = match body.label.as_deref().map(str::trim) {
        Some(label) if !label.is_empty() => {
            if label.len() > 64 || label.chars().any(char::is_control) {
                return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_label"));
            }
            label.to_owned()
        }
        _ => "默认消费凭证".to_owned(),
    };
    let (credential_hash, source) = match body.credential_hash.as_deref().map(str::trim) {
        Some(hash) => {
            validate_consumer_credential_hash(hash)
                .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_credential_hash"))?;
            (hash.to_owned(), "bound")
        }
        None => (generate_consumer_credential_hash(), "self_issued"),
    };
    let links = state.risk.list();
    if let Some(existing) = links
        .iter()
        .find(|link| link.kind == "credential" && link.value == credential_hash)
    {
        if existing.subject_id != scope.subject_id {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "credential_subject_conflict",
            ));
        }
    }
    let newly_linked = !links.iter().any(|link| {
        link.kind == "credential"
            && link.value == credential_hash
            && link.subject_id == scope.subject_id
    });
    let snap = state.accounts.snapshot();
    if snap
        .find_by_consumer_credential(&credential_hash)
        .is_some_and(|other| other.account_id != scope.account_id)
    {
        return Err(ApiError(StatusCode::CONFLICT, "credential_conflict"));
    }
    let already_bound = snap
        .consumer_credentials
        .iter()
        .any(|cred| cred.account_id == scope.account_id && cred.credential_hash == credential_hash);
    if !already_bound
        && snap
            .consumer_credentials
            .iter()
            .filter(|cred| cred.account_id == scope.account_id)
            .count()
            >= state.max_consumer_credentials
    {
        return Err(ApiError(StatusCode::CONFLICT, "credential_limit_reached"));
    }

    let ts = now_ms();
    if newly_linked {
        if let Err(err) = state.risk.link(
            &scope.subject_id,
            "credential",
            &credential_hash,
            &account_actor(&scope),
            ts,
        ) {
            return Err(match err {
                crate::api::RiskControlError::Conflict => {
                    ApiError(StatusCode::CONFLICT, "credential_subject_conflict")
                }
                crate::api::RiskControlError::Invalid(_) => {
                    ApiError(StatusCode::BAD_REQUEST, "invalid_credential_hash")
                }
                _ => ApiError(StatusCode::CONFLICT, "credential_bind_failed"),
            });
        }
    }
    let mut proxy_pass: Option<String> = None;
    let updated = state.accounts.update(&mut |snapshot| {
        if let Some(cred) = snapshot.consumer_credentials.iter_mut().find(|cred| {
            cred.account_id == scope.account_id && cred.credential_hash == credential_hash
        }) {
            if (cred.disabled || cred.inbound_digest.is_none()) && source == "self_issued" {
                let pass = generate_proxy_pass();
                cred.set_proxy_pass(&state.account_secret, &pass);
                proxy_pass = Some(pass);
            }
            cred.label = label.clone();
            return Ok(());
        }
        let mut cred = ConsumerCredential {
            account_id: scope.account_id.clone(),
            credential_hash: credential_hash.clone(),
            label: label.clone(),
            source: source.to_owned(),
            created_ts_ms: ts,
            proxy_pass_digest: None,
            inbound_digest: None,
            disabled: false,
            disabled_ts_ms: None,
        };
        if source == "self_issued" {
            let pass = generate_proxy_pass();
            cred.set_proxy_pass(&state.account_secret, &pass);
            proxy_pass = Some(pass);
        }
        snapshot.consumer_credentials.push(cred);
        Ok(())
    });
    if updated.is_err() {
        if newly_linked {
            let _ = state
                .risk
                .unlink(&scope.subject_id, "credential", &credential_hash);
        }
        return Err(ApiError(StatusCode::CONFLICT, "credential_conflict"));
    }
    audit(
        &state,
        &account_actor(&scope),
        if source == "self_issued" {
            "billing.account.credential.issue"
        } else {
            "billing.account.credential.bind"
        },
        &scope.account_id,
        "ok",
        Some(json!({
            "credential_hash": credential_hash,
            "source": source,
            "label": label,
        })),
    );
    let mut response = json!({
        "credential_hash": credential_hash,
        "label": label,
        "source": source,
        "subject_id": scope.subject_id,
    });
    if let Some(pass) = proxy_pass {
        response["proxy_user"] = json!(credential_hash);
        response["proxy_pass"] = json!(pass);
    }
    Ok(Json(response))
}

/// `POST /api/v1/account/credentials/{credential_hash}/rotate` — replace the
/// proxy password of a self-issued credential. The old password stops working
/// as soon as the account store persists and the authorization set is pushed;
/// the new plaintext is returned once and never stored.
async fn post_rotate_credential(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Path(credential_hash): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    validate_consumer_credential_hash(credential_hash.trim())
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_credential_hash"))?;
    let pass = generate_proxy_pass();
    state
        .accounts
        .update(&mut |snapshot| {
            let cred = snapshot
                .consumer_credentials
                .iter_mut()
                .find(|cred| {
                    cred.account_id == scope.account_id
                        && cred.credential_hash == credential_hash
                        && cred.source == "self_issued"
                })
                .ok_or("credential_not_found")?;
            cred.set_proxy_pass(&state.account_secret, &pass);
            Ok(())
        })
        .map_err(|_| ApiError(StatusCode::NOT_FOUND, "credential_not_found"))?;
    audit(
        &state,
        &account_actor(&scope),
        "billing.account.credential.rotate",
        &credential_hash,
        "ok",
        None,
    );
    Ok(Json(json!({
        "credential_hash": credential_hash,
        "proxy_user": credential_hash,
        "proxy_pass": pass,
    })))
}

/// `DELETE /api/v1/account/credentials/{credential_hash}` — revoke a consumer
/// credential. Ledger history and balances are retained; the authorization
/// set is pushed immediately so in-process gateways reject the next dial.
async fn delete_credential(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Path(credential_hash): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    validate_consumer_credential_hash(credential_hash.trim())
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_credential_hash"))?;
    let ts = now_ms();
    state
        .accounts
        .update(&mut |snapshot| {
            let cred = snapshot
                .consumer_credentials
                .iter_mut()
                .find(|cred| {
                    cred.account_id == scope.account_id && cred.credential_hash == credential_hash
                })
                .ok_or("credential_not_found")?;
            cred.revoke(ts);
            Ok(())
        })
        .map_err(|_| ApiError(StatusCode::NOT_FOUND, "credential_not_found"))?;
    audit(
        &state,
        &account_actor(&scope),
        "billing.account.credential.revoke",
        &credential_hash,
        "ok",
        None,
    );
    Ok(Json(json!({ "ok": true })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimRequest {
    wallet_token: String,
}

/// Bind legacy wallet history to an account that already owns the same
/// `owner_id`. Never rewrites ledger or identity graph data, and fails closed
/// when the token belongs to a different owner.
async fn post_claim(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Json(body): Json<ClaimRequest>,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    if !body.wallet_token.starts_with(WALLET_TOKEN_PREFIX) {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "invalid_wallet_token"));
    }
    let wallet_hash = hash_invite_code(&body.wallet_token);
    let legacy = state
        .invites
        .wallet_scope(&wallet_hash)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "invalid_wallet_token"))?;
    let result = state.accounts.update(&mut |snapshot| {
        snapshot.claim_owner(
            &scope.account_id,
            &legacy.owner_id,
            &legacy.subject_id,
            &wallet_hash,
        )
    });
    match result {
        Ok(()) => {
            audit(
                &state,
                &account_actor(&scope),
                "billing.account.claim",
                &legacy.owner_id,
                "ok",
                Some(json!({ "account_id": scope.account_id })),
            );
            Ok(Json(json!({
                "owner_id": legacy.owner_id,
                "subject_id": legacy.subject_id,
            })))
        }
        Err(_) => {
            audit(
                &state,
                &account_actor(&scope),
                "billing.account.claim",
                &legacy.owner_id,
                "conflict",
                None,
            );
            Err(ApiError(StatusCode::CONFLICT, "owner_claim_conflict"))
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptTermsRequest {
    terms_version: String,
}

async fn post_accept_terms(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Json(body): Json<AcceptTermsRequest>,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, false)?;
    if body.terms_version != CURRENT_PLATFORM_TERMS_VERSION {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "unsupported_terms_version",
        ));
    }
    let ts = now_ms();
    state
        .accounts
        .update(&mut |snapshot| {
            let acc = snapshot
                .accounts
                .iter_mut()
                .find(|a| a.account_id == scope.account_id && a.is_active())
                .ok_or("account missing")?;
            acc.terms_version = Some(body.terms_version.clone());
            acc.terms_accepted_ts_ms = Some(ts);
            Ok(())
        })
        .map_err(|_| ApiError(StatusCode::NOT_FOUND, "account_not_found"))?;
    audit(
        &state,
        &account_actor(&scope),
        "billing.account.terms.accept",
        &scope.account_id,
        "ok",
        Some(json!({ "terms_version": body.terms_version })),
    );
    Ok(Json(json!({ "terms_version": body.terms_version })))
}

async fn get_contacts(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    let snap = state.accounts.snapshot();
    let account = snap
        .find_account(&scope.account_id)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    Ok(Json(
        json!({ "contacts": account.contacts.iter().map(contact_view).collect::<Vec<_>>() }),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContactHintRequest {
    channel: String,
    contact: String,
}

/// Store an optional, unverified contact hint for notices and manual appeals.
/// The same contact maps to at most one account; two existing accounts are
/// never merged. No code is sent and the contact is never a login factor.
async fn post_contact(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Json(body): Json<ContactHintRequest>,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    let canonical = validate_contact(&body.channel, &body.contact)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_contact"))?;
    let hash = hash_contact(&state.account_secret, &body.channel, &canonical);
    let duplicate = state
        .accounts
        .snapshot()
        .find_by_contact(&hash)
        .is_some_and(|other| other.account_id != scope.account_id);
    if duplicate {
        return Err(ApiError(StatusCode::CONFLICT, "contact_conflict"));
    }
    let ts = now_ms();
    let mut view: Option<ContactView> = None;
    state
        .accounts
        .update(&mut |snapshot| {
            if snapshot
                .find_by_contact(&hash)
                .is_some_and(|other| other.account_id != scope.account_id)
            {
                return Err("contact belongs to another account".into());
            }
            let acc = snapshot
                .accounts
                .iter_mut()
                .find(|a| a.account_id == scope.account_id && a.is_active())
                .ok_or("account missing")?;
            if !acc.contacts.iter().any(|c| c.contact_hash == hash) {
                if acc.contacts.len() >= MAX_CONTACTS {
                    return Err("contact limit reached".into());
                }
                acc.contacts.push(Contact {
                    contact_id: generate_account_id(),
                    channel: body.channel.clone(),
                    contact_hash: hash.clone(),
                    masked: mask_contact(&body.channel, &canonical),
                    verified: false,
                    added_ts_ms: ts,
                });
            }
            view = acc
                .contacts
                .iter()
                .find(|c| c.contact_hash == hash)
                .map(contact_view);
            Ok(())
        })
        .map_err(|_| ApiError(StatusCode::CONFLICT, "contact_conflict"))?;
    Ok(Json(json!({ "contact": view })))
}

async fn delete_contact(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Path(contact_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    state
        .accounts
        .update(&mut |snapshot| {
            let acc = snapshot
                .accounts
                .iter_mut()
                .find(|a| a.account_id == scope.account_id && a.is_active())
                .ok_or("account missing")?;
            let before = acc.contacts.len();
            acc.contacts.retain(|c| c.contact_id != contact_id);
            if acc.contacts.len() == before {
                return Err("contact not found".into());
            }
            Ok(())
        })
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "contact_delete_rejected"))?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Serialize)]
struct DeviceView {
    device_id: String,
    label: String,
    edge_id: Option<String>,
    created_ts_ms: u64,
    last_seen_ts_ms: u64,
    revoked: bool,
}

async fn get_devices(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    let snap = state.accounts.snapshot();
    let devices: Vec<DeviceView> = snap
        .devices
        .iter()
        .filter(|d| d.account_id == scope.account_id)
        .map(|d| DeviceView {
            device_id: d.device_id.clone(),
            label: d.label.clone(),
            edge_id: d.edge_id.clone(),
            created_ts_ms: d.created_ts_ms,
            last_seen_ts_ms: d.last_seen_ts_ms,
            revoked: d.revoked_ts_ms.is_some(),
        })
        .collect();
    Ok(Json(json!({ "devices": devices })))
}

async fn delete_device(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    let ts = now_ms();
    state
        .accounts
        .update(&mut |snapshot| {
            let device = snapshot
                .devices
                .iter_mut()
                .find(|d| d.device_id == device_id && d.account_id == scope.account_id)
                .ok_or("device not found")?;
            if device.revoked_ts_ms.is_some() {
                return Err("device already revoked".into());
            }
            device.revoked_ts_ms = Some(ts);
            Ok(())
        })
        .map_err(|_| ApiError(StatusCode::NOT_FOUND, "device_not_found"))?;
    audit(
        &state,
        &account_actor(&scope),
        "billing.account.device.revoke",
        &device_id,
        "ok",
        None,
    );
    Ok(Json(json!({ "ok": true })))
}

#[derive(Serialize)]
struct SessionView {
    session_id: String,
    created_ts_ms: u64,
    access_expires_ts_ms: u64,
    refresh_expires_ts_ms: u64,
    revoked: bool,
    current: bool,
}

/// `GET /api/v1/account/sessions` — list refresh sessions belonging to the
/// signed-in account, newest first. Never exposes token hashes.
async fn get_sessions(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    let snap = state.accounts.snapshot();
    let mut sessions: Vec<SessionView> = snap
        .sessions
        .iter()
        .filter(|s| s.account_id == scope.account_id)
        .map(|s| SessionView {
            session_id: s.session_id.clone(),
            created_ts_ms: s.created_ts_ms,
            access_expires_ts_ms: s.access_expires_ts_ms,
            refresh_expires_ts_ms: s.refresh_expires_ts_ms,
            revoked: s.revoked_ts_ms.is_some(),
            current: s.session_id == scope.session_id,
        })
        .collect();
    sessions.sort_by(|a, b| {
        b.created_ts_ms
            .cmp(&a.created_ts_ms)
            .then_with(|| a.session_id.cmp(&b.session_id))
    });
    Ok(Json(json!({ "sessions": sessions })))
}

/// `DELETE /api/v1/account/sessions/{session_id}` — revoke one login session
/// without touching other devices or the ledger. Revoking the current session
/// immediately invalidates its access token and clears the refresh cookie.
async fn delete_session(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Result<Response, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    let ts = now_ms();
    state
        .accounts
        .update(&mut |snapshot| {
            let session = snapshot
                .sessions
                .iter_mut()
                .find(|s| s.session_id == session_id && s.account_id == scope.account_id)
                .ok_or("session not found")?;
            if session.revoked_ts_ms.is_some() {
                return Err("session already revoked".into());
            }
            session.revoked_ts_ms = Some(ts);
            Ok(())
        })
        .map_err(|_| ApiError(StatusCode::NOT_FOUND, "session_not_found"))?;
    audit(
        &state,
        &account_actor(&scope),
        "billing.account.session.revoke",
        &session_id,
        "ok",
        None,
    );
    let current = session_id == scope.session_id;
    let body = Json(json!({ "ok": true, "current": current }));
    if current {
        Ok(with_refresh_cookie(body, "", 0))
    } else {
        Ok(body.into_response())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppealRequest {
    kind: String,
    detail: String,
}

async fn get_appeals(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    let snap = state.accounts.snapshot();
    let appeals: Vec<_> = snap
        .appeals
        .iter()
        .filter(|t| t.account_id == scope.account_id)
        .collect();
    Ok(Json(json!({ "appeals": appeals })))
}

async fn post_appeal(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Json(body): Json<AppealRequest>,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    if !["eligibility", "ledger", "recovery", "other"].contains(&body.kind.as_str())
        || body.detail.trim().is_empty()
        || body.detail.len() > MAX_APPEAL_DETAIL
        || body.detail.chars().any(char::is_control)
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_appeal"));
    }
    let ts = now_ms();
    state
        .accounts
        .update(&mut |snapshot| {
            let count = snapshot
                .appeals
                .iter()
                .filter(|t| t.account_id == scope.account_id)
                .count();
            if count >= MAX_APPEALS {
                return Err("appeal limit reached".into());
            }
            snapshot.appeals.push(AppealTicket {
                ticket_id: generate_account_id(),
                account_id: scope.account_id.clone(),
                kind: body.kind.clone(),
                detail: body.detail.trim().to_owned(),
                status: "open".into(),
                created_ts_ms: ts,
                resolution: None,
                resolved_by: None,
                resolved_ts_ms: None,
            });
            Ok(())
        })
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "appeal_limit_reached"))?;
    audit(
        &state,
        &account_actor(&scope),
        "billing.account.appeal.create",
        &scope.account_id,
        "ok",
        Some(json!({ "kind": body.kind })),
    );
    Ok(Json(json!({ "ok": true })))
}

/// Close the account: revoke all sessions, devices and pairing codes and erase
/// contact hints. The ledger and identity graph keep their opaque records.
async fn post_close(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let scope = require_account(&headers, &state, false)?;
    let ts = now_ms();
    state
        .accounts
        .update(&mut |snapshot| {
            let acc = snapshot
                .accounts
                .iter_mut()
                .find(|a| a.account_id == scope.account_id && a.is_active())
                .ok_or("account missing")?;
            acc.closed_ts_ms = Some(ts);
            acc.contacts.clear();
            for session in &mut snapshot.sessions {
                if session.account_id == scope.account_id {
                    session.revoked_ts_ms = Some(ts);
                }
            }
            for device in &mut snapshot.devices {
                if device.account_id == scope.account_id {
                    device.revoked_ts_ms = Some(ts);
                }
            }
            snapshot
                .pairing_codes
                .retain(|c| c.account_id != scope.account_id);
            for cred in &mut snapshot.consumer_credentials {
                if cred.account_id == scope.account_id && !cred.disabled {
                    cred.revoke(ts);
                }
            }
            Ok(())
        })
        .map_err(|_| ApiError(StatusCode::NOT_FOUND, "account_not_found"))?;
    audit(
        &state,
        &account_actor(&scope),
        "billing.account.close",
        &scope.account_id,
        "ok",
        None,
    );
    Ok(with_refresh_cookie(Json(json!({ "ok": true })), "", 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_origin_accepts_same_host_and_rejects_cross_origin() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("portal.example.com"));
        assert!(same_origin(&headers));

        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://portal.example.com"),
        );
        assert!(same_origin(&headers));

        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example.com"),
        );
        assert!(!same_origin(&headers));

        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://portal.example.com:8443"),
        );
        assert!(!same_origin(&headers));

        headers.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(!same_origin(&headers));
    }
}
