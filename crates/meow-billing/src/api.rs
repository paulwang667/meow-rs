//! P1 billing HTTP surface (spec `docs/specs/meow-billing-p1.md` §8).
//!
//! This router is self-contained: RBAC and admin audit are injected through
//! small traits so `meow-billing` never depends on `meow-control-plane`, while
//! `meow-controller` can reuse its `AuthStore` / `AuditLog` directly. Every
//! privileged handler enforces a minimum role and appends a redacted audit
//! record. Responses never contain plaintext credentials, targets or tokens.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use parking_lot::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::account::{
    generate_device_token, validate_consumer_credential_hash, AccountScope, AccountStore,
    DeviceCredential, DeviceScope, InviteAttribution, SessionKind, ACCESS_TOKEN_PREFIX,
    DEVICE_TOKEN_PREFIX,
};
use crate::authenticity::{
    AuthenticityError, AuthenticityPolicy, EdgeAuthenticityStore, EdgeEligibilityView,
    EligibilityEvent, EligibilityStatus, IneligibilityReason, NetworkKind, TermsAcceptance,
};
use crate::ledger::Ledger;
use crate::model::{BillingError, BillingEvent, EntryKind, EntryState};
use crate::onboarding::{
    complete_scoped_join, hash_invite_code, invite_audit_diff, issue_invite, revoke_invite,
    InviteError, InviteStore, JoinRequest, NewInvite, WalletScope, CURRENT_EDGE_AGREEMENT_VERSION,
    WALLET_TOKEN_PREFIX,
};
use crate::pricing::{BILLABLE_OUTCOME, MIN_BILLABLE_BYTES};
use crate::rates::{NewRateCard, PricingError, PricingSnapshot, ProviderQuality, RateCard};
use crate::report::{parse_utc_date, DailyReport};
use crate::risk::{utc_day, IdentityError, IdentityLink};

pub use crate::account_api::account_router;

/// Minimum role for a billing endpoint, ordered least → most privileged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BillingRole {
    Viewer,
    Operator,
    Admin,
}

impl BillingRole {
    fn satisfies(self, required: Self) -> bool {
        self >= required
    }
}

/// Authenticated caller resolved by the injected [`BillingAuth`] hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BillingPrincipal {
    pub id: String,
    pub role: BillingRole,
}

/// Hook for reusing the control plane's Bearer token store.
pub trait BillingAuth: Send + Sync {
    fn authenticate(&self, token: &str) -> Option<BillingPrincipal>;
}

/// One append-only admin audit record. `diff` is already redacted by the
/// caller (the controller adapter applies `redact_json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BillingAuditRecord {
    pub actor: String,
    pub action: String,
    pub target: String,
    /// `ok` or a short error class, never a secret.
    pub result: String,
    pub diff: Option<Value>,
}

/// Hook for reusing the control plane's append-only audit log.
pub trait BillingAudit: Send + Sync {
    fn append(&self, record: BillingAuditRecord);
}

/// Data-plane degradation counters exposed on the Prometheus endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BillingRuntimeMetrics {
    /// Events dropped because the settlement queue was full.
    pub dropped_events: u64,
    /// Sink errors after which the gateway degraded to unmetered forwarding.
    pub sink_errors: u64,
}

/// Report-only reconciliation input: expected billable audit traces plus
/// data-plane degradation counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditSnapshot {
    /// `(trace_id, billable_bytes)` for successful, above-threshold tunnels.
    pub traces: Vec<(String, u64)>,
    pub metrics: BillingRuntimeMetrics,
}

/// Supplies gateway-side `AuditView` data for reconciliation and metrics.
/// Implementations are blocking (kernel HTTP) and are dispatched through
/// `spawn_blocking`, never on a tokio reactor thread.
pub trait AuditSource: Send + Sync {
    fn snapshot(&self) -> Result<AuditSnapshot, String>;
}

/// A fixed [`AuditSource`] for tests and single-process deployments.
#[derive(Debug, Clone, Default)]
pub struct StaticAuditSource(pub AuditSnapshot);

impl AuditSource for StaticAuditSource {
    fn snapshot(&self) -> Result<AuditSnapshot, String> {
        Ok(self.0.clone())
    }
}

/// Public view of one edge ownership agreement (P2-2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeOwnershipView {
    pub edge_id: String,
    pub owner_id: String,
    pub agreement_version: String,
    pub accepted_ts_ms: u64,
    pub accepted_by: String,
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_ts_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoke_reason: Option<String>,
}

/// One audit-visible ownership history record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeOwnershipChange {
    pub seq: u64,
    pub ts_ms: u64,
    pub actor: String,
    pub edge_id: String,
    /// `bind` | `change` | `revoke`.
    pub action: String,
    pub owner_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_owner_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agreement_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Error returned by the injected ownership store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeOwnerError {
    Invalid(&'static str),
    NotFound,
    Storage(String),
}

/// Hook for the authoritative edge ownership registry (CP-01
/// `InstanceRegistry` in production). Implementations persist bind/revoke
/// changes and sync the ledger attribution spans.
pub trait BillingEdgeOwnership: Send + Sync {
    fn bind(
        &self,
        edge_id: &str,
        owner_id: &str,
        agreement_version: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<EdgeOwnershipView, EdgeOwnerError>;

    fn revoke(
        &self,
        edge_id: &str,
        actor: &str,
        reason: &str,
        ts_ms: u64,
    ) -> Result<EdgeOwnershipView, EdgeOwnerError>;

    fn get(&self, edge_id: &str) -> Option<EdgeOwnershipView>;
    fn list(&self) -> Vec<EdgeOwnershipView>;
    fn history(&self, edge_id: &str) -> Vec<EdgeOwnershipChange>;
    /// Currently authorized edges only (dispatchable set).
    fn authorized(&self) -> Vec<EdgeOwnershipView>;
}

/// Error returned by the injected identity-graph store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RiskControlError {
    Invalid(&'static str),
    Conflict,
    NotFound,
    Storage(String),
}

impl From<IdentityError> for RiskControlError {
    fn from(err: IdentityError) -> Self {
        match err {
            IdentityError::Invalid(msg) => Self::Invalid(msg),
            IdentityError::Conflict => Self::Conflict,
            IdentityError::NotFound => Self::NotFound,
        }
    }
}

/// Hook for the authoritative identity graph (P2-3). Production wires the
/// durable `IdentityGraph` shared with the ledger; implementations persist
/// link/unlink before returning.
pub trait BillingRiskControl: Send + Sync {
    fn link(
        &self,
        subject_id: &str,
        kind: &str,
        value: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<IdentityLink, RiskControlError>;

    fn unlink(
        &self,
        subject_id: &str,
        kind: &str,
        value: &str,
    ) -> Result<IdentityLink, RiskControlError>;

    fn list(&self) -> Vec<IdentityLink>;
}

/// Error returned by the injected rate-table store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PricingControlError {
    Invalid(String),
    NotFound,
    Locked,
    Conflict(String),
    Storage(String),
}

impl From<PricingError> for PricingControlError {
    fn from(err: PricingError) -> Self {
        match err {
            PricingError::Invalid(msg) => Self::Invalid(msg),
            PricingError::NotFound => Self::NotFound,
            PricingError::Locked => Self::Locked,
            PricingError::Conflict(msg) => Self::Conflict(msg),
        }
    }
}

/// Hook for the authoritative versioned rate table (P2-4). Production wires
/// the durable `RateTable` shared with the ledger; mutations are persisted
/// before returning and surface storage failures.
pub trait BillingPricingControl: Send + Sync {
    fn snapshot(&self) -> PricingSnapshot;
    fn get(&self, version: u32) -> Option<RateCard>;
    fn create(
        &self,
        request: &NewRateCard,
        actor: &str,
        ts_ms: u64,
    ) -> Result<RateCard, PricingControlError>;
    fn update(
        &self,
        version: u32,
        request: &NewRateCard,
        ts_ms: u64,
    ) -> Result<RateCard, PricingControlError>;
    fn delete(&self, version: u32, ts_ms: u64) -> Result<RateCard, PricingControlError>;
    fn set_tier(
        &self,
        credential_hash: &str,
        tier: Option<&str>,
    ) -> Result<(), PricingControlError>;
    fn set_region(&self, edge_id: &str, region: Option<&str>) -> Result<(), PricingControlError>;
    fn set_quality(
        &self,
        edge_id: &str,
        quality: Option<ProviderQuality>,
    ) -> Result<(), PricingControlError>;
}

/// Error returned by the injected edge authenticity/compliance store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticityControlError {
    Invalid(String),
    NotFound,
    Storage(String),
}

impl From<AuthenticityError> for AuthenticityControlError {
    fn from(err: AuthenticityError) -> Self {
        match err {
            AuthenticityError::Invalid(msg) => Self::Invalid(msg),
            AuthenticityError::NotFound => Self::NotFound,
        }
    }
}

/// Hook for the authoritative edge authenticity and compliance store (P2-5).
/// Production wires the durable [`EdgeAuthenticityStore`]; mutations persist
/// before returning and surface storage failures.
pub trait BillingEdgeAuthenticity: Send + Sync {
    /// Geo requires exact address equality and independent duplicate protection.
    fn unique_geo_ip(&self, _edge_id: &str, _ip: std::net::IpAddr) -> bool {
        false
    }

    fn policy(&self) -> AuthenticityPolicy;
    fn record(&self, edge_id: &str) -> Option<EdgeEligibilityView>;
    fn records(&self) -> Vec<EdgeEligibilityView>;
    fn terms(&self, edge_id: &str) -> Option<TermsAcceptance>;
    fn history(&self, edge_id: Option<&str>) -> Vec<EligibilityEvent>;
    /// Whether the edge is eligible for dispatch and provider credit.
    fn is_eligible(&self, edge_id: &str) -> bool;
    fn report(
        &self,
        edge_id: &str,
        egress_ip: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<EdgeEligibilityView, AuthenticityControlError>;
    fn review(
        &self,
        edge_id: &str,
        decision: EligibilityStatus,
        reason: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<EdgeEligibilityView, AuthenticityControlError>;
    fn accept_terms(
        &self,
        edge_id: &str,
        version: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<TermsAcceptance, AuthenticityControlError>;
    fn revoke_terms(
        &self,
        edge_id: &str,
        reason: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<TermsAcceptance, AuthenticityControlError>;
    fn set_policy(
        &self,
        policy: &AuthenticityPolicy,
        actor: &str,
        ts_ms: u64,
    ) -> Result<AuthenticityPolicy, AuthenticityControlError>;
}

impl BillingEdgeAuthenticity for EdgeAuthenticityStore {
    fn unique_geo_ip(&self, edge_id: &str, ip: std::net::IpAddr) -> bool {
        EdgeAuthenticityStore::unique_geo_ip(self, edge_id, ip)
    }

    fn policy(&self) -> AuthenticityPolicy {
        EdgeAuthenticityStore::policy(self)
    }

    fn record(&self, edge_id: &str) -> Option<EdgeEligibilityView> {
        EdgeAuthenticityStore::record(self, edge_id)
    }

    fn records(&self) -> Vec<EdgeEligibilityView> {
        EdgeAuthenticityStore::records(self)
    }

    fn terms(&self, edge_id: &str) -> Option<TermsAcceptance> {
        EdgeAuthenticityStore::terms(self, edge_id)
    }

    fn history(&self, edge_id: Option<&str>) -> Vec<EligibilityEvent> {
        EdgeAuthenticityStore::history(self, edge_id)
    }

    fn is_eligible(&self, edge_id: &str) -> bool {
        EdgeAuthenticityStore::is_eligible(self, edge_id)
    }

    fn report(
        &self,
        edge_id: &str,
        egress_ip: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<EdgeEligibilityView, AuthenticityControlError> {
        EdgeAuthenticityStore::report(self, edge_id, egress_ip, actor, ts_ms)
            .map_err(AuthenticityControlError::from)
    }

    fn review(
        &self,
        edge_id: &str,
        decision: EligibilityStatus,
        reason: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<EdgeEligibilityView, AuthenticityControlError> {
        EdgeAuthenticityStore::review(self, edge_id, decision, reason, actor, ts_ms)
            .map_err(AuthenticityControlError::from)
    }

    fn accept_terms(
        &self,
        edge_id: &str,
        version: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<TermsAcceptance, AuthenticityControlError> {
        EdgeAuthenticityStore::accept_terms(self, edge_id, version, actor, ts_ms)
            .map_err(AuthenticityControlError::from)
    }

    fn revoke_terms(
        &self,
        edge_id: &str,
        reason: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<TermsAcceptance, AuthenticityControlError> {
        EdgeAuthenticityStore::revoke_terms(self, edge_id, actor, reason, ts_ms)
            .map_err(AuthenticityControlError::from)
    }

    fn set_policy(
        &self,
        policy: &AuthenticityPolicy,
        actor: &str,
        ts_ms: u64,
    ) -> Result<AuthenticityPolicy, AuthenticityControlError> {
        EdgeAuthenticityStore::set_policy(self, policy.clone(), actor, ts_ms)
            .map_err(AuthenticityControlError::from)
    }
}

/// P0-3 / P1 injected experience policy. Defaults keep existing tests and
/// single-process deployments working without extra configuration.
#[derive(Debug, Clone)]
pub struct AccountExperienceConfig {
    /// Client-facing proxy endpoint for `/api/v1/account/connection`.
    pub portal_endpoint: Option<String>,
    /// Client-facing proxy port (default 443).
    pub portal_port: u16,
    /// Days after a daily statement closes during which a dispute is accepted.
    pub dispute_window_days: u64,
    /// Self-service invite cap per account per UTC day.
    pub self_invite_daily_limit: usize,
    /// Self-service invite cap per account over its lifetime.
    pub self_invite_total_limit: usize,
    /// Minimum account age before self-service invites are allowed (ms).
    pub self_invite_min_account_age_ms: u64,
    /// 64-hex gateway endpoint ID embedded in self-service invite bootstrap.
    pub self_invite_gateway_id: Option<String>,
}

impl Default for AccountExperienceConfig {
    fn default() -> Self {
        Self {
            portal_endpoint: None,
            portal_port: 443,
            dispute_window_days: crate::account_experience::DEFAULT_DISPUTE_WINDOW_DAYS,
            self_invite_daily_limit: 3,
            self_invite_total_limit: 20,
            self_invite_min_account_age_ms: 86_400_000,
            self_invite_gateway_id: None,
        }
    }
}

/// Client-facing consumption entry point, managed from the admin console.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortalConfig {
    /// FQDN advertised in `GET /api/v1/account/connection` and TLS SNI.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// TLS proxy port (default 443).
    #[serde(default = "default_portal_config_port")]
    pub port: u16,
}

fn default_portal_config_port() -> u16 {
    443
}

impl Default for PortalConfig {
    fn default() -> Self {
        Self {
            endpoint: None,
            port: default_portal_config_port(),
        }
    }
}

impl PortalConfig {
    pub fn from_experience(endpoint: Option<String>, port: u16) -> Self {
        Self { endpoint, port }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.port == 0 {
            return Err("portal port must be 1..=65535".into());
        }
        match self.endpoint.as_deref() {
            None => Ok(()),
            Some(host) => validate_portal_host(host),
        }
    }

    /// Load a console-saved override, falling back to the controller config.
    pub fn load_or(path: &FsPath, fallback: Self) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return fallback;
        };
        match serde_json::from_str::<Self>(&raw) {
            Ok(cfg) if cfg.validate().is_ok() => cfg,
            _ => fallback,
        }
    }

    pub fn save(&self, path: &FsPath) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("cannot create portal dir: {e}"))?;
        }
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("portal config serialization failed: {e}"))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, bytes).map_err(|e| format!("cannot write portal config: {e}"))?;
        fs::rename(&tmp, path).map_err(|e| format!("cannot commit portal config: {e}"))?;
        Ok(())
    }
}

fn validate_portal_host(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > 253 {
        return Err("portal endpoint must be a DNS hostname".into());
    }
    let ascii = host.trim_end_matches('.');
    if ascii.is_empty() {
        return Err("portal endpoint must be a DNS hostname".into());
    }
    for label in ascii.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("portal endpoint must be a DNS hostname".into());
        }
    }
    Ok(())
}

/// Shared state behind every billing handler.
#[derive(Clone)]
pub struct BillingApiState {
    pub ledger: Arc<Ledger>,
    pub auth: Arc<dyn BillingAuth>,
    pub audit: Arc<dyn BillingAudit>,
    pub audit_source: Arc<dyn AuditSource>,
    pub ownership: Arc<dyn BillingEdgeOwnership>,
    pub risk: Arc<dyn BillingRiskControl>,
    pub pricing: Arc<dyn BillingPricingControl>,
    pub authenticity: Arc<dyn BillingEdgeAuthenticity>,
    pub invites: Arc<dyn InviteStore>,
    /// Unified account store (Phase A); ledger/identity graph remain untouched.
    pub accounts: Arc<dyn AccountStore>,
    /// HMAC key for optional contact digests (32 bytes from controller config).
    pub account_secret: [u8; 32],
    /// P0-2: injected consumption policy (transfer limits and fee).
    pub transfer_policy: crate::model::TransferPolicy,
    /// P0-2: per-account consumer credential cap (from controller config).
    pub max_consumer_credentials: usize,
    /// P0-2: global consumption switch; `false` blocks new transfers.
    pub consumption_enabled: bool,
    /// P0-3 / P1: connection endpoint, dispute window and self-invite policy.
    pub experience: AccountExperienceConfig,
    /// Runtime-mutable consumption entry point managed from the admin console.
    pub portal: Arc<RwLock<PortalConfig>>,
    /// Optional durable path for console portal updates. `None` in tests.
    pub portal_file: Option<PathBuf>,
}

/// Default transfer policy used when the controller does not override it.
pub const DEFAULT_TRANSFER_POLICY: crate::model::TransferPolicy = crate::model::TransferPolicy {
    max_per_tx: 10_000,
    max_per_day: 50_000,
    fee_bps: 0,
};

#[derive(Debug)]
pub(crate) struct ApiError(pub(crate) StatusCode, pub(crate) &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(crate) fn require(actor: &BillingPrincipal, required: BillingRole) -> Result<(), ApiError> {
    if actor.role.satisfies(required) {
        Ok(())
    } else {
        Err(ApiError(StatusCode::FORBIDDEN, "forbidden"))
    }
}

fn audit_to(
    audit_log: &Arc<dyn BillingAudit>,
    actor: &str,
    action: &str,
    target: &str,
    result: &str,
    diff: Option<Value>,
) {
    audit_log.append(BillingAuditRecord {
        actor: actor.to_owned(),
        action: action.to_owned(),
        target: target.to_owned(),
        result: result.to_owned(),
        diff,
    });
}

pub(crate) fn audit(
    state: &BillingApiState,
    actor: &str,
    action: &str,
    target: &str,
    result: &str,
    diff: Option<Value>,
) {
    audit_to(&state.audit, actor, action, target, result, diff);
}

fn ledger_status(err: &BillingError) -> ApiError {
    match err {
        BillingError::InvalidAmount(_) => ApiError(StatusCode::BAD_REQUEST, "invalid amount"),
        BillingError::InsufficientPoints => ApiError(StatusCode::CONFLICT, "insufficient points"),
        BillingError::Duplicate(_) => ApiError(StatusCode::CONFLICT, "duplicate billing event"),
        BillingError::MissingReservation(_) | BillingError::ReservationConflict(_) => {
            ApiError(StatusCode::CONFLICT, "reservation conflict")
        }
        BillingError::RiskRejected(_) => ApiError(StatusCode::TOO_MANY_REQUESTS, "risk_rejected"),
        _ => ApiError(StatusCode::INTERNAL_SERVER_ERROR, "ledger error"),
    }
}

pub(crate) async fn auth_middleware(
    State(state): State<BillingApiState>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);
    match token.and_then(|t| state.auth.authenticate(t)) {
        Some(principal) => {
            req.extensions_mut().insert(principal);
            next.run(req).await
        }
        None => ApiError(StatusCode::UNAUTHORIZED, "unauthorized").into_response(),
    }
}

/// Extractor for the principal injected by [`auth_middleware`].
pub(crate) struct CurrentPrincipal(pub(crate) BillingPrincipal);

impl<S> axum::extract::FromRequestParts<S> for CurrentPrincipal
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<BillingPrincipal>()
            .cloned()
            .map(CurrentPrincipal)
            .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))
    }
}

/// `GET /api/v1/billing/accounts/{id}` — balance, hold, status, recent entries.
async fn get_account(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    let (account, snap) = state
        .ledger
        .account(&id)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "account not found"))?;
    let entries = state.ledger.entries(&id, None, None);
    let recent: Vec<_> = entries.iter().rev().take(20).cloned().collect();
    Ok(Json(json!({
        "id": account.id,
        "owner_type": account.owner_type,
        "status": account.status,
        "created_ts_ms": account.created_ts_ms,
        "balance": snap.balance,
        "hold": snap.hold,
        "pending": snap.pending,
        "available": snap.available,
        "entry_count": entries.len(),
        "recent_entries": recent,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EntriesQuery {
    from: Option<u64>,
    to: Option<u64>,
    limit: Option<usize>,
    offset: Option<usize>,
}

/// `GET /api/v1/billing/accounts/{id}/entries` — paged entry detail.
async fn get_entries(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(id): Path<String>,
    Query(q): Query<EntriesQuery>,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    if state.ledger.account(&id).is_none() {
        return Err(ApiError(StatusCode::NOT_FOUND, "account not found"));
    }
    let all = state.ledger.entries(&id, q.from, q.to);
    let offset = q.offset.unwrap_or(0).min(all.len());
    let limit = q.limit.unwrap_or(1000).clamp(1, 5000);
    let page: Vec<_> = all.iter().skip(offset).take(limit).cloned().collect();
    Ok(Json(json!({
        "account_id": id,
        "total": all.len(),
        "offset": offset,
        "limit": limit,
        "entries": page,
    })))
}

/// `GET /api/v1/billing/events/{trace_id}` — one settlement and its entries.
async fn get_event(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(trace_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    let entries = state
        .ledger
        .event(&trace_id)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "billing event not found"))?;
    Ok(Json(json!({"trace_id": trace_id, "entries": entries})))
}

/// `GET /api/v1/billing/reconcile` — report-only audit-vs-ledger diff.
async fn get_reconcile(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<Value>, ApiError> {
    if let Err(e) = require(&actor, BillingRole::Operator) {
        audit(&state, &actor.id, "billing.reconcile", "", e.1, None);
        return Err(e);
    }
    let source = Arc::clone(&state.audit_source);
    let snapshot = tokio::task::spawn_blocking(move || source.snapshot())
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "audit source failed"))?
        .map_err(|_| ApiError(StatusCode::BAD_GATEWAY, "audit source unavailable"))?;
    let diff = state.ledger.reconcile(&snapshot.traces);
    audit(
        &state,
        &actor.id,
        "billing.reconcile",
        "",
        "ok",
        Some(json!({
            "expected": snapshot.traces.len(),
            "missing": diff.missing.len(),
            "extra": diff.extra.len(),
            "bytes_mismatch": diff.bytes_mismatch.len(),
        })),
    );
    let mismatch: Vec<Value> = diff
        .bytes_mismatch
        .iter()
        .map(|(id, audit_bytes, ledger_bytes)| {
            json!({
                "trace_id": id,
                "audit_bytes": audit_bytes,
                "ledger_bytes": ledger_bytes,
            })
        })
        .collect();
    Ok(Json(json!({
        "expected": snapshot.traces.len(),
        "missing": diff.missing,
        "extra": diff.extra,
        "bytes_mismatch": mismatch,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DailyReportQuery {
    /// `YYYY-MM-DD` UTC date. Defaults to the last completed UTC day.
    day: Option<String>,
}

/// `GET /api/v1/billing/reports/daily` — deterministic UTC daily close report
/// (total split, platform fee, top providers/consumers). Recomputed from the
/// immutable ledger entries, so the same day always reproduces the same JSON.
async fn get_daily_report(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Query(q): Query<DailyReportQuery>,
) -> Result<Json<DailyReport>, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    let day = match q.day.as_deref() {
        Some(raw) => {
            parse_utc_date(raw).ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_report_date"))?
        }
        None => utc_day(now_ms()).saturating_sub(1),
    };
    Ok(Json(state.ledger.daily_report(day)))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdjustRequest {
    amount: i64,
    reason: String,
}

/// `POST /api/v1/billing/accounts/{id}/adjust` — admin manual reversal.
async fn post_adjust(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(id): Path<String>,
    Json(body): Json<AdjustRequest>,
) -> Result<Json<Value>, ApiError> {
    if let Err(e) = require(&actor, BillingRole::Admin) {
        audit(&state, &actor.id, "billing.adjust", &id, e.1, None);
        return Err(e);
    }
    if body.amount == 0 || body.reason.trim().is_empty() {
        audit(
            &state,
            &actor.id,
            "billing.adjust",
            &id,
            "invalid_request",
            None,
        );
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "amount and reason required",
        ));
    }
    if let Err(err) = state
        .ledger
        .adjust(&id, body.amount, &body.reason, now_ms())
    {
        let e = ledger_status(&err);
        audit(&state, &actor.id, "billing.adjust", &id, e.1, None);
        return Err(e);
    }
    // The diff is redacted by the controller's BillingAudit adapter.
    audit(
        &state,
        &actor.id,
        "billing.adjust",
        &id,
        "ok",
        Some(json!({"amount": body.amount, "reason": body.reason})),
    );
    let (_, snap) = state
        .ledger
        .account(&id)
        .ok_or(ApiError(StatusCode::INTERNAL_SERVER_ERROR, "ledger error"))?;
    Ok(Json(json!({
        "account_id": id,
        "balance": snap.balance,
        "hold": snap.hold,
        "pending": snap.pending,
        "available": snap.available,
    })))
}

/// `GET /api/v1/billing/metrics/prometheus` — ledger + degradation gauges.
async fn get_prometheus_metrics(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Response, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    let counters = state.ledger.counters();
    let source = Arc::clone(&state.audit_source);
    let metrics = tokio::task::spawn_blocking(move || source.snapshot())
        .await
        .ok()
        .and_then(Result::ok)
        .map(|s| s.metrics)
        .unwrap_or_default();
    let mut out = String::new();
    let mut gauge = |name: &str, help: &str, value: u64| {
        let _ = write!(
            out,
            "# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}\n"
        );
    };
    gauge(
        "meow_billing_total_debits",
        "Total consumer points debited for settled tunnels.",
        counters.total_debits.unsigned_abs(),
    );
    gauge(
        "meow_billing_total_credits",
        "Total provider points credited for settled tunnels.",
        counters.total_credits.unsigned_abs(),
    );
    gauge(
        "meow_billing_platform_fees",
        "Total platform spread and risk reserve points.",
        counters.total_fees.unsigned_abs(),
    );
    gauge(
        "meow_billing_entries",
        "Immutable ledger entries appended.",
        counters.entries,
    );
    gauge(
        "meow_billing_settled_events",
        "Settled billing events (idempotent by trace_id).",
        counters.settled_events,
    );
    gauge(
        "meow_billing_open_reservations",
        "Pre-dial reservations awaiting settlement or TTL release.",
        counters.open_reservations,
    );
    gauge(
        "meow_billing_dropped_events",
        "Settlement events dropped under backpressure.",
        metrics.dropped_events,
    );
    gauge(
        "meow_billing_sink_errors",
        "Sink errors causing unmetered forwarding.",
        metrics.sink_errors,
    );
    gauge(
        "meow_billing_pending_points",
        "Provider points frozen by the new-account/edge trust window.",
        state.ledger.total_pending_points().unsigned_abs(),
    );
    gauge(
        "meow_billing_risk_rejections",
        "Reserve/settlement attempts released or rejected by risk guardrails.",
        counters.risk_rejected,
    );
    gauge(
        "meow_billing_compliance_rejections",
        "Settlements released without points because the edge was ineligible.",
        counters.compliance_rejected,
    );
    gauge(
        "meow_billing_pending_lots",
        "Pending provider credit lots awaiting the trust-freeze maturity.",
        state.ledger.pending_lots() as u64,
    );
    gauge(
        "meow_billing_matured_points",
        "Provider points released from the trust freeze by maturity sweeps.",
        counters.matured_points.unsigned_abs(),
    );
    gauge(
        "meow_billing_matured_lots",
        "Pending provider credit lots released by maturity sweeps.",
        counters.matured_lots,
    );
    let ingest = state.ledger.ingest_metrics();
    gauge(
        "meow_billing_ingest_requests",
        "Gateway ingest HTTP requests received.",
        ingest.requests,
    );
    gauge(
        "meow_billing_ingest_failures",
        "Gateway ingest HTTP requests answered with an error.",
        ingest.failures,
    );
    gauge(
        "meow_billing_ingest_auth_failures",
        "Gateway ingest HTTP requests rejected as unauthorized.",
        ingest.auth_failures,
    );
    let rate_card = state.ledger.rate_table().current(now_ms());
    let _ = write!(
        out,
        "# HELP meow_billing_rate_info Active rate card metadata.\n# TYPE meow_billing_rate_info gauge\nmeow_billing_rate_info{{rate_id=\"{}\",rate_version=\"{}\",billable_basis=\"{}\",min_billable_bytes=\"{MIN_BILLABLE_BYTES}\",billable_outcome=\"{BILLABLE_OUTCOME}\"}} 1\n",
        rate_card.rate_id,
        rate_card.version,
        rate_card.billable_basis.as_str(),
    );
    let _ = write!(
        out,
        "# HELP meow_billing_rate_version Active rate card version.\n# TYPE meow_billing_rate_version gauge\nmeow_billing_rate_version {}\n",
        rate_card.version
    );
    Ok((
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        out,
    )
        .into_response())
}

fn ownership_error(err: &EdgeOwnerError) -> ApiError {
    match err {
        EdgeOwnerError::Invalid(msg) => ApiError(StatusCode::BAD_REQUEST, msg),
        EdgeOwnerError::NotFound => ApiError(StatusCode::NOT_FOUND, "edge_not_found"),
        EdgeOwnerError::Storage(_) => {
            ApiError(StatusCode::INTERNAL_SERVER_ERROR, "ownership_storage_error")
        }
    }
}

/// `GET /api/v1/billing/edges` — every edge ownership record (viewer+).
async fn get_edges(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    Ok(Json(json!({"edges": state.ownership.list()})))
}

/// `GET /api/v1/billing/edges/{edge_id}` — current agreement + history.
async fn get_edge(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(edge_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    let edge = state
        .ownership
        .get(&edge_id)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "edge_not_found"))?;
    let history = state.ownership.history(&edge_id);
    Ok(Json(json!({"edge": edge, "history": history})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BindOwnerRequest {
    owner_id: String,
    agreement_version: String,
}

/// `POST /api/v1/billing/edges/{edge_id}/owner` — bind/change an edge owner
/// with a versioned owner-consent agreement (operator+). Audited with the
/// actor principal and acceptance timestamp.
async fn post_edge_owner(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(edge_id): Path<String>,
    Json(body): Json<BindOwnerRequest>,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Operator)?;
    let ts_ms = now_ms();
    match state.ownership.bind(
        &edge_id,
        &body.owner_id,
        &body.agreement_version,
        &actor.id,
        ts_ms,
    ) {
        Ok(view) => {
            audit(
                &state,
                &actor.id,
                "billing.edge.owner.bind",
                &edge_id,
                "ok",
                Some(json!({
                    "owner_id": view.owner_id,
                    "agreement_version": view.agreement_version,
                    "accepted_ts_ms": view.accepted_ts_ms,
                    "active": view.active,
                })),
            );
            Ok(Json(json!({"edge": view})))
        }
        Err(err) => {
            let api_err = ownership_error(&err);
            audit(
                &state,
                &actor.id,
                "billing.edge.owner.bind",
                &edge_id,
                api_err.1,
                Some(json!({
                    "owner_id": body.owner_id,
                    "agreement_version": body.agreement_version,
                })),
            );
            Err(api_err)
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeOwnerRequest {
    reason: String,
}

/// `POST /api/v1/billing/edges/{edge_id}/revoke` — revoke the active owner
/// agreement (admin only). Idempotent for an already revoked edge.
async fn post_edge_revoke(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(edge_id): Path<String>,
    Json(body): Json<RevokeOwnerRequest>,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Admin)?;
    let ts_ms = now_ms();
    match state
        .ownership
        .revoke(&edge_id, &actor.id, &body.reason, ts_ms)
    {
        Ok(view) => {
            audit(
                &state,
                &actor.id,
                "billing.edge.owner.revoke",
                &edge_id,
                "ok",
                Some(json!({
                    "owner_id": view.owner_id,
                    "revoked_ts_ms": view.revoked_ts_ms,
                    "reason": body.reason,
                    "active": view.active,
                })),
            );
            Ok(Json(json!({"edge": view})))
        }
        Err(err) => {
            let api_err = ownership_error(&err);
            audit(
                &state,
                &actor.id,
                "billing.edge.owner.revoke",
                &edge_id,
                api_err.1,
                Some(json!({"reason": body.reason})),
            );
            Err(api_err)
        }
    }
}

fn risk_error(err: &RiskControlError) -> ApiError {
    match err {
        RiskControlError::Invalid(msg) => ApiError(StatusCode::BAD_REQUEST, msg),
        RiskControlError::Conflict => ApiError(StatusCode::CONFLICT, "identity_conflict"),
        RiskControlError::NotFound => ApiError(StatusCode::NOT_FOUND, "identity_not_found"),
        RiskControlError::Storage(_) => {
            ApiError(StatusCode::INTERNAL_SERVER_ERROR, "risk_storage_error")
        }
    }
}

/// `GET /api/v1/billing/risk/identities` — identity graph links (viewer+).
async fn get_risk_identities(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    Ok(Json(json!({"links": state.risk.list()})))
}

/// `GET /api/v1/billing/risk/policy` — active risk guardrail limits.
async fn get_risk_policy(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    Ok(Json(json!({"policy": state.ledger.risk_policy()})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityLinkRequest {
    subject_id: String,
    kind: String,
    value: String,
}

/// `POST /api/v1/billing/risk/identities` — link an identifier to a subject
/// (operator+). Audited with actor, identifier and resulting subject.
async fn post_risk_identity(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Json(body): Json<IdentityLinkRequest>,
) -> Result<Json<Value>, ApiError> {
    let ts_ms = now_ms();
    let target = format!("{}:{}", body.kind, body.value);
    match require(&actor, BillingRole::Operator) {
        Ok(()) => {}
        Err(e) => {
            audit(
                &state,
                &actor.id,
                "billing.risk.identity.link",
                &target,
                e.1,
                None,
            );
            return Err(e);
        }
    }
    match state
        .risk
        .link(&body.subject_id, &body.kind, &body.value, &actor.id, ts_ms)
    {
        Ok(link) => {
            audit(
                &state,
                &actor.id,
                "billing.risk.identity.link",
                &target,
                "ok",
                Some(json!({
                    "subject_id": link.subject_id,
                    "kind": link.kind,
                    "added_ts_ms": link.added_ts_ms,
                })),
            );
            Ok(Json(json!({"link": link})))
        }
        Err(err) => {
            let api_err = risk_error(&err);
            audit(
                &state,
                &actor.id,
                "billing.risk.identity.link",
                &target,
                api_err.1,
                Some(json!({"subject_id": body.subject_id, "kind": body.kind})),
            );
            Err(api_err)
        }
    }
}

/// `POST /api/v1/billing/risk/identities/unlink` — remove an identifier from a
/// subject (admin only). Idempotence is not assumed: a missing link is 404.
async fn post_risk_identity_unlink(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Json(body): Json<IdentityLinkRequest>,
) -> Result<Json<Value>, ApiError> {
    let target = format!("{}:{}", body.kind, body.value);
    match require(&actor, BillingRole::Admin) {
        Ok(()) => {}
        Err(e) => {
            audit(
                &state,
                &actor.id,
                "billing.risk.identity.unlink",
                &target,
                e.1,
                None,
            );
            return Err(e);
        }
    }
    match state.risk.unlink(&body.subject_id, &body.kind, &body.value) {
        Ok(link) => {
            audit(
                &state,
                &actor.id,
                "billing.risk.identity.unlink",
                &target,
                "ok",
                Some(json!({
                    "subject_id": link.subject_id,
                    "kind": link.kind,
                    "value": link.value,
                })),
            );
            Ok(Json(json!({"link": link})))
        }
        Err(err) => {
            let api_err = risk_error(&err);
            audit(
                &state,
                &actor.id,
                "billing.risk.identity.unlink",
                &target,
                api_err.1,
                Some(json!({"subject_id": body.subject_id, "kind": body.kind})),
            );
            Err(api_err)
        }
    }
}

fn pricing_error(err: &PricingControlError) -> ApiError {
    match err {
        PricingControlError::Invalid(_) => {
            ApiError(StatusCode::BAD_REQUEST, "invalid_pricing_request")
        }
        PricingControlError::NotFound => ApiError(StatusCode::NOT_FOUND, "rate_not_found"),
        PricingControlError::Locked => ApiError(StatusCode::CONFLICT, "rate_card_locked"),
        PricingControlError::Conflict(_) => ApiError(StatusCode::CONFLICT, "rate_conflict"),
        PricingControlError::Storage(_) => {
            ApiError(StatusCode::INTERNAL_SERVER_ERROR, "pricing_storage_error")
        }
    }
}

fn pricing_reason(err: &PricingControlError) -> Option<&str> {
    match err {
        PricingControlError::Invalid(msg)
        | PricingControlError::Conflict(msg)
        | PricingControlError::Storage(msg) => Some(msg),
        PricingControlError::NotFound | PricingControlError::Locked => None,
    }
}

fn audit_pricing_error(
    state: &BillingApiState,
    actor: &str,
    action: &str,
    target: &str,
    err: &PricingControlError,
    diff: Option<Value>,
) -> ApiError {
    let api_err = pricing_error(err);
    if let Some(reason) = pricing_reason(err) {
        tracing::warn!(action, error = reason, "billing pricing request rejected");
    }
    audit(state, actor, action, target, api_err.1, diff);
    api_err
}

/// `GET /api/v1/billing/rates` — active rate card, every version and the
/// current tier/region/quality assignments (viewer+).
async fn get_rates(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    let snapshot = state.pricing.snapshot();
    let current = state.ledger.rate_table().current(now_ms());
    Ok(Json(json!({
        "current": current,
        "cards": snapshot.cards,
        "consumer_tiers": snapshot.consumer_tiers,
        "edge_regions": snapshot.edge_regions,
        "quality": snapshot.quality,
    })))
}

/// `GET /api/v1/billing/rates/{version}` — one immutable rate card version.
async fn get_rate(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(version): Path<u32>,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    let card = state
        .pricing
        .get(version)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "rate_not_found"))?;
    Ok(Json(json!({"card": card})))
}

/// `POST /api/v1/billing/rates` — add a new effective-dated rate version
/// (admin only). The version number is assigned monotonically by the table.
async fn post_rate_create(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Json(body): Json<NewRateCard>,
) -> Result<Json<Value>, ApiError> {
    let ts_ms = now_ms();
    if let Err(e) = require(&actor, BillingRole::Admin) {
        audit(&state, &actor.id, "billing.rate.create", "rates", e.1, None);
        return Err(e);
    }
    match state.pricing.create(&body, &actor.id, ts_ms) {
        Ok(card) => {
            let target = format!("rate:{}", card.version);
            audit(
                &state,
                &actor.id,
                "billing.rate.create",
                &target,
                "ok",
                Some(json!({
                    "rate_id": card.rate_id,
                    "version": card.version,
                    "effective_from_ts_ms": card.effective_from_ts_ms,
                    "consumer_points_per_mib": card.consumer_points_per_mib,
                    "provider_points_per_mib": card.provider_points_per_mib,
                    "billable_basis": card.billable_basis,
                })),
            );
            Ok(Json(json!({"card": card})))
        }
        Err(err) => Err(audit_pricing_error(
            &state,
            &actor.id,
            "billing.rate.create",
            "rates",
            &err,
            Some(json!({
                "rate_id": body.rate_id,
                "effective_from_ts_ms": body.effective_from_ts_ms,
            })),
        )),
    }
}

/// `PUT /api/v1/billing/rates/{version}` — edit a not-yet-effective rate card
/// (admin only). Active/historical cards are immutable (409).
async fn put_rate_update(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(version): Path<u32>,
    Json(body): Json<NewRateCard>,
) -> Result<Json<Value>, ApiError> {
    let ts_ms = now_ms();
    let target = format!("rate:{version}");
    if let Err(e) = require(&actor, BillingRole::Admin) {
        audit(&state, &actor.id, "billing.rate.update", &target, e.1, None);
        return Err(e);
    }
    match state.pricing.update(version, &body, ts_ms) {
        Ok(card) => {
            audit(
                &state,
                &actor.id,
                "billing.rate.update",
                &target,
                "ok",
                Some(json!({
                    "rate_id": card.rate_id,
                    "effective_from_ts_ms": card.effective_from_ts_ms,
                    "consumer_points_per_mib": card.consumer_points_per_mib,
                    "provider_points_per_mib": card.provider_points_per_mib,
                    "billable_basis": card.billable_basis,
                })),
            );
            Ok(Json(json!({"card": card})))
        }
        Err(err) => Err(audit_pricing_error(
            &state,
            &actor.id,
            "billing.rate.update",
            &target,
            &err,
            Some(json!({
                "rate_id": body.rate_id,
                "effective_from_ts_ms": body.effective_from_ts_ms,
            })),
        )),
    }
}

/// `DELETE /api/v1/billing/rates/{version}` — remove a not-yet-effective card
/// (admin only). Version 1 and effective cards are immutable (409).
async fn delete_rate(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(version): Path<u32>,
) -> Result<Json<Value>, ApiError> {
    let ts_ms = now_ms();
    let target = format!("rate:{version}");
    if let Err(e) = require(&actor, BillingRole::Admin) {
        audit(&state, &actor.id, "billing.rate.delete", &target, e.1, None);
        return Err(e);
    }
    match state.pricing.delete(version, ts_ms) {
        Ok(card) => {
            audit(
                &state,
                &actor.id,
                "billing.rate.delete",
                &target,
                "ok",
                Some(json!({
                    "rate_id": card.rate_id,
                    "effective_from_ts_ms": card.effective_from_ts_ms,
                })),
            );
            Ok(Json(json!({"deleted": version, "card": card})))
        }
        Err(err) => Err(audit_pricing_error(
            &state,
            &actor.id,
            "billing.rate.delete",
            &target,
            &err,
            None,
        )),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TierRequest {
    tier: Option<String>,
}

/// `PUT /api/v1/billing/pricing/tiers/{credential_hash}` — assign (or clear)
/// a consumer tier/plan for a credential hash (admin only).
async fn put_pricing_tier(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(credential_hash): Path<String>,
    Json(body): Json<TierRequest>,
) -> Result<Json<Value>, ApiError> {
    let target = format!("credential:{credential_hash}");
    if let Err(e) = require(&actor, BillingRole::Admin) {
        audit(
            &state,
            &actor.id,
            "billing.pricing.tier.set",
            &target,
            e.1,
            None,
        );
        return Err(e);
    }
    match state
        .pricing
        .set_tier(&credential_hash, body.tier.as_deref())
    {
        Ok(()) => {
            audit(
                &state,
                &actor.id,
                "billing.pricing.tier.set",
                &target,
                "ok",
                Some(json!({"tier": body.tier})),
            );
            Ok(Json(json!({
                "credential_hash": credential_hash,
                "tier": body.tier,
            })))
        }
        Err(err) => Err(audit_pricing_error(
            &state,
            &actor.id,
            "billing.pricing.tier.set",
            &target,
            &err,
            Some(json!({"tier": body.tier})),
        )),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegionRequest {
    region: Option<String>,
}

/// `PUT /api/v1/billing/pricing/regions/{edge_id}` — assign (or clear) the
/// region tag used by provider scarcity modifiers (admin only).
async fn put_pricing_region(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(edge_id): Path<String>,
    Json(body): Json<RegionRequest>,
) -> Result<Json<Value>, ApiError> {
    let target = format!("edge:{edge_id}");
    if let Err(e) = require(&actor, BillingRole::Admin) {
        audit(
            &state,
            &actor.id,
            "billing.pricing.region.set",
            &target,
            e.1,
            None,
        );
        return Err(e);
    }
    match state.pricing.set_region(&edge_id, body.region.as_deref()) {
        Ok(()) => {
            audit(
                &state,
                &actor.id,
                "billing.pricing.region.set",
                &target,
                "ok",
                Some(json!({"region": body.region})),
            );
            Ok(Json(json!({"edge_id": edge_id, "region": body.region})))
        }
        Err(err) => Err(audit_pricing_error(
            &state,
            &actor.id,
            "billing.pricing.region.set",
            &target,
            &err,
            Some(json!({"region": body.region})),
        )),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct QualityRequest {
    quality: Option<ProviderQuality>,
}

/// `PUT /api/v1/billing/pricing/quality/{edge_id}` — publish the latest
/// quality snapshot for an edge (operator+: OBS feeds this periodically).
async fn put_pricing_quality(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(edge_id): Path<String>,
    Json(body): Json<QualityRequest>,
) -> Result<Json<Value>, ApiError> {
    let target = format!("edge:{edge_id}");
    if let Err(e) = require(&actor, BillingRole::Operator) {
        audit(
            &state,
            &actor.id,
            "billing.pricing.quality.set",
            &target,
            e.1,
            None,
        );
        return Err(e);
    }
    match state.pricing.set_quality(&edge_id, body.quality) {
        Ok(()) => {
            audit(
                &state,
                &actor.id,
                "billing.pricing.quality.set",
                &target,
                "ok",
                Some(json!({"quality": body.quality})),
            );
            Ok(Json(json!({"edge_id": edge_id, "quality": body.quality})))
        }
        Err(err) => Err(audit_pricing_error(
            &state,
            &actor.id,
            "billing.pricing.quality.set",
            &target,
            &err,
            Some(json!({"quality": body.quality})),
        )),
    }
}

// ---------------------------------------------------------------------------
// P2-5: authenticity and compliance surface.
// ---------------------------------------------------------------------------

fn compliance_error(err: &AuthenticityControlError) -> ApiError {
    match err {
        AuthenticityControlError::Invalid(_) => {
            ApiError(StatusCode::BAD_REQUEST, "invalid_compliance_request")
        }
        AuthenticityControlError::NotFound => {
            ApiError(StatusCode::NOT_FOUND, "compliance_not_found")
        }
        AuthenticityControlError::Storage(_) => ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "compliance_storage_error",
        ),
    }
}

fn compliance_reason(err: &AuthenticityControlError) -> Option<&str> {
    match err {
        AuthenticityControlError::Invalid(msg) | AuthenticityControlError::Storage(msg) => {
            Some(msg)
        }
        AuthenticityControlError::NotFound => None,
    }
}

fn audit_compliance_error(
    audit_log: &Arc<dyn BillingAudit>,
    actor: &str,
    action: &str,
    target: &str,
    err: &AuthenticityControlError,
    diff: Option<Value>,
) -> ApiError {
    let api_err = compliance_error(err);
    if let Some(reason) = compliance_reason(err) {
        tracing::warn!(
            action,
            error = reason,
            "billing compliance request rejected"
        );
    }
    audit_to(audit_log, actor, action, target, api_err.1, diff);
    api_err
}

/// `GET /api/v1/billing/compliance/policy` — verification toggle, terms
/// version and target domain blocklist (viewer+).
async fn get_compliance_policy(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    Ok(Json(json!({"policy": state.authenticity.policy()})))
}

/// `PUT /api/v1/billing/compliance/policy` — replace the compliance policy
/// (admin only). Domains are normalized and the change is audited.
async fn put_compliance_policy(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Json(body): Json<AuthenticityPolicy>,
) -> Result<Json<Value>, ApiError> {
    let ts_ms = now_ms();
    if let Err(e) = require(&actor, BillingRole::Admin) {
        audit(
            &state,
            &actor.id,
            "billing.compliance.policy.set",
            "policy",
            e.1,
            None,
        );
        return Err(e);
    }
    match state.authenticity.set_policy(&body, &actor.id, ts_ms) {
        Ok(policy) => {
            audit(
                &state,
                &actor.id,
                "billing.compliance.policy.set",
                "policy",
                "ok",
                Some(json!({
                    "require_verification": policy.require_verification,
                    "terms_version": policy.terms_version,
                    "blocked_domains": policy.blocked_domains.len(),
                })),
            );
            Ok(Json(json!({"policy": policy})))
        }
        Err(err) => Err(audit_compliance_error(
            &state.audit,
            &actor.id,
            "billing.compliance.policy.set",
            "policy",
            &err,
            Some(json!({
                "require_verification": body.require_verification,
                "terms_version": body.terms_version,
                "blocked_domains": body.blocked_domains.len(),
            })),
        )),
    }
}

/// `GET /api/v1/billing/compliance/edges` — every edge eligibility view
/// (viewer+). Egress IPs are masked.
async fn get_compliance_edges(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    Ok(Json(json!({"edges": state.authenticity.records()})))
}

/// `GET /api/v1/billing/compliance/edges/{edge_id}` — one edge's eligibility
/// decision, terms acceptance and redacted decision history (viewer+).
async fn get_compliance_edge(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(edge_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    let edge = state.authenticity.record(&edge_id);
    let terms = state.authenticity.terms(&edge_id);
    let history = state.authenticity.history(Some(&edge_id));
    if edge.is_none() && terms.is_none() && history.is_empty() {
        return Err(ApiError(StatusCode::NOT_FOUND, "compliance_not_found"));
    }
    Ok(Json(
        json!({"edge": edge, "terms": terms, "history": history}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TermsRequest {
    version: String,
}

/// `POST /api/v1/billing/compliance/edges/{edge_id}/terms` — record the edge's
/// acceptance of the current acceptable-use terms (operator+).
async fn post_compliance_terms(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(edge_id): Path<String>,
    Json(body): Json<TermsRequest>,
) -> Result<Json<Value>, ApiError> {
    let ts_ms = now_ms();
    if let Err(e) = require(&actor, BillingRole::Operator) {
        audit(
            &state,
            &actor.id,
            "billing.compliance.terms.accept",
            &edge_id,
            e.1,
            None,
        );
        return Err(e);
    }
    match state
        .authenticity
        .accept_terms(&edge_id, &body.version, &actor.id, ts_ms)
    {
        Ok(terms) => {
            audit(
                &state,
                &actor.id,
                "billing.compliance.terms.accept",
                &edge_id,
                "ok",
                Some(json!({"version": terms.version})),
            );
            Ok(Json(json!({"terms": terms})))
        }
        Err(err) => Err(audit_compliance_error(
            &state.audit,
            &actor.id,
            "billing.compliance.terms.accept",
            &edge_id,
            &err,
            Some(json!({"version": body.version})),
        )),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeTermsRequest {
    reason: String,
}

/// `POST /api/v1/billing/compliance/edges/{edge_id}/terms/revoke` — revoke an
/// edge's terms acceptance, clearing any manual restore (admin only).
async fn post_compliance_terms_revoke(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(edge_id): Path<String>,
    Json(body): Json<RevokeTermsRequest>,
) -> Result<Json<Value>, ApiError> {
    let ts_ms = now_ms();
    if let Err(e) = require(&actor, BillingRole::Admin) {
        audit(
            &state,
            &actor.id,
            "billing.compliance.terms.revoke",
            &edge_id,
            e.1,
            None,
        );
        return Err(e);
    }
    match state
        .authenticity
        .revoke_terms(&edge_id, &body.reason, &actor.id, ts_ms)
    {
        Ok(terms) => {
            audit(
                &state,
                &actor.id,
                "billing.compliance.terms.revoke",
                &edge_id,
                "ok",
                Some(json!({"version": terms.version, "reason": body.reason})),
            );
            Ok(Json(json!({"revoked": terms.version})))
        }
        Err(err) => Err(audit_compliance_error(
            &state.audit,
            &actor.id,
            "billing.compliance.terms.revoke",
            &edge_id,
            &err,
            Some(json!({"reason": body.reason})),
        )),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewRequest {
    decision: String,
    reason: String,
}

/// `POST /api/v1/billing/compliance/edges/{edge_id}/review` — manual review of
/// an edge's authenticity decision (admin only): `eligible` restores a
/// misjudged edge, `ineligible` holds it. Audited and appended to history.
async fn post_compliance_review(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(edge_id): Path<String>,
    Json(body): Json<ReviewRequest>,
) -> Result<Json<Value>, ApiError> {
    let ts_ms = now_ms();
    if let Err(e) = require(&actor, BillingRole::Admin) {
        audit(
            &state,
            &actor.id,
            "billing.compliance.eligibility.review",
            &edge_id,
            e.1,
            None,
        );
        return Err(e);
    }
    let decision = match body.decision.as_str() {
        "eligible" => EligibilityStatus::Eligible,
        "ineligible" => EligibilityStatus::Ineligible,
        _ => {
            audit(
                &state,
                &actor.id,
                "billing.compliance.eligibility.review",
                &edge_id,
                "invalid_compliance_request",
                Some(json!({"decision": body.decision})),
            );
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "invalid_compliance_request",
            ));
        }
    };
    match state
        .authenticity
        .review(&edge_id, decision, &body.reason, &actor.id, ts_ms)
    {
        Ok(edge) => {
            audit(
                &state,
                &actor.id,
                "billing.compliance.eligibility.review",
                &edge_id,
                "ok",
                Some(json!({
                    "decision": decision.as_str(),
                    "reason": body.reason,
                    "status": edge.status,
                    "reasons": edge.reasons,
                    "egress_ip": edge.egress_ip,
                    "asn": edge.asn,
                    "network_kind": edge.network_kind,
                })),
            );
            Ok(Json(json!({"edge": edge})))
        }
        Err(err) => Err(audit_compliance_error(
            &state.audit,
            &actor.id,
            "billing.compliance.eligibility.review",
            &edge_id,
            &err,
            Some(json!({"decision": decision.as_str(), "reason": body.reason})),
        )),
    }
}

/// Build the billing router. Mount with `Router::merge` on the control plane;
/// the Bearer middleware only wraps billing routes.
pub fn billing_router(state: BillingApiState) -> Router {
    Router::new()
        .route("/api/v1/billing/accounts/{id}", get(get_account))
        .route("/api/v1/billing/accounts/{id}/entries", get(get_entries))
        .route("/api/v1/billing/accounts/{id}/adjust", post(post_adjust))
        .route("/api/v1/billing/events/{trace_id}", get(get_event))
        .route("/api/v1/billing/reconcile", get(get_reconcile))
        .route("/api/v1/billing/reports/daily", get(get_daily_report))
        .route(
            "/api/v1/billing/metrics/prometheus",
            get(get_prometheus_metrics),
        )
        .route("/api/v1/billing/edges", get(get_edges))
        .route("/api/v1/billing/edges/{edge_id}", get(get_edge))
        .route(
            "/api/v1/billing/edges/{edge_id}/owner",
            post(post_edge_owner),
        )
        .route(
            "/api/v1/billing/edges/{edge_id}/revoke",
            post(post_edge_revoke),
        )
        .route(
            "/api/v1/billing/risk/identities",
            get(get_risk_identities).post(post_risk_identity),
        )
        .route(
            "/api/v1/billing/risk/identities/unlink",
            post(post_risk_identity_unlink),
        )
        .route("/api/v1/billing/risk/policy", get(get_risk_policy))
        .route(
            "/api/v1/billing/rates",
            get(get_rates).post(post_rate_create),
        )
        .route(
            "/api/v1/billing/rates/{version}",
            get(get_rate).put(put_rate_update).delete(delete_rate),
        )
        .route(
            "/api/v1/billing/pricing/tiers/{credential_hash}",
            put(put_pricing_tier),
        )
        .route(
            "/api/v1/billing/pricing/regions/{edge_id}",
            put(put_pricing_region),
        )
        .route(
            "/api/v1/billing/pricing/quality/{edge_id}",
            put(put_pricing_quality),
        )
        .route(
            "/api/v1/billing/compliance/policy",
            get(get_compliance_policy).put(put_compliance_policy),
        )
        .route(
            "/api/v1/billing/compliance/edges",
            get(get_compliance_edges),
        )
        .route(
            "/api/v1/billing/compliance/edges/{edge_id}",
            get(get_compliance_edge),
        )
        .route(
            "/api/v1/billing/compliance/edges/{edge_id}/terms",
            post(post_compliance_terms),
        )
        .route(
            "/api/v1/billing/compliance/edges/{edge_id}/terms/revoke",
            post(post_compliance_terms_revoke),
        )
        .route(
            "/api/v1/billing/compliance/edges/{edge_id}/review",
            post(post_compliance_review),
        )
        .route(
            "/api/v1/billing/consumption/portal",
            get(get_portal).put(put_portal),
        )
        .route(
            "/api/v1/billing/invites",
            get(get_invites).post(post_invite_issue),
        )
        .route(
            "/api/v1/billing/invites/{code_hash}/revoke",
            post(post_invite_revoke),
        )
        .merge(crate::account_admin::account_admin_routes())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// P3: public one-step onboarding. The invite code is the sole credential for
// /join; no RBAC Bearer token and no gateway ingest token are required.
// ---------------------------------------------------------------------------

fn invite_error(err: &InviteError) -> ApiError {
    let status = match err.status() {
        400 => StatusCode::BAD_REQUEST,
        404 => StatusCode::NOT_FOUND,
        409 => StatusCode::CONFLICT,
        410 => StatusCode::GONE,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    ApiError(status, err.code())
}

/// `POST /api/v1/billing/join` — complete edge onboarding from a one-time
/// invite code. Plaintext codes never appear in audit diffs or logs.
async fn post_join(
    State(state): State<BillingApiState>,
    Json(body): Json<JoinRequest>,
) -> Result<Json<Value>, ApiError> {
    enroll(&state, &body, None, None)
}

async fn android_bind(
    State(state): State<BillingApiState>,
    Json(proof): Json<meow_common::android_binding::Binding>,
) -> Result<Json<Value>, ApiError> {
    if proof.agreement_version != CURRENT_EDGE_AGREEMENT_VERSION
        || proof.terms_version != state.authenticity.policy().terms_version
    {
        return Err(ApiError(StatusCode::CONFLICT, "terms_changed"));
    }
    if !proof.verified() {
        return Err(ApiError(StatusCode::FORBIDDEN, "device_proof_required"));
    }
    let body = JoinRequest {
        endpoint_id: proof.endpoint_id,
        invite_code: proof.invite_code,
        owner_consent: "owned".into(),
        accepts_tos: true,
        egress_ip: None,
    };
    enroll(&state, &body, Some(&proof.terms_version), proof.credential)
}

fn enroll(
    state: &BillingApiState,
    body: &JoinRequest,
    android_terms: Option<&str>,
    proposed: Option<String>,
) -> Result<Json<Value>, ApiError> {
    let android = android_terms.is_some();
    if let Some(token) = &proposed {
        let hash = hash_invite_code(token);
        if state
            .accounts
            .snapshot()
            .devices
            .iter()
            .any(|d| d.token_hash == hash)
        {
            return Err(ApiError(StatusCode::CONFLICT, "duplicate_device"));
        }
    }
    let result = complete_scoped_join(
        state.invites.as_ref(),
        state.ownership.as_ref(),
        state.risk.as_ref(),
        state.authenticity.as_ref(),
        state.audit.as_ref(),
        body,
        now_ms(),
        android_terms,
    );
    match result {
        Ok(response) => {
            let mut value = serde_json::to_value(&response).unwrap_or_default();
            let ts = now_ms();
            // Android gets heartbeat access only. Ordinary device credentials can pair browsers.
            let device_token = if android {
                proposed.unwrap_or_else(|| {
                    crate::onboarding::generate_secret_code(
                        meow_common::android_binding::HEARTBEAT_PREFIX,
                    )
                })
            } else {
                generate_device_token()
            };
            let mut created_account_id: Option<String> = None;
            let token_hash = hash_invite_code(&device_token);
            let account_result = state.accounts.update(&mut |snapshot| {
                if android && snapshot.devices.iter().any(|d| d.token_hash == token_hash) {
                    return Err("duplicate_device".into());
                }
                let account_id = snapshot.ensure_account_for_owner(
                    &response.owner_id,
                    &response.subject_id,
                    ts,
                )?;
                snapshot.devices.push(DeviceCredential {
                    device_id: crate::account::generate_account_id(),
                    account_id: account_id.clone(),
                    owner_id: response.owner_id.clone(),
                    edge_id: Some(response.edge_id.clone()),
                    label: format!("join:{}", response.edge_id),
                    token_hash: token_hash.clone(),
                    created_ts_ms: ts,
                    last_seen_ts_ms: ts,
                    revoked_ts_ms: None,
                });
                if let Some(inviter) = &response.account_id {
                    if inviter != &account_id
                        && !snapshot
                            .invite_attributions
                            .iter()
                            .any(|a| a.invited_account_id == account_id)
                    {
                        snapshot.invite_attributions.push(InviteAttribution {
                            invited_account_id: account_id.clone(),
                            inviter_account_id: inviter.clone(),
                            invite_code_hash: hash_invite_code(&body.invite_code),
                            joined_ts_ms: ts,
                        });
                    }
                }
                created_account_id = Some(account_id);
                Ok(())
            });
            match account_result {
                Ok(()) => {
                    // Always report the account actually resolved for this
                    // owner/subject. For social invites `response.account_id`
                    // is the inviter, not the invitee.
                    if android {
                        return Ok(Json(json!({
                            "edge_id":response.edge_id, "gateway_id":response.bootstrap.gateway_id,
                            "owner_id":response.owner_id, "subject_id":response.subject_id,
                            "agreement_version":response.agreement_version,"terms_version":response.terms_version,
                            "device_token":device_token,"dispatch":false,"credit":false
                        })));
                    }
                    value["account_id"] = json!(created_account_id);
                    value["device_token"] = json!(device_token);
                }
                Err(e) => {
                    tracing::warn!(
                        err = %e,
                        "iroh: join committed but account/device credential was not persisted"
                    );
                    if android {
                        return Err(ApiError(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "device_storage_error",
                        ));
                    }
                }
            }
            Ok(Json(value))
        }
        Err(err) => {
            audit_to(
                &state.audit,
                "edge-join",
                "billing.edge.join",
                &body.endpoint_id,
                err.code(),
                Some(invite_audit_diff(&err)),
            );
            Err(invite_error(&err))
        }
    }
}

/// Public read-only view of the consent versions a join would record. The
/// desktop consent screen fetches this before the user clicks agree, so the
/// version shown to the user is the real one the server will store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JoinTerms {
    pub agreement_version: String,
    pub terms_version: String,
}

/// `GET /api/v1/billing/join/terms` — current agreement and terms versions.
async fn get_join_terms(State(state): State<BillingApiState>) -> Json<JoinTerms> {
    Json(JoinTerms {
        agreement_version: CURRENT_EDGE_AGREEMENT_VERSION.to_owned(),
        terms_version: state.authenticity.policy().terms_version,
    })
}

/// A pending device can confirm its own binding without consuming an invite
/// again. No new credential is issued, even if the original reply was lost.
async fn android_device(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Json(cmd): Json<meow_common::android_binding::Command>,
) -> Result<Json<Value>, ApiError> {
    let deny = || ApiError(StatusCode::UNAUTHORIZED, "invalid_device");
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| cmd.verified(v))
        .ok_or_else(deny)?;
    let hash = hash_invite_code(token);
    let snap = state.accounts.snapshot();
    let id = cmd.endpoint_id;
    let device = snap
        .devices
        .iter()
        .find(|d| d.token_hash == hash && d.edge_id.as_ref() == Some(&id))
        .ok_or_else(deny)?;
    let edge = state
        .ownership
        .get(&id)
        .filter(|e| e.owner_id == device.owner_id && e.accepted_ts_ms <= device.created_ts_ms)
        .ok_or_else(deny)?;
    if cmd.action == "recover" {
        if !device.is_active() || !edge.active || snap.resolve_device(&hash).is_none() {
            return Err(deny());
        }
        let invite = state
            .invites
            .list()
            .into_iter()
            .find(|i| {
                i.android_binding
                    && i.own_device
                    && i.owner_id == edge.owner_id
                    && i.edge_id.as_ref() == Some(&id)
                    && i.joined_edges.contains(&id)
                    && i.revoked_ts_ms.is_none()
            })
            .ok_or_else(deny)?;
        return Ok(Json(
            json!({"edge_id":id,"gateway_id":invite.bootstrap.gateway_id,
             "owner_id":edge.owner_id,"subject_id":invite.subject_id,
             "agreement_version":edge.agreement_version,"dispatch":false,"credit":false}),
        ));
    }
    // Retry after response loss is read-only. An old credential may never
    // withdraw a newer active binding.
    if edge.active {
        if !device.is_active() {
            return Err(deny());
        }
        state
            .ownership
            .revoke(&id, &edge.owner_id, "Android device opt-out", now_ms())
            .map_err(|e| ownership_error(&e))?;
    }
    if device.is_active() {
        retire_credentials(&state, &edge, Some(&hash)).map_err(|_| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "edge_revoked_cleanup_failed",
            )
        })?;
        audit_to(
            &state.audit,
            &device.device_id,
            "android.unregister",
            &id,
            "ok",
            None,
        );
    }
    Ok(Json(
        json!({"edge_id":id,"unregistered":true,"dispatch":false,"credit":false}),
    ))
}

/// Public join router, merged without the RBAC Bearer middleware.
pub fn billing_join_router(state: BillingApiState) -> Router {
    Router::new()
        .route("/api/v1/account/android-bind", post(android_bind))
        .route("/api/v1/account/android-device", post(android_device))
        .route("/api/v1/billing/join", post(post_join))
        .route("/api/v1/billing/join/terms", get(get_join_terms))
        .route("/api/v1/billing/wallet/summary", get(get_wallet_summary))
        .route("/api/v1/billing/wallet/edges", get(get_wallet_edges))
        .route("/api/v1/billing/wallet/entries", get(get_wallet_entries))
        .route("/api/v1/billing/wallet/revoke", post(post_wallet_revoke))
        .with_state(state)
}

/// Which credential class authorized a wallet request. `dev-` credentials are
/// restricted to their own edge when revoking; `wlt-` keeps legacy semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WalletAuth {
    Legacy,
    Device {
        edge_id: Option<String>,
        token_hash: String,
    },
    Account,
    /// Scope-restricted desktop client token: read-only wallet, no edge revoke.
    DeviceExchange,
}

pub(crate) fn wallet_auth_from_headers(
    headers: &HeaderMap,
    state: &BillingApiState,
) -> Option<(WalletScope, WalletAuth)> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?
        .trim();
    let digest = hash_invite_code(token);
    let ts = now_ms();
    if token.starts_with(WALLET_TOKEN_PREFIX) {
        return state
            .invites
            .wallet_scope(&digest)
            .map(|scope| (scope, WalletAuth::Legacy));
    }
    if token.starts_with(DEVICE_TOKEN_PREFIX) {
        return state
            .accounts
            .snapshot()
            .resolve_device(&digest)
            .map(|scope: DeviceScope| {
                (
                    WalletScope {
                        owner_id: scope.owner_id,
                        subject_id: scope.subject_id,
                    },
                    WalletAuth::Device {
                        edge_id: scope.edge_id,
                        token_hash: digest,
                    },
                )
            });
    }
    if token.starts_with(ACCESS_TOKEN_PREFIX) {
        return state
            .accounts
            .snapshot()
            .resolve_access(&digest, ts)
            .map(|scope: AccountScope| {
                (
                    WalletScope {
                        owner_id: scope.owner_id,
                        subject_id: scope.subject_id,
                    },
                    if scope.session_kind == SessionKind::Pairing {
                        WalletAuth::Account
                    } else {
                        WalletAuth::DeviceExchange
                    },
                )
            });
    }
    None
}

fn wallet_scope_from_headers(headers: &HeaderMap, state: &BillingApiState) -> Option<WalletScope> {
    wallet_auth_from_headers(headers, state).map(|(scope, _)| scope)
}

/// Read-only wallet summary for the desktop GUI, scoped by `wallet_token`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WalletSummary {
    pub owner_id: String,
    pub subject_id: String,
    pub account_id: String,
    pub today_contributed: i64,
    pub total_earned: i64,
    pub balance: i64,
    pub hold: i64,
    pub pending: i64,
    pub available: i64,
    pub entry_count: usize,
}

async fn get_wallet_summary(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
) -> Result<Json<WalletSummary>, ApiError> {
    let scope = wallet_scope_from_headers(&headers, &state)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let account_id = format!("provider:{}", scope.owner_id);
    let today = utc_day(now_ms());
    let mut summary = WalletSummary {
        owner_id: scope.owner_id,
        subject_id: scope.subject_id,
        account_id: account_id.clone(),
        today_contributed: 0,
        total_earned: 0,
        balance: 0,
        hold: 0,
        pending: 0,
        available: 0,
        entry_count: 0,
    };
    if let Some((_, snap)) = state.ledger.account(&account_id) {
        summary.balance = snap.balance;
        summary.hold = snap.hold;
        summary.pending = snap.pending;
        summary.available = snap.available;
        let entries = state.ledger.entries(&account_id, None, None);
        summary.entry_count = entries.len();
        for entry in entries {
            if entry.kind == EntryKind::Credit {
                summary.total_earned = summary.total_earned.saturating_add(entry.amount);
                if utc_day(entry.ts_ms) == today {
                    summary.today_contributed =
                        summary.today_contributed.saturating_add(entry.amount);
                }
            }
        }
    }
    Ok(Json(summary))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WalletRevokeRequest {
    edge_id: String,
    #[serde(default)]
    reason: Option<String>,
}

/// Self-service revoke of this user's own edge authorization (no admin token).
fn retire_credentials(
    state: &BillingApiState,
    owner: &EdgeOwnershipView,
    device_token_hash: Option<&str>,
) -> Result<(), String> {
    let ts = now_ms();
    state.accounts.update(&mut |snapshot| {
        let revoked: Vec<_> = snapshot
            .devices
            .iter_mut()
            .filter(|device| {
                device.owner_id == owner.owner_id
                    && (device.edge_id.as_deref() == Some(owner.edge_id.as_str())
                        || device_token_hash == Some(device.token_hash.as_str()))
                    && device.is_active()
            })
            .map(|device| {
                device.revoked_ts_ms = Some(ts);
                device.device_id.clone()
            })
            .collect();
        for id in revoked {
            snapshot.revoke_device_sessions(&id, ts);
        }
        snapshot.edge_holds.retain(|h| !h.matches(owner));
        Ok(())
    })
}

async fn post_wallet_revoke(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Json(body): Json<WalletRevokeRequest>,
) -> Result<Json<Value>, ApiError> {
    let (scope, auth) = wallet_auth_from_headers(&headers, &state)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    if matches!(auth, WalletAuth::DeviceExchange) {
        return Err(ApiError(StatusCode::FORBIDDEN, "insufficient_scope"));
    }
    let device_token_hash = match &auth {
        WalletAuth::Device {
            edge_id,
            token_hash,
        } => {
            if edge_id.as_deref().is_some_and(|own| own != body.edge_id) {
                return Err(ApiError(
                    StatusCode::FORBIDDEN,
                    "device cannot revoke another edge",
                ));
            }
            Some(token_hash.clone())
        }
        _ => None,
    };
    let owner = state
        .ownership
        .get(&body.edge_id)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "edge not found"))?;
    if owner.owner_id != scope.owner_id {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "edge belongs to another owner",
        ));
    }
    let reason = body.reason.as_deref().unwrap_or("user opted out");
    match state
        .ownership
        .revoke(&body.edge_id, &scope.owner_id, reason, now_ms())
    {
        Ok(view) => {
            if retire_credentials(&state, &owner, device_token_hash.as_deref()).is_err() {
                audit_to(
                    &state.audit,
                    &format!("wallet:{}", scope.owner_id),
                    "billing.wallet.revoke",
                    &body.edge_id,
                    "credential_cleanup_failed",
                    None,
                );
                return Err(ApiError(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "edge_revoked_cleanup_failed",
                ));
            }
            audit_to(
                &state.audit,
                &format!("wallet:{}", scope.owner_id),
                "billing.wallet.revoke",
                &body.edge_id,
                "ok",
                Some(json!({ "owner_id": view.owner_id, "active": view.active })),
            );
            Ok(Json(json!({ "edge": view })))
        }
        Err(err) => {
            let api_err = ownership_error(&err);
            audit_to(
                &state.audit,
                &format!("wallet:{}", scope.owner_id),
                "billing.wallet.revoke",
                &body.edge_id,
                api_err.1,
                None,
            );
            Err(api_err)
        }
    }
}

/// A wallet-scoped view of one edge owned by the token's owner. Operator-only
/// fields (`accepted_by`, `revoked_by`, `revoke_reason`, manual override
/// actor/reason) are intentionally omitted so the self-service portal cannot
/// read back-office notes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WalletEdgeView {
    pub edge_id: String,
    pub active: bool,
    pub agreement_version: String,
    pub accepted_ts_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_ts_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eligibility: Option<WalletEligibilityView>,
}

/// Contributor-facing slice of the compliance record. `egress_ip` is already
/// masked by the authenticity store (`/24` or `/64`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WalletEligibilityView {
    pub status: EligibilityStatus,
    pub reasons: Vec<IneligibilityReason>,
    pub network_kind: NetworkKind,
    pub asn: Option<u32>,
    pub egress_ip: String,
    pub updated_ts_ms: u64,
    pub last_report_ts_ms: u64,
}

/// `GET /api/v1/billing/wallet/edges` — read-only list of edges owned by the
/// wallet token's owner, newest active agreement first.
async fn get_wallet_edges(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let scope = wallet_scope_from_headers(&headers, &state)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let mut edges: Vec<WalletEdgeView> = state
        .ownership
        .list()
        .into_iter()
        .filter(|edge| edge.owner_id == scope.owner_id)
        .map(|edge| {
            let eligibility =
                state
                    .authenticity
                    .record(&edge.edge_id)
                    .map(|view| WalletEligibilityView {
                        status: view.status,
                        reasons: view.reasons,
                        network_kind: view.network_kind,
                        asn: view.asn,
                        egress_ip: view.egress_ip,
                        updated_ts_ms: view.updated_ts_ms,
                        last_report_ts_ms: view.last_report_ts_ms,
                    });
            WalletEdgeView {
                edge_id: edge.edge_id,
                active: edge.active,
                agreement_version: edge.agreement_version,
                accepted_ts_ms: edge.accepted_ts_ms,
                revoked_ts_ms: edge.revoked_ts_ms,
                eligibility,
            }
        })
        .collect();
    edges.sort_by(|a, b| {
        b.active
            .cmp(&a.active)
            .then_with(|| b.accepted_ts_ms.cmp(&a.accepted_ts_ms))
            .then_with(|| a.edge_id.cmp(&b.edge_id))
    });
    Ok(Json(json!({ "owner_id": scope.owner_id, "edges": edges })))
}

/// One wallet-scoped ledger row. Internal fields (`trace_id`,
/// `credential_hash`, `rate_id`, ...) stay in the operator API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WalletEntryView {
    pub seq: u64,
    pub ts_ms: u64,
    pub kind: EntryKind,
    pub amount: i64,
    pub state: EntryState,
    pub edge_id: String,
    pub billable_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mature_ts_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct WalletEntriesQuery {
    limit: Option<usize>,
}

/// `GET /api/v1/billing/wallet/entries` — recent ledger rows for the
/// provider account of the wallet token's owner, newest first.
async fn get_wallet_entries(
    State(state): State<BillingApiState>,
    headers: HeaderMap,
    Query(q): Query<WalletEntriesQuery>,
) -> Result<Json<Value>, ApiError> {
    let scope = wallet_scope_from_headers(&headers, &state)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let account_id = format!("provider:{}", scope.owner_id);
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let mut all = state.ledger.entries(&account_id, None, None);
    all.sort_by(|a, b| b.ts_ms.cmp(&a.ts_ms).then_with(|| b.seq.cmp(&a.seq)));
    let total = all.len();
    let entries: Vec<WalletEntryView> = all
        .into_iter()
        .take(limit)
        .map(|entry| WalletEntryView {
            seq: entry.seq,
            ts_ms: entry.ts_ms,
            kind: entry.kind,
            amount: entry.amount,
            state: entry.state,
            edge_id: entry.edge_id,
            billable_bytes: entry.billable_bytes,
            reason: entry.reason,
            mature_ts_ms: entry.mature_ts_ms,
        })
        .collect();
    Ok(Json(json!({
        "account_id": account_id,
        "total": total,
        "limit": limit,
        "entries": entries,
    })))
}

/// `GET /api/v1/billing/consumption/portal` — current client-facing endpoint.
async fn get_portal(State(state): State<BillingApiState>) -> Json<Value> {
    let cfg = state.portal.read().clone();
    Json(json!({
        "endpoint": cfg.endpoint,
        "port": cfg.port,
        "configured": cfg.endpoint.is_some(),
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortalUpdateRequest {
    endpoint: String,
    port: u16,
}

/// `PUT /api/v1/billing/consumption/portal` — admin updates the client-facing
/// proxy endpoint and port without editing controller.json or restarting.
async fn put_portal(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Json(body): Json<PortalUpdateRequest>,
) -> Result<Json<Value>, ApiError> {
    if let Err(e) = require(&actor, BillingRole::Admin) {
        audit(
            &state,
            &actor.id,
            "billing.consumption.portal.update",
            "portal",
            e.1,
            None,
        );
        return Err(e);
    }
    let next = PortalConfig {
        endpoint: Some(body.endpoint.trim().to_owned()),
        port: body.port,
    };
    if let Err(err) = next.validate() {
        audit(
            &state,
            &actor.id,
            "billing.consumption.portal.update",
            "portal",
            "invalid_portal_config",
            Some(json!({"error": err})),
        );
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_portal_config"));
    }
    if let Some(path) = &state.portal_file {
        if let Err(err) = next.save(path) {
            audit(
                &state,
                &actor.id,
                "billing.consumption.portal.update",
                "portal",
                "storage_error",
                Some(json!({"error": err})),
            );
            return Err(ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "portal_config_storage_error",
            ));
        }
    }
    let previous = {
        let mut guard = state.portal.write();
        std::mem::replace(&mut *guard, next.clone())
    };
    audit(
        &state,
        &actor.id,
        "billing.consumption.portal.update",
        "portal",
        "ok",
        Some(json!({
            "previous_endpoint": previous.endpoint,
            "previous_port": previous.port,
            "endpoint": next.endpoint,
            "port": next.port,
        })),
    );
    Ok(Json(json!({
        "endpoint": next.endpoint,
        "port": next.port,
        "configured": true,
    })))
}

/// `POST /api/v1/billing/invites` — admin issues a one-time invite code.
async fn post_invite_issue(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Json(body): Json<NewInvite>,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Admin)?;
    if let Some(account_id) = &body.account_id {
        let accounts = state.accounts.snapshot();
        let account = accounts
            .find_account(account_id)
            .ok_or(ApiError(StatusCode::BAD_REQUEST, "account_not_found"))?;
        if account.owner_id != body.owner_id || account.subject_id != body.subject_id {
            return Err(ApiError(StatusCode::BAD_REQUEST, "account_owner_mismatch"));
        }
    }
    let (code, invite) = issue_invite(state.invites.as_ref(), body, &actor.id, now_ms())
        .map_err(|err| ApiError(StatusCode::BAD_REQUEST, err.code()))?;
    audit_to(
        &state.audit,
        &actor.id,
        "billing.invite.issue",
        &invite.code_hash,
        "ok",
        Some(json!({
            "owner_id": invite.owner_id,
            "subject_id": invite.subject_id,
            "account_id": invite.account_id,
            "expires_ts_ms": invite.expires_ts_ms,
            "max_uses": invite.max_uses,
            "gateway_id": invite.bootstrap.gateway_id,
        })),
    );
    Ok(Json(json!({
        "invite_code": code,
        "code_hash": invite.code_hash,
        "invite": invite,
    })))
}

/// `GET /api/v1/billing/invites` — viewer lists redacted invites (hash only).
async fn get_invites(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Viewer)?;
    Ok(Json(json!({ "invites": state.invites.list() })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeInviteRequest {
    reason: String,
}

/// `POST /api/v1/billing/invites/{code_hash}/revoke` — admin revokes an invite.
async fn post_invite_revoke(
    State(state): State<BillingApiState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(code_hash): Path<String>,
    Json(body): Json<RevokeInviteRequest>,
) -> Result<Json<Value>, ApiError> {
    require(&actor, BillingRole::Admin)?;
    let invite = revoke_invite(
        state.invites.as_ref(),
        &code_hash,
        &body.reason,
        &actor.id,
        now_ms(),
    )
    .map_err(|err| invite_error(&err))?;
    audit_to(
        &state.audit,
        &actor.id,
        "billing.invite.revoke",
        &code_hash,
        "ok",
        Some(json!({ "reason": body.reason, "uses": invite.uses })),
    );
    Ok(Json(json!({ "invite": invite })))
}

// ---------------------------------------------------------------------------
// P2-1: internal ingest surface for gateway processes that own no ledger.
//
// In-process gateways write the WAL through `BillingSink` directly. Gateways
// deployed separately from the controller settle over these endpoints using a
// dedicated ingest token, separate from the SEC-03 RBAC token store. The
// router is only mounted when that token is configured (fail-closed).
// ---------------------------------------------------------------------------

/// Hook for authenticating gateway ingest callers. A dedicated token is used
/// instead of the control-plane RBAC roles so a gateway token can never read
/// accounts, reconcile, adjust or scrape metrics.
pub trait BillingIngestAuth: Send + Sync {
    fn authenticate(&self, token: &str) -> bool;
    /// P3: per-edge token scoped to `POST .../ingest/edges/{edge_id}/egress`.
    fn authorize_egress_report(&self, _token: &str, _edge_id: &str) -> bool {
        false
    }
}

/// Shared state for the ingest router.
#[derive(Clone)]
pub struct BillingIngestState {
    pub ledger: Arc<Ledger>,
    pub auth: Arc<dyn BillingIngestAuth>,
    pub ownership: Arc<dyn BillingEdgeOwnership>,
    pub authenticity: Arc<dyn BillingEdgeAuthenticity>,
    pub audit: Arc<dyn BillingAudit>,
    /// Account store used for the consumer credential authorization feed and
    /// the C6 reserve-time revocation check.
    pub accounts: Arc<dyn AccountStore>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IngestReserveRequest {
    trace_id: String,
    credential_hash: String,
    hold: i64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IngestReleaseRequest {
    trace_id: String,
}

fn validate_trace_id(trace_id: &str) -> Result<(), ApiError> {
    if trace_id.trim().is_empty()
        || trace_id.len() > 128
        || trace_id.chars().any(char::is_whitespace)
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_trace_id"));
    }
    Ok(())
}

/// Only irreversible `cred_<hex>` identifiers may cross the wire; a caller
/// accidentally sending a plaintext credential is rejected (I7).
fn validate_credential_hash(hash: &str) -> Result<(), ApiError> {
    validate_consumer_credential_hash(hash)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_credential_hash"))
}

/// Machine-readable error codes for gateway clients. Kept distinct from the
/// human-readable messages of the RBAC surface.
fn ingest_error(err: &BillingError) -> ApiError {
    match err {
        BillingError::InvalidAmount(_) => ApiError(StatusCode::BAD_REQUEST, "invalid_amount"),
        BillingError::InsufficientPoints => ApiError(StatusCode::CONFLICT, "insufficient_points"),
        BillingError::Suspended(_) => ApiError(StatusCode::CONFLICT, "account_suspended"),
        BillingError::Duplicate(_) => ApiError(StatusCode::CONFLICT, "duplicate_billing_event"),
        BillingError::MissingReservation(_) | BillingError::ReservationConflict(_) => {
            ApiError(StatusCode::CONFLICT, "reservation_conflict")
        }
        BillingError::Invariant(_) => ApiError(StatusCode::BAD_REQUEST, "invariant_violation"),
        BillingError::RiskRejected(_) => ApiError(StatusCode::TOO_MANY_REQUESTS, "risk_rejected"),
        _ => ApiError(StatusCode::INTERNAL_SERVER_ERROR, "ledger_error"),
    }
}

async fn ingest_auth_middleware(
    State(state): State<BillingIngestState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);
    let authorized = match token {
        Some(token) if !token.is_empty() => {
            state.auth.authenticate(token)
                || req
                    .uri()
                    .path()
                    .strip_prefix("/api/v1/billing/ingest/edges/")
                    .and_then(|rest| rest.strip_suffix("/egress"))
                    .is_some_and(|edge_id| {
                        !edge_id.is_empty()
                            && !edge_id.contains('/')
                            && state.auth.authorize_egress_report(token, edge_id)
                    })
        }
        _ => false,
    };
    if authorized {
        next.run(req).await
    } else {
        ApiError(StatusCode::UNAUTHORIZED, "unauthorized").into_response()
    }
}

/// Outer ingest metrics layer (P2-6): records the final HTTP status after
/// authentication, so unauthorized attempts and validation/ledger failures
/// both feed `meow_billing_ingest_*` without touching handler signatures.
async fn ingest_metrics_middleware(
    State(state): State<BillingIngestState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let response = next.run(req).await;
    state
        .ledger
        .record_ingest_status(response.status().as_u16());
    response
}

/// `POST /api/v1/billing/ingest/reserve` — pre-dial point authorization.
async fn post_ingest_reserve(
    State(state): State<BillingIngestState>,
    Json(body): Json<IngestReserveRequest>,
) -> Result<Json<Value>, ApiError> {
    validate_trace_id(&body.trace_id)?;
    validate_credential_hash(&body.credential_hash)?;
    // C6: a revoked/disabled `self_issued` credential is rejected at the
    // controller even if a remote gateway still holds a stale snapshot.
    // Legacy `bound` credentials and static `authentication:` users keep the
    // pre-existing path unchanged (C8).
    let snap = state.accounts.snapshot();
    let is_self_issued = snap
        .consumer_credentials
        .iter()
        .any(|cred| cred.source == "self_issued" && cred.credential_hash == body.credential_hash);
    if is_self_issued
        && !snap.consumer_auth_snapshot().entries.iter().any(|entry| {
            entry.credential_hash == body.credential_hash
                && entry.proxy_user == body.credential_hash
        })
    {
        return Err(ApiError(StatusCode::CONFLICT, "credential_revoked"));
    }
    let ledger = Arc::clone(&state.ledger);
    let ts_ms = now_ms();
    tokio::task::spawn_blocking(move || {
        ledger
            .reserve(&body.trace_id, &body.credential_hash, body.hold, ts_ms)
            .map_err(|e| ingest_error(&e))
    })
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "ledger task failed"))??;
    Ok(Json(json!({"reserved": true})))
}

/// `POST /api/v1/billing/ingest/finalize` — idempotent settlement by
/// `trace_id`. A duplicate returns 200 with `settled: false` so at-least-once
/// gateway retries drain cleanly.
async fn post_ingest_finalize(
    State(state): State<BillingIngestState>,
    Json(event): Json<BillingEvent>,
) -> Result<Json<Value>, ApiError> {
    validate_trace_id(&event.trace_id)?;
    validate_credential_hash(&event.credential_hash)?;
    let ledger = Arc::clone(&state.ledger);
    let settled = tokio::task::spawn_blocking(move || {
        ledger
            .finalize(&event)
            .map(|settlement| settlement.is_some())
            .map_err(|e| ingest_error(&e))
    })
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "ledger task failed"))??;
    Ok(Json(json!({"accepted": true, "settled": settled})))
}

/// `POST /api/v1/billing/ingest/release` — idempotent hold release.
async fn post_ingest_release(
    State(state): State<BillingIngestState>,
    Json(body): Json<IngestReleaseRequest>,
) -> Result<Json<Value>, ApiError> {
    validate_trace_id(&body.trace_id)?;
    let ledger = Arc::clone(&state.ledger);
    let ts_ms = now_ms();
    let released = tokio::task::spawn_blocking(move || {
        ledger
            .release(&body.trace_id, ts_ms)
            .map_err(|e| ingest_error(&e))
    })
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "ledger task failed"))??;
    Ok(Json(json!({"released": released})))
}

/// `GET /api/v1/billing/ingest/edges/authorized` — the dispatchable edge
/// set for remote gateways (P2-2). Gateways poll this with the ingest token
/// and exclude any other edge from pool selection; revocation is visible on
/// the next poll.
async fn get_ingest_authorized_edges(State(state): State<BillingIngestState>) -> Json<Value> {
    let policy = state.authenticity.policy();
    let accounts = state.accounts.snapshot();
    let edges: Vec<_> = state
        .ownership
        .authorized()
        .into_iter()
        .filter(|edge| {
            !accounts.household_paused(edge)
                && !accounts.group_paused(edge)
                && !accounts.edge_holds.iter().any(|h| h.matches(edge))
        })
        .filter(|record| state.authenticity.is_eligible(&record.edge_id))
        .collect();
    Json(json!({
        "edges": edges,
        "blocked_domains": policy.blocked_domains,
        "require_verification": policy.require_verification,
        "terms_version": policy.terms_version,
    }))
}

/// `GET /api/v1/billing/ingest/consumer-credentials` — the active consumer
/// credential authorization set (P0-1). Gateways poll this with the ingest
/// token and verify inbound proxy passwords against the domain-separated
/// digest; no plaintext password or keyed HMAC digest ever leaves the
/// controller.
async fn get_ingest_consumer_credentials(State(state): State<BillingIngestState>) -> Json<Value> {
    let snapshot = state.accounts.snapshot().consumer_auth_snapshot();
    Json(json!({
        "version": snapshot.version,
        "issued_ts_ms": snapshot.issued_ts_ms,
        "credentials": snapshot.entries,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EgressReportRequest {
    egress_ip: String,
}

/// `POST /api/v1/billing/ingest/edges/{edge_id}/egress` — gateway heartbeat
/// reporting the observed edge egress IP (P2-5). The controller resolves ASN
/// and network kind offline, records the redacted decision and returns the
/// eligibility view. Decisions are also written to the audit log with a
/// masked IP.
async fn post_ingest_edge_egress(
    State(state): State<BillingIngestState>,
    Path(edge_id): Path<String>,
    Json(body): Json<EgressReportRequest>,
) -> Result<Json<Value>, ApiError> {
    let ts_ms = now_ms();
    match state
        .authenticity
        .report(&edge_id, &body.egress_ip, "gateway-ingest", ts_ms)
    {
        Ok(edge) => {
            audit_to(
                &state.audit,
                "gateway-ingest",
                "billing.compliance.egress.report",
                &edge_id,
                "ok",
                Some(json!({
                    "egress_ip": edge.egress_ip,
                    "asn": edge.asn,
                    "network_kind": edge.network_kind,
                    "status": edge.status,
                    "reasons": edge.reasons,
                })),
            );
            Ok(Json(json!({"edge": edge})))
        }
        Err(err) => Err(audit_compliance_error(
            &state.audit,
            "gateway-ingest",
            "billing.compliance.egress.report",
            &edge_id,
            &err,
            None,
        )),
    }
}

/// Build the gateway ingest router. Not mounted by [`billing_router`]; the
/// controller merges it only when `billing.ingest_token` is configured.
pub fn billing_ingest_router(state: BillingIngestState) -> Router {
    Router::new()
        .route(meow_common::geo::V2_PATH, get(crate::geo::authorized))
        .route("/api/v1/billing/ingest/reserve", post(post_ingest_reserve))
        .route(
            "/api/v1/billing/ingest/finalize",
            post(post_ingest_finalize),
        )
        .route("/api/v1/billing/ingest/release", post(post_ingest_release))
        .route(
            "/api/v1/billing/ingest/edges/authorized",
            get(get_ingest_authorized_edges),
        )
        .route(
            "/api/v1/billing/ingest/consumer-credentials",
            get(get_ingest_consumer_credentials),
        )
        .route(
            "/api/v1/billing/ingest/edges/{edge_id}/egress",
            post(post_ingest_edge_egress),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            ingest_auth_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            ingest_metrics_middleware,
        ))
        .with_state(state)
}
