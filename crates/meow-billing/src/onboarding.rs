//! P3 edge onboarding: one-time invites and "one account, one wallet, dual
//! role" identity binding (spec `docs/specs/edge-onboarding-plan.md`).
//!
//! Invite codes are high-entropy bearer secrets: only their SHA-256 digest is
//! stored, never the plaintext. A successful join atomically (as far as the
//! injected durable stores allow, and idempotently on retry) completes owner
//! agreement acceptance, versioned terms acceptance, identity-graph linking
//! (owner / edge / consumer credential → one subject) and the first egress
//! compliance classification. Conflicts fail closed.

use std::collections::HashMap;

use parking_lot::RwLock;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::api::{
    AuthenticityControlError, BillingAudit, BillingAuditRecord, BillingEdgeAuthenticity,
    BillingEdgeOwnership, BillingRiskControl, EdgeOwnerError, RiskControlError,
};
use crate::authenticity::EdgeEligibilityView;

/// Mirrors `meow-control-plane::ownership::CURRENT_AGREEMENT_VERSION`.
pub const CURRENT_EDGE_AGREEMENT_VERSION: &str = "residential-edge-v1";
pub const INVITE_CODE_PREFIX: &str = "inv-";
pub const WALLET_TOKEN_PREFIX: &str = "wlt-";
pub const INVITE_CODE_BYTES: usize = 18;
pub const DEFAULT_INVITE_TTL_SECS: u64 = 3600;
pub const MAX_INVITE_TTL_SECS: u64 = 30 * 86_400;
pub const MAX_INVITE_USES: u32 = 100;
pub const MAX_RELAY_URLS: usize = 8;
pub const MAX_TEXT_LEN: usize = 4096;
pub const JOIN_ACTOR: &str = "edge-join";

pub(crate) fn generate_secret_code(prefix: &str) -> String {
    let mut bytes = [0u8; INVITE_CODE_BYTES];
    rand::rng().fill_bytes(&mut bytes);
    let mut code = String::with_capacity(prefix.len() + bytes.len() * 2);
    code.push_str(prefix);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(code, "{byte:02x}");
    }
    code
}

/// Generate a 144-bit invite code (`inv-<36 lowercase hex>`).
pub fn generate_invite_code() -> String {
    generate_secret_code(INVITE_CODE_PREFIX)
}

/// Generate a per-edge egress reporting token (`rpt-<36 lowercase hex>`).
pub fn generate_report_token() -> String {
    generate_secret_code("rpt-")
}

/// Generate a read-only wallet token for the desktop GUI (`wlt-<36 hex>`).
pub fn generate_wallet_token() -> String {
    generate_secret_code(WALLET_TOKEN_PREFIX)
}

/// SHA-256 digest of an invite code, hex-encoded. The only form persisted.
pub fn hash_invite_code(code: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(code.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn validate_endpoint_id(edge_id: &str) -> bool {
    edge_id.len() == 64
        && edge_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn validate_invite_code(code: &str) -> bool {
    let Some(hex) = code.strip_prefix(INVITE_CODE_PREFIX) else {
        return false;
    };
    hex.len() == INVITE_CODE_BYTES * 2 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Bootstrap information delivered to the edge after a successful join.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteBootstrap {
    pub gateway_id: String,
    #[serde(default)]
    pub relay_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tos_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_text: Option<String>,
}

impl InviteBootstrap {
    pub fn validate(&self) -> Result<(), InviteError> {
        if !validate_endpoint_id(&self.gateway_id) {
            return Err(InviteError::Invalid(
                "bootstrap.gateway_id must be 64 lowercase hex",
            ));
        }
        if self.relay_urls.len() > MAX_RELAY_URLS {
            return Err(InviteError::Invalid("bootstrap.relay_urls exceeds limit"));
        }
        for url in &self.relay_urls {
            let valid = url
                .strip_prefix("https://")
                .or_else(|| url.strip_prefix("wss://"))
                .is_some_and(|rest| !rest.is_empty() && rest.contains('.'));
            if !valid || url.len() > MAX_TEXT_LEN {
                return Err(InviteError::Invalid("invalid bootstrap relay URL"));
            }
        }
        for text in [&self.tos_url, &self.consent_text].into_iter().flatten() {
            if text.len() > MAX_TEXT_LEN || text.chars().any(char::is_control) {
                return Err(InviteError::Invalid("bootstrap text is invalid"));
            }
        }
        Ok(())
    }
}

/// Hashed per-edge token authorizing only `POST .../ingest/edges/{edge_id}/egress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportToken {
    pub token_hash: String,
    pub edge_id: String,
}

/// Persisted invite record; the plaintext code is never stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invite {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_device: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub android_binding: bool,
    pub code_hash: String,
    pub owner_id: String,
    pub subject_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_id: Option<String>,
    pub bootstrap: InviteBootstrap,
    pub agreement_version: String,
    pub created_ts_ms: u64,
    pub expires_ts_ms: u64,
    pub max_uses: u32,
    pub uses: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_ts_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_reason: Option<String>,
    #[serde(default)]
    pub joined_edges: Vec<String>,
    #[serde(default)]
    pub report_tokens: Vec<ReportToken>,
    /// Hash of the read-only wallet token handed to the desktop GUI on join.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet_token_hash: Option<String>,
}

impl Invite {
    pub fn is_active(&self, ts_ms: u64) -> bool {
        self.revoked_ts_ms.is_none() && ts_ms < self.expires_ts_ms && self.uses < self.max_uses
    }
}

/// Redacted invite view returned by admin listing (never includes a code).
pub type InviteView = Invite;

/// Scope granted by a read-only wallet token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletScope {
    pub owner_id: String,
    pub subject_id: String,
}

/// Durable invite storage hook. The controller persists to
/// `billing.invites_file` (0700 dir / 0600 file / atomic rewrite).
pub trait InviteStore: Send + Sync {
    fn insert(&self, invite: Invite) -> Result<(), String>;
    fn get(&self, code_hash: &str) -> Option<Invite>;
    fn update(&self, invite: Invite) -> Result<(), String>;
    fn list(&self) -> Vec<Invite>;

    /// Resolve a read-only wallet token digest to its owner/subject scope.
    /// A revoked invite immediately invalidates its wallet token.
    fn wallet_scope(&self, token_hash: &str) -> Option<WalletScope> {
        self.list()
            .into_iter()
            .find(|invite| {
                invite.revoked_ts_ms.is_none()
                    && invite.wallet_token_hash.as_deref() == Some(token_hash)
            })
            .map(|invite| WalletScope {
                owner_id: invite.owner_id,
                subject_id: invite.subject_id,
            })
    }

    /// Verify a per-edge egress report token digest is bound to `edge_id`.
    fn verify_report_token(&self, token_hash: &str, edge_id: &str) -> bool {
        self.list().iter().any(|invite| {
            invite
                .report_tokens
                .iter()
                .any(|t| t.token_hash == token_hash && t.edge_id == edge_id)
        })
    }
}

/// In-memory invite store (tests / single-process deployments).
#[derive(Default)]
pub struct MemoryInviteStore {
    inner: RwLock<HashMap<String, Invite>>,
}

impl MemoryInviteStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl InviteStore for MemoryInviteStore {
    fn insert(&self, invite: Invite) -> Result<(), String> {
        let mut inner = self.inner.write();
        if inner.contains_key(&invite.code_hash) {
            return Err("duplicate invite code hash".into());
        }
        inner.insert(invite.code_hash.clone(), invite);
        Ok(())
    }

    fn get(&self, code_hash: &str) -> Option<Invite> {
        self.inner.read().get(code_hash).cloned()
    }

    fn update(&self, invite: Invite) -> Result<(), String> {
        let mut inner = self.inner.write();
        if !inner.contains_key(&invite.code_hash) {
            return Err("invite not found".into());
        }
        inner.insert(invite.code_hash.clone(), invite);
        Ok(())
    }

    fn list(&self) -> Vec<Invite> {
        let mut out: Vec<_> = self.inner.read().values().cloned().collect();
        out.sort_by(|a, b| a.code_hash.cmp(&b.code_hash));
        out
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewInvite {
    pub owner_id: String,
    pub subject_id: String,
    #[serde(default)]
    pub credential_hash: Option<String>,
    /// Direct natural-person account attribution; skips legacy claim.
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub edge_id: Option<String>,
    pub bootstrap: InviteBootstrap,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub max_uses: Option<u32>,
    #[serde(default)]
    pub agreement_version: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinRequest {
    pub invite_code: String,
    pub endpoint_id: String,
    #[serde(default)]
    pub egress_ip: Option<String>,
    pub owner_consent: String,
    pub accepts_tos: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct JoinResponse {
    pub edge_id: String,
    pub owner_id: String,
    pub subject_id: String,
    pub agreement_version: String,
    pub terms_version: String,
    pub bootstrap: InviteBootstrap,
    /// Per-edge token authorizing only egress IP reports (never ingest reserve/finalize).
    pub report_token: String,
    /// Read-only token for the desktop GUI wallet summary (rotated on rejoin).
    pub wallet_token: String,
    /// Account directly attributed by the issuing invite, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    pub edge: Option<EdgeEligibilityView>,
    pub already_joined: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InviteError {
    Invalid(&'static str),
    NotFound,
    Revoked,
    Expired,
    Exhausted,
    Conflict(&'static str),
    Storage(String),
}

impl InviteError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "invalid_invite_request",
            Self::NotFound => "invite_not_found",
            Self::Revoked => "invite_revoked",
            Self::Expired => "invite_expired",
            Self::Exhausted => "invite_exhausted",
            Self::Conflict(_) => "onboarding_conflict",
            Self::Storage(_) => "onboarding_storage_error",
        }
    }

    pub fn status(&self) -> u16 {
        match self {
            Self::Invalid(_) => 400,
            Self::NotFound => 404,
            Self::Revoked | Self::Expired | Self::Exhausted => 410,
            Self::Conflict(_) => 409,
            Self::Storage(_) => 500,
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::Invalid(msg) | Self::Conflict(msg) => (*msg).to_owned(),
            Self::Storage(msg) => msg.clone(),
            other => other.code().to_owned(),
        }
    }
}

/// Issue a new invite; returns `(plaintext_code, persisted_invite)`. The
/// plaintext is returned to the caller exactly once.
pub fn issue_invite(
    store: &dyn InviteStore,
    req: NewInvite,
    actor: &str,
    ts_ms: u64,
) -> Result<(String, Invite), InviteError> {
    issue_scoped(store, req, actor, ts_ms, InviteScope::General)
}

#[derive(Clone, Copy)]
pub(crate) enum InviteScope {
    General,
    Personal,
    Android,
}

pub(crate) fn issue_scoped(
    store: &dyn InviteStore,
    req: NewInvite,
    actor: &str,
    ts_ms: u64,
    scope: InviteScope,
) -> Result<(String, Invite), InviteError> {
    if !validate_identifier(&req.owner_id)
        || !validate_identifier(&req.subject_id)
        || !validate_identifier(actor)
    {
        return Err(InviteError::Invalid(
            "invalid owner_id, subject_id or actor",
        ));
    }
    if let Some(cred) = &req.credential_hash {
        if !validate_identifier(cred) || !cred.starts_with("cred_") {
            return Err(InviteError::Invalid("credential_hash must be cred_<hex>"));
        }
    }
    if let Some(account) = &req.account_id {
        if !validate_identifier(account) || !account.starts_with("acct_") {
            return Err(InviteError::Invalid("account_id must be acct_<hex>"));
        }
    }
    if let Some(edge) = &req.edge_id {
        if !validate_endpoint_id(edge) {
            return Err(InviteError::Invalid("edge_id must be 64 lowercase hex"));
        }
    }
    req.bootstrap.validate()?;
    let ttl_secs = req.ttl_secs.unwrap_or(DEFAULT_INVITE_TTL_SECS);
    if ttl_secs == 0 || ttl_secs > MAX_INVITE_TTL_SECS {
        return Err(InviteError::Invalid("ttl_secs must be 1..=2592000"));
    }
    let max_uses = req.max_uses.unwrap_or(1);
    if max_uses == 0 || max_uses > MAX_INVITE_USES {
        return Err(InviteError::Invalid("max_uses must be 1..=100"));
    }
    let agreement_version = req
        .agreement_version
        .unwrap_or_else(|| CURRENT_EDGE_AGREEMENT_VERSION.to_owned());
    if agreement_version != CURRENT_EDGE_AGREEMENT_VERSION {
        return Err(InviteError::Invalid("unsupported agreement_version"));
    }
    let code = generate_invite_code();
    let invite = Invite {
        own_device: !matches!(scope, InviteScope::General),
        android_binding: matches!(scope, InviteScope::Android),
        code_hash: hash_invite_code(&code),
        owner_id: req.owner_id,
        subject_id: req.subject_id,
        credential_hash: req.credential_hash,
        account_id: req.account_id,
        edge_id: req.edge_id,
        bootstrap: req.bootstrap,
        agreement_version,
        created_ts_ms: ts_ms,
        expires_ts_ms: ts_ms.saturating_add(ttl_secs * 1000),
        max_uses,
        uses: 0,
        revoked_ts_ms: None,
        revoked_reason: None,
        joined_edges: Vec::new(),
        report_tokens: Vec::new(),
        wallet_token_hash: None,
    };
    store.insert(invite.clone()).map_err(InviteError::Storage)?;
    Ok((code, invite))
}

/// Revoke an invite by its stored digest. Idempotent.
pub fn revoke_invite(
    store: &dyn InviteStore,
    code_hash: &str,
    reason: &str,
    actor: &str,
    ts_ms: u64,
) -> Result<Invite, InviteError> {
    if !validate_identifier(actor)
        || reason.len() > MAX_TEXT_LEN
        || reason.chars().any(char::is_control)
    {
        return Err(InviteError::Invalid("invalid actor or reason"));
    }
    let mut invite = store.get(code_hash).ok_or(InviteError::NotFound)?;
    if invite.revoked_ts_ms.is_none() {
        invite.revoked_ts_ms = Some(ts_ms);
        invite.revoked_reason = Some(reason.to_owned());
        store.update(invite.clone()).map_err(InviteError::Storage)?;
    }
    Ok(invite)
}

fn check_identity_conflicts(
    risk: &dyn BillingRiskControl,
    invite: &Invite,
) -> Result<(), InviteError> {
    for (kind, value) in [
        ("owner", invite.owner_id.as_str()),
        ("edge", invite.edge_id.as_deref().unwrap_or("")),
        (
            "credential",
            invite.credential_hash.as_deref().unwrap_or(""),
        ),
    ] {
        if value.is_empty() {
            continue;
        }
        for link in risk.list() {
            if link.kind == kind && link.value == value && link.subject_id != invite.subject_id {
                return Err(InviteError::Conflict("identity subject conflict"));
            }
        }
    }
    Ok(())
}

/// Complete onboarding in one call: validate the invite and explicit consent,
/// bind owner agreement, versioned terms and identity subject, report the first
/// egress IP, and consume one invite use. Idempotent for repeated joins of the
/// same edge; conflicts fail closed.
#[allow(clippy::too_many_arguments)]
pub fn complete_join(
    invites: &dyn InviteStore,
    ownership: &dyn BillingEdgeOwnership,
    risk: &dyn BillingRiskControl,
    authenticity: &dyn BillingEdgeAuthenticity,
    audit: &dyn BillingAudit,
    req: &JoinRequest,
    ts_ms: u64,
) -> Result<JoinResponse, InviteError> {
    complete_scoped_join(
        invites,
        ownership,
        risk,
        authenticity,
        audit,
        req,
        ts_ms,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn complete_scoped_join(
    invites: &dyn InviteStore,
    ownership: &dyn BillingEdgeOwnership,
    risk: &dyn BillingRiskControl,
    authenticity: &dyn BillingEdgeAuthenticity,
    audit: &dyn BillingAudit,
    req: &JoinRequest,
    ts_ms: u64,
    android_terms: Option<&str>,
) -> Result<JoinResponse, InviteError> {
    let android = android_terms.is_some();
    if !validate_invite_code(&req.invite_code) {
        return Err(InviteError::Invalid("invalid invite_code format"));
    }
    if !validate_endpoint_id(&req.endpoint_id) {
        return Err(InviteError::Invalid("endpoint_id must be 64 lowercase hex"));
    }
    if req.owner_consent.trim().is_empty()
        || req.owner_consent.len() > 128
        || req.owner_consent.chars().any(char::is_control)
        || !req.accepts_tos
    {
        return Err(InviteError::Invalid(
            "explicit owner_consent and accepts_tos are required",
        ));
    }
    if let Some(ip) = &req.egress_ip {
        if ip.len() > 64 || ip.chars().any(char::is_control) {
            return Err(InviteError::Invalid("invalid egress_ip"));
        }
    }

    // Serialize redemption in the controller process through the ownership write.
    static PERSONAL_JOIN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let digest = hash_invite_code(&req.invite_code);
    let mut invite = invites.get(&digest).ok_or(InviteError::NotFound)?;
    if invite.revoked_ts_ms.is_some() {
        return Err(InviteError::Revoked);
    }
    if invite.android_binding != android || (android && !invite.own_device) {
        return Err(InviteError::Conflict("incorrect device binding flow"));
    }
    let _claim = if invite.own_device {
        let guard = PERSONAL_JOIN
            .lock()
            .map_err(|_| InviteError::Conflict("binding unavailable"))?;
        invite = invites.get(&digest).ok_or(InviteError::NotFound)?;
        if invite.revoked_ts_ms.is_some() {
            return Err(InviteError::Revoked);
        }
        if invite.uses != 0
            || !invite.joined_edges.is_empty()
            || ownership.get(&req.endpoint_id).is_some()
        {
            return Err(InviteError::Conflict("device already registered"));
        }
        Some(guard)
    } else {
        None
    };
    let already_joined = invite.joined_edges.contains(&req.endpoint_id);
    // Idempotent re-join of an already-registered edge is allowed even after
    // the invite reached its use limit; onboarding a new edge is not.
    if !already_joined {
        if ts_ms >= invite.expires_ts_ms {
            return Err(InviteError::Expired);
        }
        if invite.uses >= invite.max_uses {
            return Err(InviteError::Exhausted);
        }
    }
    if invite
        .edge_id
        .as_deref()
        .is_some_and(|pinned| pinned != req.endpoint_id)
    {
        return Err(InviteError::Conflict("endpoint_id does not match invite"));
    }
    if let Some(existing) = ownership.get(&req.endpoint_id) {
        // A spent invite may retry an active enrollment, never undo opt-out.
        if !existing.active && already_joined {
            return Err(InviteError::Revoked);
        }
        if existing.owner_id != invite.owner_id {
            return Err(InviteError::Conflict(
                "edge already owned by another account",
            ));
        }
    }
    let terms_version = authenticity.policy().terms_version;
    if android_terms.is_some_and(|accepted| {
        accepted != terms_version
            || invite.agreement_version != CURRENT_EDGE_AGREEMENT_VERSION
            || invite.edge_id.as_ref() != Some(&req.endpoint_id)
    }) {
        return Err(InviteError::Conflict(
            "invalid Android invitation or changed terms",
        ));
    }
    check_identity_conflicts(risk, &invite)?;

    if let Err(err) = ownership.bind(
        &req.endpoint_id,
        &invite.owner_id,
        &invite.agreement_version,
        JOIN_ACTOR,
        ts_ms,
    ) {
        return Err(match err {
            EdgeOwnerError::Invalid(_) => InviteError::Invalid("invalid ownership request"),
            EdgeOwnerError::NotFound => InviteError::NotFound,
            EdgeOwnerError::Storage(msg) => InviteError::Storage(msg),
        });
    }

    let links: Vec<(&str, &str)> = [
        ("owner", invite.owner_id.as_str()),
        ("edge", req.endpoint_id.as_str()),
        (
            "credential",
            invite.credential_hash.as_deref().unwrap_or(""),
        ),
    ]
    .into_iter()
    .filter(|(_, value)| !value.is_empty())
    .collect();
    for (kind, value) in links {
        if let Err(err) = risk.link(&invite.subject_id, kind, value, JOIN_ACTOR, ts_ms) {
            return Err(match err {
                RiskControlError::Invalid(_) => InviteError::Invalid("invalid identity link"),
                RiskControlError::Conflict => InviteError::Conflict("identity subject conflict"),
                RiskControlError::NotFound => InviteError::NotFound,
                RiskControlError::Storage(msg) => InviteError::Storage(msg),
            });
        }
    }

    if let Err(err) = authenticity.accept_terms(&req.endpoint_id, &terms_version, JOIN_ACTOR, ts_ms)
    {
        return Err(match err {
            AuthenticityControlError::Invalid(_) => InviteError::Invalid("invalid terms version"),
            AuthenticityControlError::NotFound => InviteError::NotFound,
            AuthenticityControlError::Storage(msg) => InviteError::Storage(msg),
        });
    }

    let edge_view = match &req.egress_ip {
        Some(ip) => match authenticity.report(&req.endpoint_id, ip, JOIN_ACTOR, ts_ms) {
            Ok(view) => Some(view),
            Err(err) => {
                return Err(match err {
                    AuthenticityControlError::Invalid(_) => {
                        InviteError::Invalid("invalid egress_ip")
                    }
                    AuthenticityControlError::NotFound => InviteError::NotFound,
                    AuthenticityControlError::Storage(msg) => InviteError::Storage(msg),
                })
            }
        },
        None => authenticity.record(&req.endpoint_id),
    };

    // Android bindings convey no right to report egress or access wallets.
    let (report_token, wallet_token) = if android {
        (String::new(), String::new())
    } else {
        // Issue a fresh per-edge egress-report token on every join; only its hash
        // is persisted, so a re-join rotates the previous token.
        let report_token = generate_report_token();
        invite
            .report_tokens
            .retain(|t| t.edge_id != req.endpoint_id);
        invite.report_tokens.push(ReportToken {
            token_hash: hash_invite_code(&report_token),
            edge_id: req.endpoint_id.clone(),
        });
        // Rotate the read-only wallet token on every join; only its digest is
        // persisted, so the plaintext lives solely in the local edge.json.
        let wallet_token = generate_wallet_token();
        invite.wallet_token_hash = Some(hash_invite_code(&wallet_token));
        (report_token, wallet_token)
    };
    if !already_joined {
        invite.uses = invite.uses.saturating_add(1);
        invite.joined_edges.push(req.endpoint_id.clone());
    }
    invites
        .update(invite.clone())
        .map_err(InviteError::Storage)?;
    audit.append(BillingAuditRecord {
        actor: JOIN_ACTOR.into(),
        action: "billing.edge.join".into(),
        target: req.endpoint_id.clone(),
        result: "ok".into(),
        diff: Some(json!({
            "owner_id": invite.owner_id,
            "subject_id": invite.subject_id,
            "agreement_version": invite.agreement_version,
            "terms_version": terms_version,
            "already_joined": already_joined,
            "reported_egress": req.egress_ip.is_some(),
            "eligibility": edge_view.as_ref().map(|e| e.status),
        })),
    });
    Ok(JoinResponse {
        edge_id: req.endpoint_id.clone(),
        owner_id: invite.owner_id,
        subject_id: invite.subject_id,
        agreement_version: invite.agreement_version,
        terms_version,
        bootstrap: invite.bootstrap,
        report_token,
        wallet_token,
        account_id: invite.account_id,
        edge: edge_view,
        already_joined,
    })
}

/// Redact an invite error into a short audit diff (no secrets, no raw IP).
pub fn invite_audit_diff(err: &InviteError) -> Value {
    json!({ "error": err.code() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::EdgeOwnershipView;
    use crate::authenticity::{EdgeAuthenticityStore, NetworkDirectory};
    use crate::risk::{IdentityGraph, IdentityLink};
    use std::sync::Arc;

    #[derive(Default)]
    struct StubOwnership {
        edges: RwLock<HashMap<String, EdgeOwnershipView>>,
    }

    impl BillingEdgeOwnership for StubOwnership {
        fn bind(
            &self,
            edge_id: &str,
            owner_id: &str,
            agreement_version: &str,
            actor: &str,
            ts_ms: u64,
        ) -> Result<EdgeOwnershipView, EdgeOwnerError> {
            let mut edges = self.edges.write();
            if let Some(prev) = edges.get(edge_id) {
                if prev.owner_id != owner_id {
                    return Err(EdgeOwnerError::Invalid("owner conflict"));
                }
                return Ok(prev.clone());
            }
            let view = EdgeOwnershipView {
                edge_id: edge_id.into(),
                owner_id: owner_id.into(),
                agreement_version: agreement_version.into(),
                accepted_ts_ms: ts_ms,
                accepted_by: actor.into(),
                active: true,
                revoked_ts_ms: None,
                revoked_by: None,
                revoke_reason: None,
            };
            edges.insert(edge_id.into(), view.clone());
            Ok(view)
        }

        fn revoke(
            &self,
            _edge_id: &str,
            _actor: &str,
            _reason: &str,
            _ts_ms: u64,
        ) -> Result<EdgeOwnershipView, EdgeOwnerError> {
            Err(EdgeOwnerError::NotFound)
        }

        fn get(&self, edge_id: &str) -> Option<EdgeOwnershipView> {
            self.edges.read().get(edge_id).cloned()
        }

        fn list(&self) -> Vec<EdgeOwnershipView> {
            self.edges.read().values().cloned().collect()
        }

        fn history(&self, _edge_id: &str) -> Vec<crate::api::EdgeOwnershipChange> {
            Vec::new()
        }

        fn authorized(&self) -> Vec<EdgeOwnershipView> {
            self.list()
        }
    }

    struct StubRisk(IdentityGraph);

    impl BillingRiskControl for StubRisk {
        fn link(
            &self,
            subject_id: &str,
            kind: &str,
            value: &str,
            actor: &str,
            ts_ms: u64,
        ) -> Result<IdentityLink, RiskControlError> {
            self.0
                .link(subject_id, kind, value, actor, ts_ms)
                .map_err(Into::into)
        }

        fn unlink(
            &self,
            subject_id: &str,
            kind: &str,
            value: &str,
        ) -> Result<IdentityLink, RiskControlError> {
            self.0.unlink(subject_id, kind, value).map_err(Into::into)
        }

        fn list(&self) -> Vec<IdentityLink> {
            self.0.snapshot().links
        }
    }

    #[derive(Default)]
    struct StubAudit(RwLock<Vec<BillingAuditRecord>>);

    impl BillingAudit for StubAudit {
        fn append(&self, record: BillingAuditRecord) {
            self.0.write().push(record);
        }
    }

    struct Harness {
        invites: MemoryInviteStore,
        ownership: StubOwnership,
        risk: StubRisk,
        authenticity: EdgeAuthenticityStore,
        audit: StubAudit,
    }

    impl Harness {
        fn new() -> Self {
            let directory =
                NetworkDirectory::from_entries(Vec::new()).expect("empty network table");
            Self {
                invites: MemoryInviteStore::new(),
                ownership: StubOwnership::default(),
                risk: StubRisk(IdentityGraph::new()),
                authenticity: EdgeAuthenticityStore::permissive(Arc::new(directory)),
                audit: StubAudit::default(),
            }
        }

        fn join(&self, req: &JoinRequest, ts_ms: u64) -> Result<JoinResponse, InviteError> {
            complete_join(
                &self.invites,
                &self.ownership,
                &self.risk,
                &self.authenticity,
                &self.audit,
                req,
                ts_ms,
            )
        }
    }

    fn bootstrap() -> InviteBootstrap {
        InviteBootstrap {
            gateway_id: "a".repeat(64),
            relay_urls: vec!["https://relay.example.com".into()],
            tos_url: None,
            consent_text: None,
        }
    }

    fn join_request(code: String, edge: &str) -> JoinRequest {
        JoinRequest {
            invite_code: code,
            endpoint_id: edge.into(),
            egress_ip: Some("203.0.113.10".into()),
            owner_consent: "self-owned".into(),
            accepts_tos: true,
        }
    }

    #[test]
    fn invite_code_is_high_entropy_and_hashed() {
        let a = generate_invite_code();
        let b = generate_invite_code();
        assert_ne!(a, b);
        assert!(validate_invite_code(&a));
        assert_eq!(a.len(), 4 + 36);
        let digest = hash_invite_code(&a);
        assert_eq!(digest.len(), 64);
        assert!(!digest.contains(&a));
        assert!(!validate_invite_code("inv-short"));
    }

    #[test]
    fn android_redemption_does_not_create_wallet_or_report_grants() {
        let h = Harness::new();
        let edge = "b".repeat(64);
        let (code, _) = issue_scoped(
            &h.invites,
            NewInvite {
                account_id: None,
                owner_id: "owner-a".into(),
                subject_id: "subject-a".into(),
                credential_hash: None,
                edge_id: Some(edge.clone()),
                bootstrap: bootstrap(),
                ttl_secs: Some(600),
                max_uses: Some(1),
                agreement_version: None,
            },
            "account-a",
            1000,
            InviteScope::Android,
        )
        .unwrap();
        let req = join_request(code, &edge);
        let terms = h.authenticity.policy().terms_version;
        let response = complete_scoped_join(
            &h.invites,
            &h.ownership,
            &h.risk,
            &h.authenticity,
            &h.audit,
            &req,
            2000,
            Some(&terms),
        )
        .unwrap();
        assert!(response.wallet_token.is_empty() && response.report_token.is_empty());
        let invite = &h.invites.list()[0];
        assert!(invite.wallet_token_hash.is_none() && invite.report_tokens.is_empty());
    }

    #[test]
    fn issue_and_join_bind_owner_terms_and_identity_subject() {
        let h = Harness::new();
        let (code, invite) = issue_invite(
            &h.invites,
            NewInvite {
                account_id: None,
                owner_id: "owner-a".into(),
                subject_id: "subject-a".into(),
                credential_hash: Some("cred_abcd1234".into()),
                edge_id: None,
                bootstrap: bootstrap(),
                ttl_secs: Some(600),
                max_uses: Some(1),
                agreement_version: None,
            },
            "admin-1",
            1000,
        )
        .expect("issue invite");
        assert_eq!(invite.uses, 0);
        assert_eq!(h.invites.list().len(), 1);

        let edge_id = "b".repeat(64);
        let response = h
            .join(&join_request(code.clone(), &edge_id), 2000)
            .expect("join succeeds");
        assert_eq!(response.edge_id, edge_id);
        assert_eq!(response.owner_id, "owner-a");
        assert_eq!(response.subject_id, "subject-a");
        assert_eq!(response.agreement_version, CURRENT_EDGE_AGREEMENT_VERSION);
        assert_eq!(
            response.terms_version,
            h.authenticity.policy().terms_version
        );
        assert!(!response.already_joined);
        assert_eq!(response.bootstrap.gateway_id, "a".repeat(64));
        assert!(response.report_token.starts_with("rpt-"));
        assert!(h
            .invites
            .verify_report_token(&hash_invite_code(&response.report_token), &edge_id));
        assert!(!h
            .invites
            .verify_report_token(&hash_invite_code(&response.report_token), &"0".repeat(64)));
        assert!(response.edge.is_some());

        // Dual-role: owner, edge, consumer credential all map to one subject.
        let links = h.risk.list();
        for (kind, value) in [
            ("owner", "owner-a"),
            ("edge", edge_id.as_str()),
            ("credential", "cred_abcd1234"),
        ] {
            assert!(links
                .iter()
                .any(|l| l.kind == kind && l.value == value && l.subject_id == "subject-a"));
        }
        assert!(h.authenticity.terms(&edge_id).is_some());
        assert_eq!(h.ownership.get(&edge_id).unwrap().owner_id, "owner-a");
        assert_eq!(h.invites.get(&invite.code_hash).unwrap().uses, 1);
        assert_eq!(h.audit.0.read().len(), 1);
        assert_eq!(h.audit.0.read()[0].action, "billing.edge.join");

        // Single-use invite cannot onboard a second edge.
        let err = h
            .join(&join_request(code, &"c".repeat(64)), 3000)
            .unwrap_err();
        assert_eq!(err, InviteError::Exhausted);
    }

    #[test]
    fn join_rejects_revoked_expired_conflict_and_missing_consent() {
        let h = Harness::new();
        let (code, invite) = issue_invite(
            &h.invites,
            NewInvite {
                account_id: None,
                owner_id: "owner-a".into(),
                subject_id: "subject-a".into(),
                credential_hash: None,
                edge_id: None,
                bootstrap: bootstrap(),
                ttl_secs: Some(100),
                max_uses: Some(2),
                agreement_version: None,
            },
            "admin-1",
            1000,
        )
        .unwrap();
        let edge = "d".repeat(64);

        let mut no_consent = join_request(code.clone(), &edge);
        no_consent.accepts_tos = false;
        assert_eq!(
            h.join(&no_consent, 1100).unwrap_err().code(),
            "invalid_invite_request"
        );

        revoke_invite(
            &h.invites,
            &invite.code_hash,
            "user revoked",
            "admin-1",
            1200,
        )
        .unwrap();
        assert_eq!(
            h.join(&join_request(code, &edge), 1300).unwrap_err(),
            InviteError::Revoked
        );

        let (code2, invite2) = issue_invite(
            &h.invites,
            NewInvite {
                account_id: None,
                owner_id: "owner-a".into(),
                subject_id: "subject-a".into(),
                credential_hash: None,
                edge_id: None,
                bootstrap: bootstrap(),
                ttl_secs: Some(100),
                max_uses: Some(2),
                agreement_version: None,
            },
            "admin-1",
            1000,
        )
        .unwrap();
        assert_eq!(
            h.join(&join_request(code2, &edge), 101_000).unwrap_err(),
            InviteError::Expired
        );

        let (code3, invite3) = issue_invite(
            &h.invites,
            NewInvite {
                account_id: None,
                owner_id: "owner-a".into(),
                subject_id: "subject-a".into(),
                credential_hash: None,
                edge_id: None,
                bootstrap: bootstrap(),
                ttl_secs: Some(1000),
                max_uses: Some(2),
                agreement_version: None,
            },
            "admin-1",
            1000,
        )
        .unwrap();
        assert!(
            !h.join(&join_request(code3.clone(), &edge), 1100)
                .unwrap()
                .already_joined
        );
        assert!(
            h.join(&join_request(code3, &edge), 1200)
                .unwrap()
                .already_joined
        );
        assert_eq!(h.invites.get(&invite3.code_hash).unwrap().uses, 1);
        assert_eq!(invite2.uses, 0);
        assert_eq!(invite.uses, 0);

        // Identity conflict: the consumer credential already belongs to another subject.
        h.risk
            .0
            .link(
                "subject-b",
                "credential",
                "cred_conflict123",
                "admin-1",
                1000,
            )
            .unwrap();
        let (code4, _) = issue_invite(
            &h.invites,
            NewInvite {
                account_id: None,
                owner_id: "owner-a".into(),
                subject_id: "subject-a".into(),
                credential_hash: Some("cred_conflict123".into()),
                edge_id: None,
                bootstrap: bootstrap(),
                ttl_secs: Some(1000),
                max_uses: Some(1),
                agreement_version: None,
            },
            "admin-1",
            1000,
        )
        .unwrap();
        assert_eq!(
            h.join(&join_request(code4, &"e".repeat(64)), 1300)
                .unwrap_err(),
            InviteError::Conflict("identity subject conflict")
        );
    }
}
