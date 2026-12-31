//! Unified account system (spec `docs/specs/account-system-design.md`, Phase A).
//!
//! Ordinary users never register, enter a one-time password, or memorize a
//! password: `POST /api/v1/billing/join` creates/links a natural-person account
//! from the invite's `owner_id`/`subject_id` and issues a per-device `dev-`
//! credential alongside the legacy `wlt-` token. To use the web portal from
//! another machine, an already-authorized device issues a short-lived,
//! single-use `pair-` pairing code which is exchanged for an `acc-` session.
//!
//! Contacts (email / phone) are optional and used only for notices and manual
//! recovery/appeals — never as a login factor. Neither the ledger nor the
//! identity graph stores personal data; contacts are kept only here as keyed
//! HMAC digests plus masked display text.

use hmac::{Hmac, Mac};
use meow_common::consumer_auth::{
    hash_inbound_proxy_pass, ConsumerAuthEntry, ConsumerAuthSnapshot, PROXY_PASS_PREFIX,
};
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::onboarding::generate_secret_code;

pub const ACCOUNT_STATE_VERSION: u32 = 1;
pub const ACCOUNT_ID_PREFIX: &str = "acct_";
pub const ACCESS_TOKEN_PREFIX: &str = "acc-";
pub const DEVICE_TOKEN_PREFIX: &str = "dev-";
pub const REFRESH_TOKEN_PREFIX: &str = "rfr-";
pub const PAIRING_CODE_PREFIX: &str = "pair-";
pub const CONSUMER_CREDENTIAL_PREFIX: &str = "cred_";

pub const MAX_CONSUMER_CREDENTIALS: usize = 10;

/// Scopes granted to a device-derived `acc-` token (desktop consumer mode).
/// Every other `/api/v1/account/*` endpoint is denied by default via
/// `AccountScope::allows`.
pub const DEVICE_SESSION_SCOPES: &[&str] = &[
    "account:me:read",
    "connection:read",
    "usage:read",
    "credentials:read",
    "credentials:write",
    "transfers:write",
    "notifications:read",
    "statements:read",
    "announcements:read",
    "terms:accept",
    "invites:read",
    "invites:write",
];

/// Minimal scope handed out while the account still needs to reaccept terms.
/// It can only call `POST /api/v1/account/terms/accept`.
pub const DEVICE_TERMS_ONLY_SCOPES: &[&str] = &["terms:accept"];

pub const CURRENT_PLATFORM_TERMS_VERSION: &str = "platform-v1";
pub const CURRENT_PRIVACY_VERSION: &str = "privacy-v1";

pub const ACCESS_TOKEN_TTL_MS: u64 = 900_000;
pub const REFRESH_TOKEN_TTL_MS: u64 = 30 * 86_400_000;
pub const PAIRING_CODE_TTL_MS: u64 = 600_000;
pub const MAX_ACTIVE_PAIRING_CODES: usize = 5;

/// Keyed digest of a contact identifier. HMAC (not plain SHA-256) prevents
/// offline dictionary enumeration of emails/phone numbers if the file leaks.
pub fn hash_contact(secret: &[u8], channel: &str, contact: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(channel.as_bytes());
    mac.update(b"\0");
    mac.update(contact.trim().to_ascii_lowercase().as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn generate_account_id() -> String {
    generate_secret_code(ACCOUNT_ID_PREFIX)
}

pub fn generate_access_token() -> String {
    generate_secret_code(ACCESS_TOKEN_PREFIX)
}

pub fn generate_refresh_token() -> String {
    generate_secret_code(REFRESH_TOKEN_PREFIX)
}

pub fn generate_device_token() -> String {
    generate_secret_code(DEVICE_TOKEN_PREFIX)
}

pub fn generate_pairing_code() -> String {
    generate_secret_code(PAIRING_CODE_PREFIX)
}

/// Generate an irreversible consumer credential identifier for self-service
/// consumption. It is an opaque `cred_<hex>` digest, never a plaintext secret.
pub fn generate_consumer_credential_hash() -> String {
    generate_secret_code(CONSUMER_CREDENTIAL_PREFIX)
}

/// Generate a 256-bit proxy password (`ps_<32 lowercase hex>`), shown to the
/// user exactly once at issue/rotation time and never persisted in plaintext.
pub fn generate_proxy_pass() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    format!("{PROXY_PASS_PREFIX}{}", hex::encode(bytes))
}

/// Keyed at-rest digest of a consumer proxy password. The gateway receives
/// only the domain-separated inbound digest, never this HMAC or the password.
pub fn hash_proxy_pass(secret: &[u8], password: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(b"consumer-proxy-pass\0");
    mac.update(password.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Only irreversible `cred_<hex>` identifiers may be bound or cross the wire;
/// a caller accidentally supplying a plaintext credential is rejected.
pub fn validate_consumer_credential_hash(hash: &str) -> Result<(), &'static str> {
    let suffix = hash.strip_prefix(CONSUMER_CREDENTIAL_PREFIX).unwrap_or("");
    if suffix.is_empty()
        || suffix.len() > 64
        || !suffix.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
    {
        return Err("invalid_credential_hash");
    }
    Ok(())
}

/// Validate and canonicalize an optional contact address; returns canonical form.
pub fn validate_contact(channel: &str, contact: &str) -> Result<String, &'static str> {
    let value = contact.trim();
    if value.is_empty()
        || value.len() > 254
        || value.chars().any(char::is_control)
        || value.chars().any(char::is_whitespace)
    {
        return Err("invalid contact");
    }
    match channel {
        "email" => {
            let (local, domain) = value.rsplit_once('@').ok_or("invalid contact")?;
            if local.is_empty()
                || local.len() > 64
                || domain.len() < 3
                || !domain.contains('.')
                || domain.starts_with('.')
                || domain.ends_with('.')
            {
                return Err("invalid contact");
            }
            Ok(value.to_ascii_lowercase())
        }
        "sms" => {
            let digits = value.strip_prefix('+').unwrap_or(value);
            if !value.starts_with('+')
                || digits.len() < 7
                || digits.len() > 15
                || !digits.bytes().all(|b| b.is_ascii_digit())
            {
                return Err("invalid contact");
            }
            Ok(value.to_owned())
        }
        _ => Err("unsupported channel"),
    }
}

/// Mask a contact for display in `/api/v1/account/me` and `/console`.
pub fn mask_contact(channel: &str, contact: &str) -> String {
    if channel == "email" {
        if let Some((local, domain)) = contact.rsplit_once('@') {
            let head: String = local.chars().take(1).collect();
            return format!("{head}***@{domain}");
        }
    }
    let tail: String = contact.chars().rev().take(3).collect();
    let tail: String = tail.chars().rev().collect();
    format!("***{tail}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contact {
    pub contact_id: String,
    pub channel: String,
    pub contact_hash: String,
    pub masked: String,
    /// Contacts are optional recovery/notice hints, not verified login factors.
    pub verified: bool,
    pub added_ts_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserAccount {
    pub account_id: String,
    pub owner_id: String,
    pub subject_id: String,
    #[serde(default)]
    pub contacts: Vec<Contact>,
    pub terms_version: Option<String>,
    pub terms_accepted_ts_ms: Option<u64>,
    pub created_ts_ms: u64,
    pub closed_ts_ms: Option<u64>,
    /// Digest of the legacy `wlt-` token used to claim this owner (audit only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_from_wallet_hash: Option<String>,
}

impl UserAccount {
    pub fn is_active(&self) -> bool {
        self.closed_ts_ms.is_none()
    }

    pub fn accepts_current_terms(&self) -> bool {
        self.terms_version.as_deref() == Some(CURRENT_PLATFORM_TERMS_VERSION)
    }
}

/// One-time invite attribution recorded when an account joins using an invite
/// issued by another account. Supports anti-abuse and future single-level
/// referral rewards; never stores plaintext invite codes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteAttribution {
    pub invited_account_id: String,
    pub inviter_account_id: String,
    pub invite_code_hash: String,
    pub joined_ts_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshSession {
    pub session_id: String,
    pub account_id: String,
    pub refresh_token_hash: String,
    pub access_token_hash: String,
    pub created_ts_ms: u64,
    pub access_expires_ts_ms: u64,
    pub refresh_expires_ts_ms: u64,
    pub revoked_ts_ms: Option<u64>,
}

impl RefreshSession {
    pub fn is_active(&self, ts_ms: u64) -> bool {
        self.revoked_ts_ms.is_none() && ts_ms < self.refresh_expires_ts_ms
    }
}

/// Short-lived, scope-restricted `acc-` session derived from an authorized
/// `dev-` device credential. Stored separately from browser `RefreshSession`
/// so the login-session list and single-session revocation stay independent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceSession {
    pub session_id: String,
    pub account_id: String,
    pub device_id: String,
    pub edge_id: Option<String>,
    pub access_token_hash: String,
    pub created_ts_ms: u64,
    pub expires_ts_ms: u64,
    pub revoked_ts_ms: Option<u64>,
    /// True while the derived token is restricted to `terms:accept`.
    #[serde(default)]
    pub terms_only: bool,
}

impl DeviceSession {
    pub fn is_active(&self, ts_ms: u64) -> bool {
        self.revoked_ts_ms.is_none() && ts_ms < self.expires_ts_ms
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceCredential {
    pub device_id: String,
    pub account_id: String,
    pub owner_id: String,
    /// `Some(edge_id)` restricts `wallet/revoke` to that single edge.
    pub edge_id: Option<String>,
    pub label: String,
    pub token_hash: String,
    pub created_ts_ms: u64,
    pub last_seen_ts_ms: u64,
    pub revoked_ts_ms: Option<u64>,
}

impl DeviceCredential {
    pub fn is_active(&self) -> bool {
        self.revoked_ts_ms.is_none()
    }
}

/// Single-use cross-device pairing code, exchanged at `/api/v1/account/pair`
/// for an `acc-` session. Only its SHA-256 digest is persisted.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingCode {
    pub code_hash: String,
    pub account_id: String,
    pub owner_id: String,
    pub subject_id: String,
    pub created_ts_ms: u64,
    pub expires_ts_ms: u64,
    pub used_ts_ms: Option<u64>,
    pub issued_by_device_id: Option<String>,
}

impl PairingCode {
    pub fn is_usable(&self, ts_ms: u64) -> bool {
        self.used_ts_ms.is_none() && ts_ms < self.expires_ts_ms
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppealTicket {
    pub ticket_id: String,
    pub account_id: String,
    pub kind: String,
    pub detail: String,
    pub status: String,
    pub created_ts_ms: u64,
    pub resolution: Option<String>,
    pub resolved_by: Option<String>,
    pub resolved_ts_ms: Option<u64>,
}

/// A consumer-side credential bound to the account's `subject_id` in the
/// identity graph, so contributions and consumption appear in one wallet view
/// and `same_subject` protects self-trades without touching the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerCredential {
    pub account_id: String,
    pub credential_hash: String,
    pub label: String,
    /// `"self_issued"` or `"bound"`; only `"self_issued"` can dial.
    pub source: String,
    pub created_ts_ms: u64,
    /// HMAC-SHA256 of the one-time proxy password (at-rest protection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_pass_digest: Option<String>,
    /// Domain-separated SHA-256 digest sent to gateways for verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_digest: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_ts_ms: Option<u64>,
}

impl ConsumerCredential {
    pub fn is_active(&self) -> bool {
        !self.disabled && self.source == "self_issued" && self.inbound_digest.is_some()
    }

    pub fn set_proxy_pass(&mut self, secret: &[u8], password: &str) {
        self.proxy_pass_digest = Some(hash_proxy_pass(secret, password));
        self.inbound_digest = Some(hash_inbound_proxy_pass(password));
        self.disabled = false;
        self.disabled_ts_ms = None;
    }

    pub fn revoke(&mut self, ts_ms: u64) {
        self.disabled = true;
        self.disabled_ts_ms = Some(ts_ms);
        self.inbound_digest = None;
        self.proxy_pass_digest = None;
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountState {
    #[serde(default = "default_state_version")]
    pub version: u32,
    /// Monotonic version of the consumer authorization snapshot, bumped when
    /// `consumer_credentials` changes (issue / rotate / revoke / close).
    #[serde(default)]
    pub consumer_auth_version: u64,
    #[serde(default)]
    pub accounts: Vec<UserAccount>,
    #[serde(default)]
    pub sessions: Vec<RefreshSession>,
    /// Desktop client device-derived sessions; separate from browser sessions.
    #[serde(default)]
    pub device_sessions: Vec<DeviceSession>,
    #[serde(default)]
    pub devices: Vec<DeviceCredential>,
    #[serde(default)]
    pub pairing_codes: Vec<PairingCode>,
    #[serde(default)]
    pub appeals: Vec<AppealTicket>,
    #[serde(default)]
    pub consumer_credentials: Vec<ConsumerCredential>,
    /// P1: in-app notification inbox (`account_experience.rs`).
    #[serde(default)]
    pub notifications: Vec<crate::account_experience::Notification>,
    /// P1: per-account notification preferences; absent means all enabled.
    #[serde(default)]
    pub notification_prefs: Vec<crate::account_experience::NotificationPrefs>,
    /// P1: versioned terms / points rules / announcements with notice period.
    #[serde(default)]
    pub announcements: Vec<crate::account_experience::Announcement>,
    /// P1: self-service invite issuance ledger for rate limiting.
    #[serde(default)]
    pub self_invite_issuances: Vec<crate::account_experience::SelfInviteIssuance>,
    /// Single-level invite attribution for social shares (first invite wins).
    #[serde(default)]
    pub invite_attributions: Vec<InviteAttribution>,
    /// Remote holds are bound to one ownership agreement. Runtime telemetry
    /// is deliberately excluded from the durable account snapshot.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edge_holds: Vec<EdgeHold>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edge_profiles: Vec<EdgeProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub households: Vec<Household>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub region_preferences: std::collections::BTreeMap<String, RegionPreference>,
    /// Durable directional grants only. Never persist online addresses, tickets or sessions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collab_trust: Vec<CollabGrant>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollabGrant {
    pub account: String,
    pub source: String,
    pub target: String,
    pub name: String,
    pub epoch: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegionPreference {
    pub country: String,
    pub residential: bool,
    pub sticky: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeProfile {
    pub binding: EdgeHold,
    pub name: String,
    pub group: String,
    pub group_paused: bool,
    pub limits: meow_common::contribution::ContributionLimits,
}

/// One explicitly selected pair per owner for the first household pilot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Household {
    pub id: String,
    pub revision: String,
    pub members: [EdgeHold; 2],
    pub paused: bool,
}

pub type DeviceControl = (
    DeviceScope,
    Option<EdgeHold>,
    Option<EdgeProfile>,
    Option<EdgeHold>,
);

impl AccountState {
    pub fn household_paused(&self, edge: &crate::api::EdgeOwnershipView) -> bool {
        self.households
            .iter()
            .any(|h| h.paused && h.members.iter().any(|m| m.matches(edge)))
    }
    pub fn group_paused(&self, edge: &crate::api::EdgeOwnershipView) -> bool {
        self.edge_profiles
            .iter()
            .any(|p| p.binding.matches(edge) && p.group_paused)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeHold {
    pub owner_id: String,
    pub edge_id: String,
    pub accepted_ts_ms: u64,
}

impl EdgeHold {
    pub fn matches(&self, edge: &crate::api::EdgeOwnershipView) -> bool {
        self.edge_id == edge.edge_id
            && self.owner_id == edge.owner_id
            && self.accepted_ts_ms == edge.accepted_ts_ms
    }
}

fn default_state_version() -> u32 {
    ACCOUNT_STATE_VERSION
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    /// Full-scope browser session created via `pair-` pairing code.
    Pairing,
    /// Scope-restricted `acc-` derived from a `dev-` device credential.
    DeviceExchange,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountScope {
    pub account_id: String,
    pub owner_id: String,
    pub subject_id: String,
    pub session_id: String,
    pub session_kind: SessionKind,
    /// Present only for `SessionKind::DeviceExchange`.
    pub device_id: Option<String>,
    /// `None` means full scope; `Some` lists allowed scope names.
    pub allowed_scopes: Option<&'static [&'static str]>,
}

impl AccountScope {
    pub fn allows(&self, scope: &str) -> bool {
        self.allowed_scopes
            .is_none_or(|allowed| allowed.contains(&scope))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceScope {
    pub device_id: String,
    pub account_id: String,
    pub owner_id: String,
    pub subject_id: String,
    pub edge_id: Option<String>,
}

impl AccountState {
    pub fn find_account(&self, account_id: &str) -> Option<&UserAccount> {
        self.accounts
            .iter()
            .find(|account| account.account_id == account_id && account.is_active())
    }

    pub fn find_by_owner(&self, owner_id: &str) -> Option<&UserAccount> {
        self.accounts
            .iter()
            .find(|account| account.owner_id == owner_id && account.is_active())
    }

    pub fn find_by_contact(&self, contact_hash: &str) -> Option<&UserAccount> {
        self.accounts.iter().find(|account| {
            account.is_active()
                && account
                    .contacts
                    .iter()
                    .any(|contact| contact.contact_hash == contact_hash)
        })
    }

    pub fn resolve_access(&self, token_hash: &str, ts_ms: u64) -> Option<AccountScope> {
        // `is_active` also enforces that a revoked session's access token
        // cannot be used until its 15-minute expiry.
        if let Some(session) = self.sessions.iter().find(|session| {
            session.access_token_hash == token_hash
                && session.is_active(ts_ms)
                && ts_ms < session.access_expires_ts_ms
        }) {
            let account = self.find_account(&session.account_id)?;
            return Some(AccountScope {
                account_id: account.account_id.clone(),
                owner_id: account.owner_id.clone(),
                subject_id: account.subject_id.clone(),
                session_id: session.session_id.clone(),
                session_kind: SessionKind::Pairing,
                device_id: None,
                allowed_scopes: None,
            });
        }
        self.device_sessions
            .iter()
            .find(|session| session.access_token_hash == token_hash && session.is_active(ts_ms))
            .and_then(|session| {
                // Defense in depth: a revoked device must never retain a usable
                // derived token even if a revocation path missed the cleanup.
                let device_active = self
                    .devices
                    .iter()
                    .any(|device| device.device_id == session.device_id && device.is_active());
                if !device_active {
                    return None;
                }
                let account = self.find_account(&session.account_id)?;
                Some(AccountScope {
                    account_id: account.account_id.clone(),
                    owner_id: account.owner_id.clone(),
                    subject_id: account.subject_id.clone(),
                    session_id: session.session_id.clone(),
                    session_kind: SessionKind::DeviceExchange,
                    device_id: Some(session.device_id.clone()),
                    allowed_scopes: Some(if session.terms_only {
                        DEVICE_TERMS_ONLY_SCOPES
                    } else {
                        DEVICE_SESSION_SCOPES
                    }),
                })
            })
    }

    /// Invalidate all device-derived `acc-` sessions for a device credential.
    /// Called atomically whenever a device credential is revoked.
    pub fn revoke_device_sessions(&mut self, device_id: &str, ts_ms: u64) {
        for session in self
            .device_sessions
            .iter_mut()
            .filter(|session| session.device_id == device_id && session.revoked_ts_ms.is_none())
        {
            session.revoked_ts_ms = Some(ts_ms);
        }
    }

    /// Invalidate all device-derived `acc-` sessions for an account.
    pub fn revoke_all_device_sessions(&mut self, account_id: &str, ts_ms: u64) {
        for session in self
            .device_sessions
            .iter_mut()
            .filter(|session| session.account_id == account_id && session.revoked_ts_ms.is_none())
        {
            session.revoked_ts_ms = Some(ts_ms);
        }
    }

    pub fn device_control(&self, token_hash: &str) -> Option<DeviceControl> {
        let scope = self.resolve_device(token_hash)?;
        let id = scope.edge_id.as_deref()?;
        let hold = self
            .edge_holds
            .iter()
            .find(|h| h.edge_id == id && h.owner_id == scope.owner_id);
        let profile = self
            .edge_profiles
            .iter()
            .find(|p| p.binding.edge_id == id && p.binding.owner_id == scope.owner_id);
        let family = self
            .households
            .iter()
            .filter(|h| h.paused)
            .flat_map(|h| &h.members)
            .find(|m| m.owner_id == scope.owner_id && m.edge_id == id)
            .cloned();
        Some((scope, hold.cloned(), profile.cloned(), family))
    }

    pub fn resolve_device(&self, token_hash: &str) -> Option<DeviceScope> {
        self.devices
            .iter()
            .find(|device| device.token_hash == token_hash && device.is_active())
            .and_then(|device| {
                let account = self.find_account(&device.account_id)?;
                Some(DeviceScope {
                    device_id: device.device_id.clone(),
                    account_id: account.account_id.clone(),
                    owner_id: account.owner_id.clone(),
                    subject_id: account.subject_id.clone(),
                    edge_id: device.edge_id.clone(),
                })
            })
    }

    pub fn find_by_consumer_credential(&self, credential_hash: &str) -> Option<&UserAccount> {
        self.consumer_credentials
            .iter()
            .find(|cred| cred.credential_hash == credential_hash)
            .and_then(|cred| self.find_account(&cred.account_id))
    }

    pub fn resolve_refresh(&self, token_hash: &str, ts_ms: u64) -> Option<RefreshSession> {
        self.sessions
            .iter()
            .find(|session| session.refresh_token_hash == token_hash && session.is_active(ts_ms))
            .filter(|session| self.find_account(&session.account_id).is_some())
            .cloned()
    }

    /// Atomically find or create the account for a `(owner_id, subject_id)` pair
    /// produced by `complete_join`. Never rewrites existing IDs or ledger data.
    pub fn ensure_account_for_owner(
        &mut self,
        owner_id: &str,
        subject_id: &str,
        ts_ms: u64,
    ) -> Result<String, String> {
        if let Some(existing) = self.accounts.iter().find(|a| a.owner_id == owner_id) {
            if !existing.is_active() {
                return Err("account closed".into());
            }
            if existing.subject_id != subject_id {
                return Err("owner maps to a different subject".into());
            }
            return Ok(existing.account_id.clone());
        }
        let id = generate_account_id();
        self.accounts.push(UserAccount {
            account_id: id.clone(),
            owner_id: owner_id.to_owned(),
            subject_id: subject_id.to_owned(),
            contacts: vec![],
            terms_version: Some(CURRENT_PLATFORM_TERMS_VERSION.to_owned()),
            terms_accepted_ts_ms: Some(ts_ms),
            created_ts_ms: ts_ms,
            closed_ts_ms: None,
            claimed_from_wallet_hash: None,
        });
        Ok(id)
    }

    /// Claim a legacy `(owner_id, subject_id)` pair for an existing account.
    /// Fails closed on any duplicate claim; never mutates ledger/identity graph.
    pub fn claim_owner(
        &mut self,
        account_id: &str,
        owner_id: &str,
        subject_id: &str,
        wallet_hash: &str,
    ) -> Result<(), String> {
        let index = self
            .accounts
            .iter()
            .position(|account| account.account_id == account_id && account.is_active())
            .ok_or_else(|| "account not found".to_owned())?;
        let account = &self.accounts[index];
        if account.owner_id != owner_id {
            return Err("account already has a different owner".into());
        }
        if self.accounts.iter().any(|other| {
            other.account_id != account_id
                && other.is_active()
                && (other.owner_id == owner_id || other.subject_id == subject_id)
        }) {
            return Err("owner already claimed by another account".into());
        }
        let account = &mut self.accounts[index];
        account.subject_id = subject_id.to_owned();
        account.claimed_from_wallet_hash = Some(wallet_hash.to_owned());
        Ok(())
    }

    /// Prepare a canonical snapshot for persistence, bumping the consumer
    /// authorization version whenever the credential set changed.
    pub fn prepare_for_persist(&mut self, previous: &Self) {
        if self.consumer_credentials != previous.consumer_credentials {
            self.consumer_auth_version = self.consumer_auth_version.saturating_add(1);
        }
        self.canonicalize();
    }

    /// Build the authorization set pushed to in-process gateways and served
    /// to remote gateways by the ingest endpoint. Only active `self_issued`
    /// credentials are included; revoked/rotated ones disappear immediately.
    pub fn consumer_auth_snapshot(&self) -> ConsumerAuthSnapshot {
        let entries = self
            .consumer_credentials
            .iter()
            .filter(|cred| cred.is_active())
            .map(|cred| ConsumerAuthEntry {
                credential_hash: cred.credential_hash.clone(),
                proxy_user: cred.credential_hash.clone(),
                inbound_digest: cred.inbound_digest.clone().unwrap_or_default(),
                disabled: false,
            })
            .collect();
        ConsumerAuthSnapshot {
            version: self.consumer_auth_version,
            issued_ts_ms: self
                .consumer_credentials
                .iter()
                .map(|cred| cred.created_ts_ms.max(cred.disabled_ts_ms.unwrap_or(0)))
                .max()
                .unwrap_or(0),
            entries,
        }
    }

    /// Canonical, deterministic form for persistence.
    pub fn canonicalize(&mut self) {
        self.version = ACCOUNT_STATE_VERSION;
        self.accounts
            .sort_by(|a, b| a.account_id.cmp(&b.account_id));
        self.sessions
            .sort_by(|a, b| a.session_id.cmp(&b.session_id));
        self.device_sessions
            .sort_by(|a, b| a.session_id.cmp(&b.session_id));
        self.devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        self.pairing_codes
            .sort_by(|a, b| a.code_hash.cmp(&b.code_hash));
        self.appeals.sort_by(|a, b| a.ticket_id.cmp(&b.ticket_id));
        self.consumer_credentials
            .sort_by(|a, b| a.credential_hash.cmp(&b.credential_hash));
        self.notifications.sort_by(|a, b| {
            a.created_ts_ms
                .cmp(&b.created_ts_ms)
                .then_with(|| a.seq.cmp(&b.seq))
                .then_with(|| a.id.cmp(&b.id))
        });
        self.notification_prefs
            .sort_by(|a, b| a.account_id.cmp(&b.account_id));
        self.announcements.sort_by(|a, b| a.version.cmp(&b.version));
        self.self_invite_issuances
            .sort_by(|a, b| a.ts_ms.cmp(&b.ts_ms).then_with(|| a.id.cmp(&b.id)));
    }
}

/// Durable/atomic account persistence contract. Both implementations keep
/// `update` atomic under their own lock so concurrent requests cannot lose
/// updates. No transient OTP state exists.
pub trait AccountStore: Send + Sync {
    fn snapshot(&self) -> AccountState;
    /// Heartbeats read only the credential and current hold. Durable stores
    /// can serve both under a read lock without cloning the account history.
    fn device_control(&self, token_hash: &str) -> Option<DeviceControl> {
        self.snapshot().device_control(token_hash)
    }
    fn update(
        &self,
        f: &mut dyn FnMut(&mut AccountState) -> Result<(), String>,
    ) -> Result<(), String>;

    fn touch_device(&self, device_id: &str, ts_ms: u64) {
        let _ = self.update(&mut |state| {
            if let Some(device) = state.devices.iter_mut().find(|d| d.device_id == device_id) {
                device.last_seen_ts_ms = ts_ms;
            }
            Ok(())
        });
    }
}

#[derive(Default)]
pub struct MemoryAccountStore {
    state: Mutex<AccountState>,
}

impl MemoryAccountStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl AccountStore for MemoryAccountStore {
    fn snapshot(&self) -> AccountState {
        self.state.lock().clone()
    }

    fn update(
        &self,
        f: &mut dyn FnMut(&mut AccountState) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut guard = self.state.lock();
        let mut next = guard.clone();
        f(&mut next)?;
        next.prepare_for_persist(&guard);
        *guard = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::onboarding::hash_invite_code;

    fn account(id: &str, owner: &str, subject: &str) -> UserAccount {
        UserAccount {
            account_id: id.to_owned(),
            owner_id: owner.to_owned(),
            subject_id: subject.to_owned(),
            contacts: vec![],
            terms_version: Some(CURRENT_PLATFORM_TERMS_VERSION.to_owned()),
            terms_accepted_ts_ms: Some(1),
            created_ts_ms: 1,
            closed_ts_ms: None,
            claimed_from_wallet_hash: None,
        }
    }

    #[test]
    fn contact_validation_and_masking() {
        assert_eq!(
            validate_contact("email", "  User@Example.COM ").unwrap(),
            "user@example.com"
        );
        assert_eq!(
            mask_contact("email", "user@example.com"),
            "u***@example.com"
        );
        assert_eq!(
            validate_contact("sms", "+14155552671").unwrap(),
            "+14155552671"
        );
        assert_eq!(mask_contact("sms", "+14155552671"), "***671");
        assert!(validate_contact("sms", "14155552671").is_err());
        assert!(validate_contact("email", "no-at-sign").is_err());
        assert!(validate_contact("email", "a@b").is_err());
    }

    #[test]
    fn ensure_account_for_owner_is_idempotent_and_claim_preserves_ids() {
        let mut state = AccountState::default();
        let id = state
            .ensure_account_for_owner("owner-legacy", "subj-legacy", 10)
            .unwrap();
        assert_eq!(state.accounts.len(), 1);
        assert_eq!(
            state
                .ensure_account_for_owner("owner-legacy", "subj-legacy", 11)
                .unwrap(),
            id
        );
        assert!(state
            .ensure_account_for_owner("owner-legacy", "other-subj", 12)
            .is_err());
        let wallet_hash = hash_invite_code("wlt-legacy");
        state
            .claim_owner(&id, "owner-legacy", "subj-legacy", &wallet_hash)
            .unwrap();
        assert_eq!(state.find_account(&id).unwrap().owner_id, "owner-legacy");
        assert_eq!(
            state
                .find_account(&id)
                .unwrap()
                .claimed_from_wallet_hash
                .as_deref(),
            Some(wallet_hash.as_str())
        );
    }

    #[test]
    fn consumer_credential_hash_validation_and_state_backward_compatibility() {
        assert!(validate_consumer_credential_hash("cred_12345678").is_ok());
        assert!(validate_consumer_credential_hash("cred_abcd-ef01").is_ok());
        assert!(validate_consumer_credential_hash("plain-secret").is_err());
        assert!(validate_consumer_credential_hash("cred_").is_err());
        assert!(validate_consumer_credential_hash("cred_not-hex").is_err());
        assert!(generate_consumer_credential_hash().starts_with("cred_"));

        // Legacy `accounts.json` snapshots without `consumer_credentials` load
        // cleanly and canonicalize deterministically.
        let legacy = r#"{"version":1,"accounts":[],"sessions":[],"devices":[],"pairing_codes":[],"appeals":[]}"#;
        let mut state: AccountState = serde_json::from_str(legacy).unwrap();
        assert!(state.consumer_credentials.is_empty());
        state.consumer_credentials.push(ConsumerCredential {
            account_id: "acct_a".into(),
            credential_hash: "cred_bbbb".into(),
            label: "b".into(),
            source: "bound".into(),
            created_ts_ms: 2,
            proxy_pass_digest: None,
            inbound_digest: None,
            disabled: false,
            disabled_ts_ms: None,
        });
        state.consumer_credentials.push(ConsumerCredential {
            account_id: "acct_a".into(),
            credential_hash: "cred_aaaa".into(),
            label: "a".into(),
            source: "self_issued".into(),
            created_ts_ms: 1,
            proxy_pass_digest: None,
            inbound_digest: None,
            disabled: false,
            disabled_ts_ms: None,
        });
        state.canonicalize();
        assert_eq!(state.consumer_credentials[0].credential_hash, "cred_aaaa");
    }

    #[test]
    fn pairing_code_is_single_use_and_expires() {
        let mut state = AccountState::default();
        state
            .accounts
            .push(account("acct_a", "owner-a", "subj:owner-a"));
        let code = generate_pairing_code();
        let hash = hash_invite_code(&code);
        state.pairing_codes.push(PairingCode {
            code_hash: hash,
            account_id: "acct_a".into(),
            owner_id: "owner-a".into(),
            subject_id: "subj:owner-a".into(),
            created_ts_ms: 1,
            expires_ts_ms: 1000,
            used_ts_ms: None,
            issued_by_device_id: None,
        });
        assert!(state.pairing_codes[0].is_usable(500));
        state.pairing_codes[0].used_ts_ms = Some(501);
        assert!(!state.pairing_codes[0].is_usable(502));
        state.pairing_codes[0].used_ts_ms = None;
        assert!(!state.pairing_codes[0].is_usable(1000));
    }

    #[test]
    fn access_device_and_refresh_scopes_are_distinct_and_revocable() {
        let store = MemoryAccountStore::new();
        let access_hash = hash_invite_code("acc-1");
        let refresh_hash = hash_invite_code("rfr-1");
        let device_hash = hash_invite_code("dev-1");
        store
            .update(&mut |state| {
                let mut acc = account("acct_a", "owner-a", "subj:owner-a");
                acc.contacts.push(Contact {
                    contact_id: "c1".into(),
                    channel: "email".into(),
                    contact_hash: hash_contact(b"secret", "email", "a@example.com"),
                    masked: "a***@example.com".into(),
                    verified: false,
                    added_ts_ms: 1,
                });
                state.accounts.push(acc);
                state.sessions.push(RefreshSession {
                    session_id: "s1".into(),
                    account_id: "acct_a".into(),
                    refresh_token_hash: refresh_hash.clone(),
                    access_token_hash: access_hash.clone(),
                    created_ts_ms: 1,
                    access_expires_ts_ms: 1000,
                    refresh_expires_ts_ms: 5000,
                    revoked_ts_ms: None,
                });
                state.devices.push(DeviceCredential {
                    device_id: "d1".into(),
                    account_id: "acct_a".into(),
                    owner_id: "owner-a".into(),
                    edge_id: Some("edge1".into()),
                    label: "laptop".into(),
                    token_hash: device_hash.clone(),
                    created_ts_ms: 1,
                    last_seen_ts_ms: 1,
                    revoked_ts_ms: None,
                });
                Ok(())
            })
            .unwrap();
        let state = store.snapshot();
        assert_eq!(
            state.resolve_access(&access_hash, 500).unwrap().owner_id,
            "owner-a"
        );
        assert!(state.resolve_access(&access_hash, 1000).is_none());
        // Revoking a session invalidates its access token immediately.
        store
            .update(&mut |state| {
                state.sessions[0].revoked_ts_ms = Some(500);
                Ok(())
            })
            .unwrap();
        assert!(store.snapshot().resolve_access(&access_hash, 501).is_none());
        assert_eq!(
            state
                .resolve_refresh(&refresh_hash, 500)
                .unwrap()
                .session_id,
            "s1"
        );
        assert_eq!(
            state
                .resolve_device(&device_hash)
                .unwrap()
                .edge_id
                .as_deref(),
            Some("edge1")
        );
        assert!(state.resolve_access(&device_hash, 500).is_none());
        assert!(state.resolve_device(&access_hash).is_none());
    }
}
