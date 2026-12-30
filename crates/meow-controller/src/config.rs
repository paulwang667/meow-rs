//! Production runtime configuration for the controller and agent daemons.
//!
//! Config files are JSON with `deny_unknown_fields` so a typo fails closed.
//! Secrets are NEVER accepted inline: every credential is a [`SecretRef`]
//! pointing to an environment variable or a 0600 secret file. This keeps
//! tokens out of config backups, process argv and audit logs.

use std::path::{Path, PathBuf};
use std::time::Duration;

use std::collections::BTreeSet;

use meow_billing::{AuthenticityPolicy, RiskPolicy, CURRENT_TERMS_VERSION};
use meow_control_plane::registry::InstanceTags;
use meow_control_plane::tls::{TlsVersion, TransportSecurityConfig};
use serde::Deserialize;

use crate::tls_runtime::{load_pem, MinTls};

/// A reference to a secret held outside the config file. Exactly one of
/// `env` / `file` must be set.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRef {
    pub env: Option<String>,
    pub file: Option<PathBuf>,
}

impl SecretRef {
    /// Resolve the secret value. Trailing newline from a secret file is
    /// trimmed; any other failure is an error (fail-closed).
    pub fn resolve(&self) -> Result<String, String> {
        match (&self.env, &self.file) {
            (Some(env), None) => std::env::var(env)
                .map_err(|_| format!("secret environment variable {env} is not set")),
            (None, Some(path)) => {
                let value = std::fs::read_to_string(path)
                    .map_err(|_| format!("cannot read secret file {}", path.display()))?;
                Ok(value.trim_end_matches(['\n', '\r']).to_owned())
            }
            _ => Err("secret reference must set exactly one of env or file".into()),
        }
    }
}

/// HTTPS listener settings for the management API.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpsRuntimeConfig {
    #[serde(default)]
    pub enabled: bool,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    #[serde(default)]
    pub min_tls_version: TlsVersion,
}

impl HttpsRuntimeConfig {
    pub fn min_tls(&self) -> MinTls {
        match self.min_tls_version {
            TlsVersion::Tls12 => MinTls::Tls12,
            TlsVersion::Tls13 => MinTls::Tls13,
        }
    }

    /// Load PEM material and build a BoringSSL acceptor (fail-closed).
    pub fn acceptor(&self) -> Result<boring::ssl::SslAcceptor, String> {
        if !self.enabled {
            return Err("HTTPS listener is disabled".into());
        }
        let cert = self
            .cert
            .as_ref()
            .ok_or("https.cert is required when HTTPS is enabled")?;
        let key = self
            .key
            .as_ref()
            .ok_or("https.key is required when HTTPS is enabled")?;
        crate::tls_runtime::build_server_acceptor(
            &load_pem(cert)?,
            &load_pem(key)?,
            self.min_tls(),
            None,
        )
    }

    /// Mirror this listener into SEC-04's versioned `SecurityStore`.
    pub fn to_security_https(&self) -> meow_control_plane::tls::HttpsConfig {
        meow_control_plane::tls::HttpsConfig {
            enabled: self.enabled,
            cert: self.cert.clone(),
            key: self.key.clone(),
            min_tls_version: self.min_tls_version,
        }
    }
}

/// Agent mTLS listener settings (controller side).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentMtlsRuntimeConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Bind address for the agent tunnel, e.g. `0.0.0.0:9092`.
    pub listen: Option<String>,
    pub ca_cert: Option<PathBuf>,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub server_name: Option<String>,
}

impl AgentMtlsRuntimeConfig {
    pub fn acceptor(&self) -> Result<boring::ssl::SslAcceptor, String> {
        if !self.enabled {
            return Err("agent mTLS listener is disabled".into());
        }
        let ca = self
            .ca_cert
            .as_ref()
            .ok_or("agent_mtls.ca_cert is required when mTLS is enabled")?;
        let cert = self
            .cert
            .as_ref()
            .ok_or("agent_mtls.cert is required when mTLS is enabled")?;
        let key = self
            .key
            .as_ref()
            .ok_or("agent_mtls.key is required when mTLS is enabled")?;
        crate::tls_runtime::build_server_acceptor(
            &load_pem(cert)?,
            &load_pem(key)?,
            MinTls::Tls12,
            Some(&load_pem(ca)?),
        )
    }

    pub fn to_security_mtls(&self) -> meow_control_plane::tls::AgentMtlsConfig {
        meow_control_plane::tls::AgentMtlsConfig {
            enabled: self.enabled,
            ca_cert: self.ca_cert.clone(),
            cert: self.cert.clone(),
            key: self.key.clone(),
            server_name: self.server_name.clone(),
        }
    }
}

/// One RBAC principal with an out-of-band token.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenConfig {
    pub id: String,
    pub name: String,
    /// `viewer` | `operator` | `admin`.
    pub role: String,
    pub token: SecretRef,
}

/// One kernel `external-controller` endpoint with an out-of-band secret.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelEndpointConfig {
    pub instance_id: String,
    pub base_url: String,
    pub secret: Option<SecretRef>,
    pub timeout_ms: Option<u64>,
}

/// UTC maintenance window for config rollouts (hours 0..=24).
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceWindowConfig {
    pub start_hour: u8,
    pub end_hour: u8,
}

impl MaintenanceWindowConfig {
    pub fn window(self) -> meow_control_plane::rollout::MaintenanceWindow {
        meow_control_plane::rollout::MaintenanceWindow::new(self.start_hour, self.end_hour)
    }
}

/// Static P1 edge → owner attribution (`edge_id` in lowercase hex). P2 will
/// source this from CP-01 registry + owner consent.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeOwnerConfig {
    pub edge_id: String,
    pub owner_id: String,
}

/// Initial point grant for one account (signed; negative is a clawback).
/// Each grant is an immutable `Reversal` entry with a fixed reason, so WAL
/// replay never double-grants on restart.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BillingGrantConfig {
    pub account_id: String,
    pub amount: i64,
}

/// P2-5 edge authenticity and compliance-policy configuration. Seeds the
/// durable policy on first start (a persisted `authenticity.json` wins on
/// later restarts); `network_table_file` is always loaded from disk.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthenticityConfig {
    /// Require every edge to report a verified network classification and
    /// have accepted the current terms before dispatch/credit.
    pub require_verification: bool,
    /// Acceptable-use terms version edges must accept.
    pub terms_version: String,
    /// Initial target domain blocklist (normalized on load).
    pub blocked_domains: Vec<String>,
    /// Offline IPv4/IPv6 CIDR -> ASN/network-kind table used by the
    /// pluggable classifier. Missing means every address classifies as
    /// `unknown` (fail-closed).
    pub network_table_file: Option<PathBuf>,
}

impl Default for AuthenticityConfig {
    fn default() -> Self {
        Self {
            require_verification: true,
            terms_version: CURRENT_TERMS_VERSION.to_owned(),
            blocked_domains: Vec::new(),
            network_table_file: None,
        }
    }
}

impl AuthenticityConfig {
    pub fn policy(&self) -> AuthenticityPolicy {
        AuthenticityPolicy {
            require_verification: self.require_verification,
            terms_version: self.terms_version.clone(),
            blocked_domains: self
                .blocked_domains
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        self.policy()
            .normalize()
            .map(|_| ())
            .map_err(|e| format!("billing.authenticity: {e}"))
    }
}

/// Optional points ledger (spec `meow-billing-p1.md`). Disabled by default:
/// no WAL, no billing routes and no `BillingSink` injection unless explicitly
/// enabled.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BillingRuntimeConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Directory holding `ledger.wal` (0700 dir, 0600 file).
    pub wal_dir: Option<PathBuf>,
    /// Bounded settlement queue capacity (default 8192).
    #[serde(default)]
    pub queue_capacity: Option<usize>,
    /// Interval for releasing expired reservations (default 60s).
    #[serde(default)]
    pub sweep_interval_secs: Option<u64>,
    /// P2-6: interval for periodic audit-vs-ledger reconciliation (default
    /// 300s). Differences raise a `billing_reconcile_drift` alert.
    #[serde(default)]
    pub reconcile_interval_secs: Option<u64>,
    /// P2-6: interval for the daily close report task (default 3600s). Each
    /// UTC day's report is emitted once to the log and audit trail.
    #[serde(default)]
    pub report_interval_secs: Option<u64>,
    /// Dedicated gateway ingest token (P2-1). When set, the internal ingest
    /// routes `/api/v1/billing/ingest/*` are mounted and authenticated with
    /// this token only (never an RBAC token). Must be a `SecretRef`.
    #[serde(default)]
    pub ingest_token: Option<SecretRef>,
    /// P2-2 durable edge ownership / owner-agreement history. Defaults to
    /// `ownership.json` next to `ledger.wal` (0700 dir, 0600 file).
    #[serde(default)]
    pub ownership_file: Option<PathBuf>,
    /// P2-3 anti-abuse guardrail limits (defaults are generous production
    /// values; all limits integer and deterministic).
    #[serde(default)]
    pub risk: RiskPolicy,
    /// P2-3 durable identity graph. Defaults to `identities.json` next to
    /// `ledger.wal` (0700 dir, 0600 file).
    #[serde(default)]
    pub identities_file: Option<PathBuf>,
    /// P2-4 durable versioned rate table plus tier/region/quality inputs.
    /// Defaults to `rates.json` next to `ledger.wal` (0700 dir, 0600 file).
    #[serde(default)]
    pub rates_file: Option<PathBuf>,
    /// P2-5 compliance policy seed and offline network table configuration.
    #[serde(default)]
    pub authenticity: AuthenticityConfig,
    /// P2-5 durable authenticity/compliance state. Defaults to
    /// `authenticity.json` next to `ledger.wal` (0700 dir, 0600 file).
    #[serde(default)]
    pub authenticity_file: Option<PathBuf>,
    /// P3 durable one-time onboarding invites. Defaults to `invites.json` next
    /// to `ledger.wal` (0700 dir, 0600 file).
    #[serde(default)]
    pub invites_file: Option<PathBuf>,
    /// Unified account state (spec `account-system-design.md`). Defaults to
    /// `accounts.json` next to `ledger.wal` (0700 dir, 0600 file).
    #[serde(default)]
    pub accounts_file: Option<PathBuf>,
    /// HMAC keying for optional contact digests. No OTP sender or login
    /// challenge exists: accounts are established by `join` and paired via
    /// short-lived device-issued pairing codes.
    #[serde(default)]
    pub account: AccountConfig,
    /// P0 consumption loop policy (`docs/specs/consumption-loop-design.md` §11).
    #[serde(default)]
    pub consumption: ConsumptionConfig,
    /// P0-3 / P1 user experience policy (dispute window, self-invite quota).
    #[serde(default)]
    pub experience: ExperienceConfig,
    /// Legacy static bootstrap owners. Seeded into the registry only when an
    /// edge has no persisted ownership record; runtime bind/revoke wins.
    #[serde(default)]
    pub edge_owners: Vec<EdgeOwnerConfig>,
    #[serde(default)]
    pub grants: Vec<BillingGrantConfig>,
}

/// Optional contact-digest keying for the unified account system. Contacts
/// are notice/appeal hints, never a login factor; a missing key uses a
/// process-local zero key (contact digests are then not portable across
/// restarts).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountConfig {
    /// HMAC key for contact digests and consumer proxy password digests.
    #[serde(default)]
    pub hmac_secret: Option<SecretRef>,
    /// Maximum number of consumer credentials per account (default 10).
    #[serde(default = "default_max_consumer_credentials")]
    pub max_consumer_credentials: usize,
}

impl Default for AccountConfig {
    fn default() -> Self {
        Self {
            hmac_secret: None,
            max_consumer_credentials: default_max_consumer_credentials(),
        }
    }
}

fn default_max_consumer_credentials() -> usize {
    10
}

/// P0-2 consumption loop policy injected into the billing API. Omitting the
/// whole block uses the accepted defaults; the gateway-side sync interval and
/// fail-closed degradation are configured via `MEOW_BILLING_AUTH_*` env vars.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumptionConfig {
    /// Global consumption switch for gradual rollout / rollback.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Maximum points per provider -> consumer transfer (default 10,000).
    #[serde(default = "default_max_per_tx")]
    pub max_per_tx: i64,
    /// Maximum cumulative points transferred per UTC day (default 50,000).
    #[serde(default = "default_max_per_day")]
    pub max_per_day: i64,
    /// Transfer fee in basis points (default 0).
    #[serde(default)]
    pub fee_bps: u16,
    /// Client-facing proxy endpoint injected into `/api/v1/account/connection`.
    #[serde(default)]
    pub portal_endpoint: Option<String>,
    /// Client-facing proxy port (default 443).
    #[serde(default = "default_portal_port")]
    pub portal_port: u16,
}

impl Default for ConsumptionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_per_tx: default_max_per_tx(),
            max_per_day: default_max_per_day(),
            fee_bps: 0,
            portal_endpoint: None,
            portal_port: default_portal_port(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_max_per_tx() -> i64 {
    10_000
}

fn default_max_per_day() -> i64 {
    50_000
}

fn default_portal_port() -> u16 {
    443
}

/// P0-3 / P1 user experience policy. All fields are optional with safe
/// defaults so existing controller JSON configs load unchanged.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExperienceConfig {
    /// Days after a daily statement closes during which a dispute is accepted.
    #[serde(default = "default_dispute_window_days")]
    pub dispute_window_days: u64,
    /// Self-service invite cap per account per UTC day (default 3).
    #[serde(default = "default_self_invite_daily_limit")]
    pub self_invite_daily_limit: usize,
    /// Self-service invite cap per account over its lifetime (default 20).
    #[serde(default = "default_self_invite_total_limit")]
    pub self_invite_total_limit: usize,
    /// Minimum account age before self-service invites (default 24h ms).
    #[serde(default = "default_self_invite_min_account_age_ms")]
    pub self_invite_min_account_age_ms: u64,
    /// 64-hex gateway endpoint ID embedded in self-service invite bootstrap.
    #[serde(default)]
    pub self_invite_gateway_id: Option<String>,
}

impl Default for ExperienceConfig {
    fn default() -> Self {
        Self {
            dispute_window_days: default_dispute_window_days(),
            self_invite_daily_limit: default_self_invite_daily_limit(),
            self_invite_total_limit: default_self_invite_total_limit(),
            self_invite_min_account_age_ms: default_self_invite_min_account_age_ms(),
            self_invite_gateway_id: None,
        }
    }
}

fn default_dispute_window_days() -> u64 {
    7
}

fn default_self_invite_daily_limit() -> usize {
    3
}

fn default_self_invite_total_limit() -> usize {
    20
}

fn default_self_invite_min_account_age_ms() -> u64 {
    86_400_000
}

impl ExperienceConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.dispute_window_days == 0 || self.dispute_window_days > 90 {
            return Err("billing.experience.dispute_window_days must be 1..=90".into());
        }
        if self.self_invite_daily_limit == 0 || self.self_invite_daily_limit > 100 {
            return Err("billing.experience.self_invite_daily_limit must be 1..=100".into());
        }
        if self.self_invite_total_limit < self.self_invite_daily_limit
            || self.self_invite_total_limit > 1000
        {
            return Err(
                "billing.experience.self_invite_total_limit must be >= daily_limit and <= 1000"
                    .into(),
            );
        }
        if let Some(id) = &self.self_invite_gateway_id {
            meow_control_plane::ownership::validate_edge_id(id)
                .map_err(|e| format!("billing.experience.self_invite_gateway_id: {e}"))?;
        }
        Ok(())
    }
}

impl ConsumptionConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_per_tx <= 0 || self.max_per_day < self.max_per_tx || self.fee_bps >= 10_000 {
            return Err(
                "billing.consumption requires 0 < max_per_tx <= max_per_day and fee_bps < 10000"
                    .into(),
            );
        }
        if self
            .portal_endpoint
            .as_deref()
            .is_some_and(|endpoint| endpoint.trim().is_empty())
        {
            return Err("billing.consumption.portal_endpoint must not be empty".into());
        }
        Ok(())
    }
}

impl BillingRuntimeConfig {
    pub fn wal_path(&self) -> PathBuf {
        self.wal_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("billing"))
            .join("ledger.wal")
    }

    pub fn ownership_path(&self) -> PathBuf {
        self.ownership_file.clone().unwrap_or_else(|| {
            self.wal_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("billing"))
                .join("ownership.json")
        })
    }

    pub fn identities_path(&self) -> PathBuf {
        self.identities_file.clone().unwrap_or_else(|| {
            self.wal_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("billing"))
                .join("identities.json")
        })
    }

    pub fn rates_path(&self) -> PathBuf {
        self.rates_file.clone().unwrap_or_else(|| {
            self.wal_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("billing"))
                .join("rates.json")
        })
    }

    pub fn authenticity_path(&self) -> PathBuf {
        self.authenticity_file.clone().unwrap_or_else(|| {
            self.wal_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("billing"))
                .join("authenticity.json")
        })
    }

    pub fn invites_path(&self) -> PathBuf {
        self.invites_file.clone().unwrap_or_else(|| {
            self.wal_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("billing"))
                .join("invites.json")
        })
    }

    pub fn portal_path(&self) -> PathBuf {
        self.wal_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("billing"))
            .join("portal.json")
    }

    pub fn accounts_path(&self) -> PathBuf {
        self.accounts_file.clone().unwrap_or_else(|| {
            self.wal_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("billing"))
                .join("accounts.json")
        })
    }

    pub fn queue(&self) -> usize {
        self.queue_capacity.unwrap_or(8192).max(1)
    }

    pub fn sweep(&self) -> Duration {
        Duration::from_secs(self.sweep_interval_secs.unwrap_or(60).max(1))
    }

    pub fn reconcile_interval(&self) -> Duration {
        Duration::from_secs(self.reconcile_interval_secs.unwrap_or(300).max(1))
    }

    pub fn report_interval(&self) -> Duration {
        Duration::from_secs(self.report_interval_secs.unwrap_or(3600).max(1))
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        self.risk.validate()?;
        self.authenticity.validate()?;
        self.consumption.validate()?;
        self.experience.validate()?;
        if self.account.max_consumer_credentials == 0 {
            return Err("billing.account.max_consumer_credentials must be positive".into());
        }
        if let Some(cap) = self.queue_capacity {
            if cap == 0 {
                return Err("billing.queue_capacity must be positive".into());
            }
        }
        if self.sweep_interval_secs == Some(0) {
            return Err("billing.sweep_interval_secs must be positive".into());
        }
        if self.reconcile_interval_secs == Some(0) {
            return Err("billing.reconcile_interval_secs must be positive".into());
        }
        if self.report_interval_secs == Some(0) {
            return Err("billing.report_interval_secs must be positive".into());
        }
        if let Some(token) = &self.ingest_token {
            if token.resolve()?.trim().is_empty() {
                return Err("billing.ingest_token resolves to an empty value".into());
            }
        }
        for owner in &self.edge_owners {
            meow_control_plane::ownership::validate_edge_id(&owner.edge_id)
                .map_err(|e| format!("billing.edge_owners.edge_id: {e}"))?;
            meow_control_plane::ownership::validate_owner_id(&owner.owner_id)
                .map_err(|e| format!("billing.edge_owners.owner_id: {e}"))?;
        }
        for grant in &self.grants {
            if grant.account_id.trim().is_empty() || grant.amount == 0 {
                return Err("billing.grants entries need account_id and non-zero amount".into());
            }
        }
        Ok(())
    }
}

/// Controller daemon configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerConfig {
    /// HTTP bind address, used when HTTPS is disabled (e.g. `127.0.0.1:9091`).
    pub listen: String,
    #[serde(default)]
    pub https: HttpsRuntimeConfig,
    #[serde(default)]
    pub agent_mtls: AgentMtlsRuntimeConfig,
    #[serde(default)]
    pub tokens: Vec<TokenConfig>,
    #[serde(default)]
    pub kernel_endpoints: Vec<KernelEndpointConfig>,
    #[serde(default)]
    pub heartbeat_ttl_ms: Option<u64>,
    #[serde(default)]
    pub drift_interval_secs: Option<u64>,
    #[serde(default)]
    pub health_sweep_interval_secs: Option<u64>,
    #[serde(default)]
    pub maintenance_window: Option<MaintenanceWindowConfig>,
    /// P1 points ledger; absent or `enabled: false` leaves billing off.
    #[serde(default)]
    pub billing: Option<BillingRuntimeConfig>,
}

impl ControllerConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read_to_string(path)
            .map_err(|_| format!("cannot read controller config {}", path.display()))?;
        let cfg: Self = serde_json::from_str(&bytes)
            .map_err(|e| format!("invalid controller config {}: {e}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Fail-closed startup checks. The SEC-04 `validate` gate is reused so
    /// both the config store and the runtime agree on required material.
    pub fn validate(&self) -> Result<(), String> {
        let sec = TransportSecurityConfig {
            https: self.https.to_security_https(),
            agent_mtls: self.https_enabled_compatible_mtls(),
        };
        let issues = meow_control_plane::validate(&sec);
        if !issues.is_empty() {
            return Err(format!(
                "transport security configuration invalid: {}",
                issues.join("; ")
            ));
        }
        if self.agent_mtls.enabled && self.agent_mtls.listen.is_none() {
            return Err("agent_mtls.listen is required when agent mTLS is enabled".into());
        }
        if self.tokens.is_empty() {
            return Err("at least one RBAC token is required (fail-closed)".into());
        }
        let mut ids = std::collections::HashSet::new();
        for token in &self.tokens {
            if token.id.trim().is_empty() || token.name.trim().is_empty() {
                return Err("token id and name must be non-empty".into());
            }
            if !ids.insert(token.id.clone()) {
                return Err(format!("duplicate token id: {}", token.id));
            }
            parse_role(&token.role)?;
            token.token.resolve()?;
        }
        let mut endpoints = std::collections::HashSet::new();
        for ep in &self.kernel_endpoints {
            if ep.instance_id.trim().is_empty() || ep.base_url.trim().is_empty() {
                return Err("kernel endpoint instance_id and base_url must be non-empty".into());
            }
            if !endpoints.insert(ep.instance_id.clone()) {
                return Err(format!("duplicate kernel endpoint: {}", ep.instance_id));
            }
            if let Some(secret) = &ep.secret {
                secret.resolve()?;
            }
        }
        if let Some(billing) = &self.billing {
            billing.validate()?;
        }
        Ok(())
    }

    fn https_enabled_compatible_mtls(&self) -> meow_control_plane::tls::AgentMtlsConfig {
        // SEC-04's validate() requires server_name for an enabled mTLS
        // transport; on the controller side the SNI is only used by outbound
        // dials, so a listener without an explicit server_name still passes
        // validation when a hostname is provided via the runtime config.
        self.agent_mtls.to_security_mtls()
    }
}

pub(crate) fn parse_role(role: &str) -> Result<meow_control_plane::rbac::Role, String> {
    match role {
        "viewer" => Ok(meow_control_plane::rbac::Role::Viewer),
        "operator" => Ok(meow_control_plane::rbac::Role::Operator),
        "admin" => Ok(meow_control_plane::rbac::Role::Admin),
        other => Err(format!(
            "unknown role {other:?}; expected viewer/operator/admin"
        )),
    }
}

/// mTLS client settings shared by the agent daemon.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentTlsConfig {
    pub ca_cert: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
    /// Server name used for SNI and certificate hostname verification.
    pub server_name: String,
}

impl AgentTlsConfig {
    pub fn connector(&self) -> Result<boring::ssl::SslConnector, String> {
        crate::tls_runtime::build_client_connector(
            &load_pem(&self.ca_cert)?,
            &load_pem(&self.cert)?,
            &load_pem(&self.key)?,
        )
    }
}

/// Agent daemon configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub instance_id: String,
    pub name: String,
    /// `host:port` of the controller's mTLS agent listener.
    pub server: String,
    pub tls: AgentTlsConfig,
    pub controller: AgentControllerConfig,
    #[serde(default)]
    pub tags: Option<InstanceTags>,
    #[serde(default = "default_heartbeat_secs")]
    pub heartbeat_interval_secs: u64,
    #[serde(default = "default_metrics_secs")]
    pub metrics_interval_secs: u64,
    #[serde(default = "default_backoff_ms")]
    pub reconnect_backoff_ms: u64,
}

fn default_heartbeat_secs() -> u64 {
    10
}
fn default_metrics_secs() -> u64 {
    15
}
fn default_backoff_ms() -> u64 {
    1000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentControllerConfig {
    /// Local kernel `external-controller` base URL.
    pub base_url: String,
    /// Local controller secret (only ever sent on loopback/host-local HTTP).
    pub secret: Option<SecretRef>,
    pub timeout_ms: Option<u64>,
}

impl AgentConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read_to_string(path)
            .map_err(|_| format!("cannot read agent config {}", path.display()))?;
        let cfg: Self = serde_json::from_str(&bytes)
            .map_err(|e| format!("invalid agent config {}: {e}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.instance_id.trim().is_empty() || self.name.trim().is_empty() {
            return Err("instance_id and name must be non-empty".into());
        }
        if self.server.trim().is_empty() || self.tls.server_name.trim().is_empty() {
            return Err("server and tls.server_name must be non-empty".into());
        }
        if self.controller.base_url.trim().is_empty() {
            return Err("controller.base_url must be non-empty".into());
        }
        if self.heartbeat_interval_secs == 0
            || self.metrics_interval_secs == 0
            || self.reconnect_backoff_ms == 0
        {
            return Err("intervals and backoff must be positive".into());
        }
        if let Some(secret) = &self.controller.secret {
            secret.resolve()?;
        }
        Ok(())
    }

    pub fn secret(&self) -> Result<Option<String>, String> {
        self.controller
            .secret
            .as_ref()
            .map(SecretRef::resolve)
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consumption_config_defaults_and_validation() {
        let cfg: BillingRuntimeConfig = serde_json::from_str(r#"{"enabled": true}"#).unwrap();
        assert!(cfg.consumption.enabled);
        assert_eq!(cfg.consumption.max_per_tx, 10_000);
        assert_eq!(cfg.consumption.max_per_day, 50_000);
        assert_eq!(cfg.consumption.fee_bps, 0);
        assert_eq!(cfg.consumption.portal_endpoint, None);
        assert_eq!(cfg.consumption.portal_port, 443);
        assert_eq!(cfg.account.max_consumer_credentials, 10);
        cfg.validate().unwrap();

        let bad: BillingRuntimeConfig = serde_json::from_str(
            r#"{"enabled": true, "consumption": {"max_per_tx": 100, "max_per_day": 50}}"#,
        )
        .unwrap();
        assert!(bad.validate().is_err());

        let bad_fee: BillingRuntimeConfig =
            serde_json::from_str(r#"{"enabled": true, "consumption": {"fee_bps": 10000}}"#)
                .unwrap();
        assert!(bad_fee.validate().is_err());

        let unknown: Result<BillingRuntimeConfig, _> =
            serde_json::from_str(r#"{"enabled": true, "consumption": {"unknown": 1}}"#);
        assert!(unknown.is_err());
    }

    #[test]
    fn production_example_config_deserializes_and_validates_after_placeholder_replacement() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/controller/production.json.example");
        let raw = std::fs::read_to_string(&path).unwrap();
        let secrets = std::env::temp_dir().join(format!(
            "meow-controller-prod-example-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&secrets).unwrap();
        let viewer = secrets.join("viewer.token");
        let edge = secrets.join("edge-1.token");
        std::fs::write(&viewer, "test-viewer-token").unwrap();
        std::fs::write(&edge, "test-edge-token").unwrap();
        let raw = raw
            .replace(
                "/etc/meow-controller/secrets/viewer.token",
                viewer.to_str().unwrap(),
            )
            .replace(
                "/etc/meow-controller/secrets/edge-1.token",
                edge.to_str().unwrap(),
            );
        let cfg: ControllerConfig = serde_json::from_str(&raw).unwrap();
        let billing = cfg.billing.as_ref().unwrap();
        assert!(billing.enabled);
        assert_eq!(
            billing.consumption.portal_endpoint.as_deref(),
            Some("edge.miaonode.example")
        );
        assert_eq!(billing.consumption.portal_port, 443);
        assert_eq!(billing.experience.dispute_window_days, 7);
        std::env::set_var("MEOW_CP_ADMIN_TOKEN", "test-admin-token");
        std::env::set_var("MEOW_CP_BILLING_INGEST_TOKEN", "test-ingest-token");
        std::env::set_var("MEOW_CP_BILLING_HMAC_SECRET", "test-hmac-secret");
        // The example intentionally ships a non-hex placeholder so fail-closed
        // startup validation rejects an unreplaced deployment.
        assert!(cfg.validate().is_err());
        let filled = raw.replace("REPLACE_WITH_64_HEX_GATEWAY_EDGE_ID", &"a".repeat(64));
        let cfg: ControllerConfig = serde_json::from_str(&filled).unwrap();
        cfg.validate().unwrap();
    }
}
