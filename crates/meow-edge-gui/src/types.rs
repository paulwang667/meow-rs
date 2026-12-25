//! Pure data types for the desktop control panel.

use serde::{Deserialize, Serialize};

/// Which page of the control panel is visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    /// Invite code / invite-link entry and plain-language explanation.
    Join,
    /// One-page explicit consent (OBS-06 gate, mirrored in the UI).
    Consent,
    /// Status, three wallet numbers, pause / details / opt-out.
    Main,
    /// Wallet & node detail view.
    Details,
    /// Desktop consumer mode: connection setup, quota transfer and usage.
    Connect,
}

impl Screen {
    /// Stable element id used to key the screen's entrance animation. It must
    /// differ per screen so switching screens fades the new one in, and stay
    /// the same within a screen so a data refresh does not replay the fade.
    pub const fn element_id(self) -> &'static str {
        match self {
            Self::Join => "screen-join",
            Self::Consent => "screen-consent",
            Self::Main => "screen-main",
            Self::Details => "screen-details",
            Self::Connect => "screen-connect",
        }
    }
}

/// Local view of `~/.meow/edge.json` (never contains keys or tokens except
/// the read-only wallet token required to fetch the summary).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalConfig {
    pub controller_url: String,
    pub edge_id: String,
    pub owner_id: String,
    pub subject_id: String,
    pub wallet_token: String,
    /// Per-device credential; preferred over legacy `wallet_token`.
    #[serde(default)]
    pub device_token: String,
    pub gateway_id: String,
    #[serde(default)]
    pub agreement_version: String,
    #[serde(default)]
    pub terms_version: String,
    #[serde(default)]
    pub consent_text: Option<String>,
    #[serde(default)]
    pub tos_url: Option<String>,
}

impl LocalConfig {
    /// Credential used for wallet/pairing calls: `dev-` when available,
    /// falling back to the legacy `wlt-` token for older `edge.json` files.
    pub fn auth_token(&self) -> &str {
        if self.device_token.is_empty() {
            &self.wallet_token
        } else {
            &self.device_token
        }
    }
}

/// Consent versions the server would record for a join, fetched before the
/// user clicks agree (`GET /api/v1/billing/join/terms`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct JoinTerms {
    pub agreement_version: String,
    pub terms_version: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_token_prefers_device_and_falls_back_to_legacy_wallet() {
        let cfg: LocalConfig = serde_json::from_str(
            r#"{
                "controller_url": "https://cp.example.com",
                "edge_id": "a",
                "owner_id": "o",
                "subject_id": "s",
                "wallet_token": "wlt-legacy",
                "gateway_id": "g"
            }"#,
        )
        .unwrap();
        assert_eq!(cfg.device_token, "");
        assert_eq!(cfg.auth_token(), "wlt-legacy");

        let mut modern = cfg;
        modern.device_token = "dev-new".into();
        assert_eq!(modern.auth_token(), "dev-new");
    }
}

/// Read-only wallet summary returned by `GET /api/v1/billing/wallet/summary`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WalletInfo {
    pub owner_id: String,
    pub today_contributed: i64,
    pub total_earned: i64,
    pub balance: i64,
    pub hold: i64,
    pub pending: i64,
    pub available: i64,
}

/// Short-lived, scope-restricted `acc-` session derived from `dev-` via
/// `POST /api/v1/account/device-session`. Lives in memory only; never written
/// to disk or logs.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceSessionView {
    pub access_token: String,
    pub expires_in_ms: u64,
    pub session_id: String,
    pub account_id: String,
    pub device_id: String,
    pub must_accept_terms: bool,
    pub terms_version: String,
    pub scope: Vec<String>,
}

/// Local 0600 state for the desktop consumer mode
/// (`~/.meow/consumer-state.json`). `proxy_pass` is the only plaintext secret
/// stored here; `Debug` deliberately redacts it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConsumerState {
    pub version: u32,
    pub account_id: String,
    pub credential_hash: String,
    pub proxy_user: String,
    pub proxy_pass: String,
    pub endpoint: String,
    pub port: u16,
    pub issued_ts_ms: u64,
    pub system_proxy_enabled: bool,
}

impl Default for ConsumerState {
    fn default() -> Self {
        Self {
            version: 1,
            account_id: String::new(),
            credential_hash: String::new(),
            proxy_user: String::new(),
            proxy_pass: String::new(),
            endpoint: String::new(),
            port: 443,
            issued_ts_ms: 0,
            system_proxy_enabled: false,
        }
    }
}

impl std::fmt::Debug for ConsumerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsumerState")
            .field("version", &self.version)
            .field("account_id", &self.account_id)
            .field("credential_hash", &self.credential_hash)
            .field("proxy_user", &self.proxy_user)
            .field("proxy_pass", &"<redacted>")
            .field("endpoint", &self.endpoint)
            .field("port", &self.port)
            .field("issued_ts_ms", &self.issued_ts_ms)
            .field("system_proxy_enabled", &self.system_proxy_enabled)
            .finish()
    }
}

impl ConsumerState {
    pub fn has_secret(&self) -> bool {
        self.version == 1 && !self.proxy_pass.is_empty() && !self.proxy_user.is_empty()
    }
}

/// One-time credential issue/rotate result. `Debug` redacts the plaintext
/// password so it can never reach a diagnostic log.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IssuedCredential {
    pub credential_hash: String,
    pub label: String,
    pub source: String,
    pub subject_id: String,
    pub proxy_user: Option<String>,
    pub proxy_pass: Option<String>,
}

impl std::fmt::Debug for IssuedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedCredential")
            .field("credential_hash", &self.credential_hash)
            .field("label", &self.label)
            .field("source", &self.source)
            .field("subject_id", &self.subject_id)
            .field("proxy_user", &self.proxy_user)
            .field(
                "proxy_pass",
                &self.proxy_pass.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CredentialView {
    pub credential_hash: String,
    pub proxy_user: String,
    pub label: String,
    pub can_dial: bool,
    pub available_points: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectionView {
    pub endpoint: String,
    pub port: u16,
    pub configured: bool,
    pub consumption_enabled: bool,
    pub clash_template: String,
    pub credentials: Vec<CredentialView>,
    pub notice: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UsageDay {
    pub date: String,
    pub points: i64,
    pub billable_bytes: u64,
    pub sessions: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UsageView {
    pub days: u32,
    pub from_date: String,
    pub to_date: String,
    pub total_points: i64,
    pub total_billable_bytes: u64,
    pub daily: Vec<UsageDay>,
}
