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
