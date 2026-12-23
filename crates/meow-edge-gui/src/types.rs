//! Pure data types for the desktop control panel.

use serde::{Deserialize, Serialize};

/// Which page of the control panel is visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    /// Invite code / QR entry and plain-language explanation.
    Join,
    /// One-page explicit consent (OBS-06 gate, mirrored in the UI).
    Consent,
    /// Status, three wallet numbers, pause / details / opt-out.
    Main,
    /// Wallet & node detail view.
    Details,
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

/// Consent versions the server would record for a join, fetched before the
/// user clicks agree (`GET /api/v1/billing/join/terms`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct JoinTerms {
    pub agreement_version: String,
    pub terms_version: String,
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
