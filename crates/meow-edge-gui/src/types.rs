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

    #[test]
    fn consumer_state_loads_legacy_json_without_routing() {
        let legacy = r#"{"version":1,"account_id":"acct_a","credential_hash":"cred_a","proxy_user":"cred_a","proxy_pass":"ps_secret","endpoint":"proxy.example.com","port":443,"issued_ts_ms":1,"system_proxy_enabled":false}"#;
        let state: ConsumerState = serde_json::from_str(legacy).unwrap();
        assert!(state.has_secret());
        assert_eq!(state.routing.mode, RoutingMode::BypassOnly);
        assert!(state.routing.direct_suffixes.is_empty());
        assert!(!format!("{state:?}").contains("ps_secret"));

        let mut updated = state.clone();
        updated.routing.insert_suffix("example.com").unwrap();
        updated.routing.mode = RoutingMode::CustomDirect;
        let encoded = serde_json::to_string(&updated).unwrap();
        let reloaded: ConsumerState = serde_json::from_str(&encoded).unwrap();
        assert_eq!(reloaded, updated);
    }

    #[test]
    fn statement_periods_expand_into_seven_utc_days_without_inventing_history() {
        // 2026-12-28 is day 20815 since the epoch.
        let today = parse_utc_date_days("2026-12-28").unwrap();
        assert_eq!(today, 20815);
        let view: StatementView = serde_json::from_str(
            r#"{
                "days": 7,
                "periods": [
                    {"date": "2026-12-22", "contributed": 99, "consumed": 3},
                    {"date": "2026-12-26", "contributed": 12},
                    {"date": "2026-12-28", "contributed": 18},
                    {"date": "bad-date", "contributed": 7}
                ]
            }"#,
        )
        .unwrap();
        assert_eq!(view.seven_day_series(today), [99, 0, 0, 0, 12, 0, 18]);
        assert_eq!(view.seven_day_total(today), 129);
        assert_eq!(StatementView::default().seven_day_series(today), [0; 7]);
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

/// One UTC-day settlement period from `GET /api/v1/account/statements?days=7`.
/// Only the contribution field is consumed here; the endpoint returns more
/// fields which serde ignores.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StatementDay {
    pub date: String,
    pub contributed: i64,
}

/// Daily contribution history used by the main screen's 7-day trend line.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StatementView {
    pub days: u32,
    pub periods: Vec<StatementDay>,
}

/// Days since 1970-01-01 for a `YYYY-MM-DD` UTC date.
fn parse_utc_date_days(date: &str) -> Option<i64> {
    let mut parts = date.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

/// Today's UTC day number (days since 1970-01-01).
pub fn utc_today_days() -> i64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    secs.div_euclid(86_400)
}

impl StatementView {
    /// Expand the sparse settlement periods into seven UTC days ending at
    /// `today_days` (index 0 = six days ago, index 6 = today). Missing days
    /// stay zero: no contribution is ever invented for the chart.
    pub fn seven_day_series(&self, today_days: i64) -> [i64; 7] {
        let mut series = [0i64; 7];
        for period in &self.periods {
            let Some(day) = parse_utc_date_days(&period.date) else {
                continue;
            };
            let offset = today_days - day;
            if (0..7).contains(&offset) {
                let idx = (6 - offset) as usize;
                series[idx] = series[idx].saturating_add(period.contributed.max(0));
            }
        }
        series
    }

    pub fn seven_day_total(&self, today_days: i64) -> i64 {
        self.seven_day_series(today_days)
            .into_iter()
            .fold(0i64, i64::saturating_add)
    }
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

/// Maximum number of user-configured direct-connect domain suffixes.
pub const MAX_DIRECT_SUFFIXES: usize = 50;

/// Local-only routing scope for the loopback proxy forwarder. Never uploaded
/// to the platform and never part of the `connection` response contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    #[default]
    BypassOnly,
    CustomDirect,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingConfig {
    pub mode: RoutingMode,
    /// Lowercase domain suffixes such as `example.com` or `corp.internal`.
    /// Suffix-boundary matching only; no wildcards, CIDRs, regex or ports.
    pub direct_suffixes: Vec<String>,
}

impl RoutingConfig {
    /// Validate and normalize a single user-entered suffix.
    pub fn validate_suffix(input: &str) -> Result<String, String> {
        let suffix = input.trim().to_ascii_lowercase();
        if suffix.is_empty() {
            return Err("请输入直连域名后缀。".into());
        }
        if suffix.len() > 253 {
            return Err("域名后缀过长。".into());
        }
        if suffix.parse::<std::net::Ipv4Addr>().is_ok()
            || suffix.parse::<std::net::Ipv6Addr>().is_ok()
        {
            return Err("请填写域名后缀，不要填写 IP 地址。".into());
        }
        let Some((_, tld)) = suffix.rsplit_once('.') else {
            return Err("请填写完整域名后缀，例如 example.com。".into());
        };
        if tld.is_empty() {
            return Err("域名后缀格式不正确。".into());
        }
        for label in suffix.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err("域名后缀格式不正确。".into());
            }
            if !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                || label.starts_with('-')
                || label.ends_with('-')
            {
                return Err("仅支持小写字母、数字与连字符，不支持通配符或端口。".into());
            }
        }
        Ok(suffix)
    }

    pub fn insert_suffix(&mut self, input: &str) -> Result<(), String> {
        let suffix = Self::validate_suffix(input)?;
        if self.direct_suffixes.iter().any(|s| s == &suffix) {
            return Err("该直连域名已在列表中。".into());
        }
        if self.direct_suffixes.len() >= MAX_DIRECT_SUFFIXES {
            return Err(format!("直连域名最多 {MAX_DIRECT_SUFFIXES} 条。"));
        }
        self.direct_suffixes.push(suffix);
        Ok(())
    }

    pub fn remove_suffix(&mut self, input: &str) {
        let suffix = input.trim().to_ascii_lowercase();
        self.direct_suffixes.retain(|s| s != &suffix);
    }

    /// Suffix-boundary match against a hostname (never an IP literal).
    pub fn matches_direct(&self, host: &str) -> bool {
        if self.mode != RoutingMode::CustomDirect {
            return false;
        }
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty()
            || host.parse::<std::net::Ipv4Addr>().is_ok()
            || host.parse::<std::net::Ipv6Addr>().is_ok()
        {
            return false;
        }
        self.direct_suffixes
            .iter()
            .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
    }

    pub fn is_direct_enabled(&self) -> bool {
        self.mode == RoutingMode::CustomDirect && !self.direct_suffixes.is_empty()
    }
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
    pub routing: RoutingConfig,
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
            routing: RoutingConfig::default(),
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
            .field("routing", &self.routing)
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

/// Quota snapshot returned by `GET /api/v1/account/invites`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SelfInviteLimits {
    pub daily_limit: usize,
    pub total_limit: usize,
    pub used_today: usize,
    pub used_total: usize,
    pub min_account_age_ms: u64,
    pub gateway_configured: bool,
    pub eligible: bool,
    pub no_points_reward: bool,
    pub multi_level_distribution: bool,
}

/// One-time invite returned once by `POST /api/v1/account/invites`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IssuedInvite {
    pub invite_code: String,
    pub code_hash: String,
    pub expires_ts_ms: u64,
    pub max_uses: usize,
}
