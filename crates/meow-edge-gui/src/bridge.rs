//! Bridge between the fenestra GUI and the local edge / controller.
//!
//! All network work happens on `Cmd::task` worker threads, never on the UI
//! thread. Secrets are read from `~/.meow/edge.json` (0600) and never logged
//! or rendered.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};

use crate::prefs::{self, UiPrefs};
use crate::system_proxy::{self, ProxyRestoreSnapshot, SystemProxyConfig};
use crate::types::{
    ConnectionView, ConsumerState, DeviceSessionView, IssuedCredential, IssuedInvite, JoinTerms,
    LocalConfig, SelfInviteLimits, StatementView, UsageView, WalletInfo,
};

/// How long a pause/resume command waits for the edge agent to acknowledge
/// it in its status snapshot before reporting a failure.
const CONTROL_ACK_TIMEOUT: Duration = Duration::from_secs(2);
const CONTROL_ACK_POLL: Duration = Duration::from_millis(100);

/// Injectable bridge so headless UI tests can drive the full flow offline.
pub trait Bridge: Send + Sync {
    fn load_config(&self) -> Option<LocalConfig>;
    fn fetch_wallet(&self, cfg: &LocalConfig) -> Result<WalletInfo, String>;
    /// Daily contribution periods for the 7-day trend line. `token` is an
    /// optional cached `acc-` session; the bridge mints one via `dev-` when
    /// absent, and always returns the token it used so the caller can cache it.
    fn fetch_statements(
        &self,
        cfg: &LocalConfig,
        token: Option<&str>,
    ) -> Result<(StatementView, String), String>;
    fn read_status(&self) -> Option<meow_iroh::EdgeStatus>;
    /// Send a control command; pause/resume wait for the status snapshot to
    /// reflect the change so the UI does not snap back for one poll cycle.
    fn send_command(&self, cmd: meow_iroh::ControlCommand) -> Result<(), String>;
    /// Exchange the invite for edge credentials and persist `edge.json`.
    /// Installing the background service is a separate step
    /// ([`Bridge::ensure_service`]) so a service failure does not fail an
    /// already-completed join or make the user retry a one-time invite.
    fn join(
        &self,
        invite: &str,
        controller: &str,
        owner_consent: &str,
    ) -> Result<LocalConfig, String>;
    /// Install/refresh the per-user service that keeps `meow iroh-edge`
    /// running and start it.
    fn ensure_service(&self, cfg: &LocalConfig) -> Result<(), String>;
    fn revoke(&self, cfg: &LocalConfig) -> Result<(), String>;
    /// Read clipboard text for the join screen's paste button.
    fn read_clipboard(&self) -> Result<String, String>;
    /// Fetch the consent versions the server would record for a join, so
    /// the consent screen can show the real versions before agreeing.
    fn fetch_join_terms(&self, controller_url: &str) -> Result<JoinTerms, String>;
    /// Mint a one-time, 10-minute `pair-` code from the authorized device
    /// credential (`dev-`, falling back to legacy `wlt-`).
    fn issue_pairing_code(&self, cfg: &LocalConfig) -> Result<String, String>;
    /// Copy text to the system clipboard.
    fn write_clipboard(&self, text: &str) -> Result<(), String> {
        crate::clipboard::write_text(text)
    }
    /// Current platform terms version (public endpoint; used when the device
    /// session hits `terms_required`).
    fn fetch_platform_terms(&self, cfg: &LocalConfig) -> Result<JoinTerms, String>;
    /// Exchange `dev-` for a short-lived, scope-restricted `acc-` session.
    fn exchange_device_session(&self, cfg: &LocalConfig) -> Result<DeviceSessionView, String>;
    fn get_connection(&self, cfg: &LocalConfig, token: &str) -> Result<ConnectionView, String>;
    fn get_usage(&self, cfg: &LocalConfig, token: &str, days: u32) -> Result<UsageView, String>;
    fn transfer(
        &self,
        cfg: &LocalConfig,
        token: &str,
        credential_hash: &str,
        amount: i64,
        idempotency_key: &str,
    ) -> Result<(), String>;
    fn issue_credential(
        &self,
        cfg: &LocalConfig,
        token: &str,
        label: &str,
    ) -> Result<IssuedCredential, String>;
    fn rotate_credential(
        &self,
        cfg: &LocalConfig,
        token: &str,
        credential_hash: &str,
    ) -> Result<IssuedCredential, String>;
    fn revoke_credential(
        &self,
        cfg: &LocalConfig,
        token: &str,
        credential_hash: &str,
    ) -> Result<(), String>;
    fn accept_terms(
        &self,
        cfg: &LocalConfig,
        token: &str,
        terms_version: &str,
    ) -> Result<(), String>;
    fn load_consumer_state(&self) -> Option<ConsumerState>;
    fn save_consumer_state(&self, state: &ConsumerState) -> Result<(), String>;
    fn clear_consumer_state(&self) -> Result<(), String>;
    /// OS proxy inspection / mutation and 0600 restore snapshot persistence.
    fn read_system_proxy(&self) -> Result<SystemProxyConfig, String>;
    fn write_system_proxy(&self, config: &SystemProxyConfig) -> Result<(), String>;
    fn load_proxy_restore(&self) -> Option<ProxyRestoreSnapshot>;
    fn save_proxy_restore(&self, snapshot: &ProxyRestoreSnapshot) -> Result<(), String>;
    fn clear_proxy_restore(&self) -> Result<(), String>;
    /// Quota snapshot for self-service invites (defaults keep offline test
    /// bridges compiling without implementing the network call).
    fn self_invite_limits(
        &self,
        _cfg: &LocalConfig,
        _token: &str,
    ) -> Result<SelfInviteLimits, String> {
        Err("当前版本不支持查询邀请额度".into())
    }
    /// Mint a one-time `inv-` invite for a friend, quota-capped by the server.
    fn issue_self_invite(
        &self,
        _cfg: &LocalConfig,
        _token: &str,
    ) -> Result<IssuedInvite, String> {
        Err("当前版本不支持生成邀请码".into())
    }
    /// Last chosen colour mode, if the user has picked one before.
    fn load_dark_mode(&self) -> Option<bool> {
        None
    }
    /// Persist the user's colour mode choice.
    fn save_dark_mode(&self, dark: bool) {
        let _ = dark;
    }
}

/// Default edge configuration path (`~/.meow/edge.json`).
pub fn edge_config_path() -> PathBuf {
    meow_iroh::default_control_dir().join("edge.json")
}

fn edge_key_path() -> PathBuf {
    meow_iroh::default_control_dir().join("edge.key")
}

/// Local 0600 state for desktop consumer mode (`~/.meow/consumer-state.json`).
pub fn consumer_state_path() -> PathBuf {
    meow_iroh::default_control_dir().join("consumer-state.json")
}

fn api_error(status: u16, body: &Value) -> String {
    match body.get("error").and_then(Value::as_str).unwrap_or("") {
        "terms_required" => "平台条款已更新，请在应用内确认后再继续。".into(),
        "insufficient_scope" | "unauthorized" => {
            "设备授权已失效，请退出连接模式后重新进入。".into()
        }
        "consumption_disabled" => "当前平台暂未开放消费功能。".into(),
        "insufficient_points" => "可用积分不足，请先划转更多积分。".into(),
        "credential_revoked" | "credential_not_found" => "消费凭证已失效，请重新签发。".into(),
        "transfer_limit_exceeded" => "已达到划转限额，请稍后再试。".into(),
        "invite_account_too_new" => "入网未满 24 小时，暂时不能邀请好友。".into(),
        "invite_limit_exceeded" => "邀请额度已用完，请稍后再试。".into(),
        "invite_bootstrap_unavailable" => "平台暂未开放邀请好友功能。".into(),
        "invite_issue_failed" => "生成邀请码失败，请稍后重试。".into(),
        _ => format!("平台请求未成功（HTTP {status}）"),
    }
}

fn get_json<T: DeserializeOwned>(url: &str, bearer: Option<&str>) -> Result<T, String> {
    let mut req = http_client()?.get(url);
    if let Some(token) = bearer {
        req = req.bearer_auth(token);
    }
    let resp = req.send().map_err(|_| "无法连接积分服务".to_owned())?;
    let status = resp.status();
    let body: Value = resp.json().map_err(|_| "积分响应解析失败".to_owned())?;
    if !status.is_success() {
        return Err(api_error(status.as_u16(), &body));
    }
    serde_json::from_value(body).map_err(|_| "积分响应解析失败".to_owned())
}

fn post_json<T: DeserializeOwned>(
    url: &str,
    bearer: Option<&str>,
    payload: Value,
) -> Result<T, String> {
    let mut req = http_client()?.post(url).json(&payload);
    if let Some(token) = bearer {
        req = req.bearer_auth(token);
    }
    let resp = req.send().map_err(|_| "无法连接积分服务".to_owned())?;
    let status = resp.status();
    let body: Value = resp.json().map_err(|_| "积分响应解析失败".to_owned())?;
    if !status.is_success() {
        return Err(api_error(status.as_u16(), &body));
    }
    serde_json::from_value(body).map_err(|_| "积分响应解析失败".to_owned())
}

fn delete_json<T: DeserializeOwned>(url: &str, bearer: Option<&str>) -> Result<T, String> {
    let mut req = http_client()?.delete(url);
    if let Some(token) = bearer {
        req = req.bearer_auth(token);
    }
    let resp = req.send().map_err(|_| "无法连接积分服务".to_owned())?;
    let status = resp.status();
    let body: Value = resp.json().map_err(|_| "积分响应解析失败".to_owned())?;
    if !status.is_success() {
        return Err(api_error(status.as_u16(), &body));
    }
    serde_json::from_value(body).map_err(|_| "积分响应解析失败".to_owned())
}

pub(crate) fn save_json_private<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("cannot create config dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let body = serde_json::to_vec_pretty(value)
        .map_err(|e| format!("config serialization failed: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    let mut options = fs::OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp)
        .map_err(|e| format!("config open failed: {e}"))?;
    file.write_all(&body)
        .map_err(|e| format!("config write failed: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("config fsync failed: {e}"))?;
    drop(file);
    fs::rename(&tmp, path).map_err(|e| format!("config rename failed: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn edge_binary_name() -> &'static str {
    if cfg!(windows) {
        "meow.exe"
    } else {
        "meow"
    }
}

/// Locate the `meow` binary that implements `iroh-edge`.
///
/// Order: `MEOW_EDGE_BIN` override, a sibling of this GUI executable (the
/// layout of a packaged app), then `PATH`.
pub fn resolve_edge_binary() -> Result<PathBuf, String> {
    if let Some(explicit) = std::env::var_os("MEOW_EDGE_BIN") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Ok(path);
        }
        return Err("MEOW_EDGE_BIN 指向的文件不存在。".into());
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(edge_binary_name());
            if sibling.is_file() {
                return Ok(sibling);
            }
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join(edge_binary_name());
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err("找不到后台服务程序 meow，请重新安装完整的程序包。".into())
}

fn http_client() -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("HTTP client unavailable: {e}"))
}

fn config_from_file(cfg: &meow_iroh::EdgeConfigFile) -> LocalConfig {
    LocalConfig {
        controller_url: cfg.controller_url.clone(),
        edge_id: cfg.edge_id.clone(),
        owner_id: cfg.owner_id.clone(),
        subject_id: cfg.subject_id.clone(),
        wallet_token: cfg.wallet_token.clone(),
        device_token: cfg.device_token.clone(),
        gateway_id: cfg.gateway_id.clone(),
        agreement_version: cfg.agreement_version.clone(),
        terms_version: cfg.terms_version.clone(),
        consent_text: cfg.consent_text.clone(),
        tos_url: cfg.tos_url.clone(),
    }
}

/// Production bridge: local 0600 files + controller HTTPS APIs + user-level
/// service installation.
pub struct RealBridge;

impl RealBridge {
    fn probe_egress_ip() -> Option<String> {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
            .ok()?;
        let ip = client
            .get(meow_iroh::DEFAULT_EGRESS_URL)
            .send()
            .ok()?
            .text()
            .ok()?
            .trim()
            .to_owned();
        ip.parse::<std::net::IpAddr>().ok()?;
        Some(ip)
    }

    fn wait_for_pause(want_paused: bool) -> Result<(), String> {
        let deadline = std::time::Instant::now() + CONTROL_ACK_TIMEOUT;
        loop {
            if let Some(status) = meow_iroh::read_status() {
                if !status.running {
                    return Err("后台服务没有在运行，请先点「启动服务」。".into());
                }
                if status.paused == want_paused {
                    return Ok(());
                }
            }
            if std::time::Instant::now() >= deadline {
                return Err("后台服务没有响应切换，请稍后重试。".into());
            }
            std::thread::sleep(CONTROL_ACK_POLL);
        }
    }
}

impl Bridge for RealBridge {
    fn load_config(&self) -> Option<LocalConfig> {
        let cfg = meow_iroh::load_edge_config_file(&edge_config_path()).ok()?;
        Some(config_from_file(&cfg))
    }

    fn fetch_wallet(&self, cfg: &LocalConfig) -> Result<WalletInfo, String> {
        let url = format!(
            "{}/api/v1/billing/wallet/summary",
            cfg.controller_url.trim_end_matches('/')
        );
        let resp = http_client()?
            .get(&url)
            .bearer_auth(cfg.auth_token())
            .send()
            .map_err(|e| format!("无法连接积分服务：{e}"))?;
        if !resp.status().is_success() {
            return Err(format!("积分查询失败（HTTP {}）", resp.status().as_u16()));
        }
        resp.json::<WalletInfo>()
            .map_err(|e| format!("积分响应解析失败：{e}"))
    }

    fn fetch_statements(
        &self,
        cfg: &LocalConfig,
        token: Option<&str>,
    ) -> Result<(StatementView, String), String> {
        let access_token = match token.filter(|t| t.starts_with("acc-")) {
            Some(t) => t.to_owned(),
            None => self.exchange_device_session(cfg)?.access_token,
        };
        let url = format!(
            "{}/api/v1/account/statements?days=7",
            cfg.controller_url.trim_end_matches('/')
        );
        let view: StatementView = get_json(&url, Some(&access_token))?;
        Ok((view, access_token))
    }

    fn read_status(&self) -> Option<meow_iroh::EdgeStatus> {
        meow_iroh::read_status()
    }

    fn send_command(&self, cmd: meow_iroh::ControlCommand) -> Result<(), String> {
        let want_paused = match cmd {
            meow_iroh::ControlCommand::Pause => Some(true),
            meow_iroh::ControlCommand::Resume => Some(false),
            meow_iroh::ControlCommand::Stop => None,
        };
        meow_iroh::send_command(cmd).map(|_| ())?;
        match want_paused {
            Some(want) => Self::wait_for_pause(want),
            None => Ok(()),
        }
    }

    fn join(
        &self,
        invite: &str,
        controller: &str,
        owner_consent: &str,
    ) -> Result<LocalConfig, String> {
        let invite = invite.trim();
        // A complete invite URL names its own controller; never let a stale
        // controller field turn a valid link into a mismatch error.
        let is_url = invite.starts_with("https://") || invite.starts_with("http://");
        let controller_override = if is_url { None } else { Some(controller) };
        let (controller_url, invite_code) =
            meow_iroh::parse_invite_arg(invite, controller_override)?;
        let key_path = edge_key_path();
        let endpoint_id = meow_iroh::endpoint_id_from_key(&key_path)
            .map_err(|e| e.to_string())?
            .to_string();
        let egress_ip = Self::probe_egress_ip();
        let joined = meow_iroh::join_invite(
            &controller_url,
            &invite_code,
            &endpoint_id,
            egress_ip.as_deref(),
            owner_consent,
            None,
        )?;
        let bootstrap = &joined["bootstrap"];
        let file_cfg = meow_iroh::EdgeConfigFile {
            version: meow_iroh::EDGE_CONFIG_VERSION,
            gateway_id: bootstrap["gateway_id"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            key_path,
            relay_urls: bootstrap["relay_urls"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default(),
            controller_url: controller_url.clone(),
            edge_id: joined["edge_id"].as_str().unwrap_or_default().to_owned(),
            report_token: joined["report_token"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            wallet_token: joined["wallet_token"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            device_token: joined["device_token"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            owner_id: joined["owner_id"].as_str().unwrap_or_default().to_owned(),
            subject_id: joined["subject_id"].as_str().unwrap_or_default().to_owned(),
            agreement_version: joined["agreement_version"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            terms_version: joined["terms_version"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            egress_probe_url: None,
            ca_cert_pem: None,
            tos_url: bootstrap["tos_url"].as_str().map(str::to_owned),
            consent_text: bootstrap["consent_text"].as_str().map(str::to_owned),
            max_streams: None,
        };
        if file_cfg.gateway_id.is_empty() || file_cfg.report_token.is_empty() {
            return Err("入网响应缺少必要字段".into());
        }
        let local = config_from_file(&file_cfg);
        meow_iroh::save_edge_config_file(&edge_config_path(), &file_cfg)?;
        Ok(local)
    }

    fn ensure_service(&self, _cfg: &LocalConfig) -> Result<(), String> {
        let exe = resolve_edge_binary()?;
        meow_iroh::install_edge_service(&exe, &edge_config_path())
    }

    fn revoke(&self, cfg: &LocalConfig) -> Result<(), String> {
        let url = format!(
            "{}/api/v1/billing/wallet/revoke",
            cfg.controller_url.trim_end_matches('/')
        );
        let resp = http_client()?
            .post(&url)
            .bearer_auth(cfg.auth_token())
            .json(&json!({"edge_id": cfg.edge_id, "reason": "user opted out"}))
            .send()
            .map_err(|e| format!("撤销授权失败：{e}"))?;
        if !resp.status().is_success() {
            return Err(format!("撤销授权被拒绝（HTTP {}）", resp.status().as_u16()));
        }
        let _ = meow_iroh::send_command(meow_iroh::ControlCommand::Stop);
        let _ = meow_iroh::uninstall_edge_service();
        let _ = std::fs::remove_file(edge_config_path());
        let _ = self.clear_consumer_state();
        Ok(())
    }

    fn read_clipboard(&self) -> Result<String, String> {
        crate::clipboard::read_text()
    }

    fn fetch_join_terms(&self, controller_url: &str) -> Result<JoinTerms, String> {
        let url = format!(
            "{}/api/v1/billing/join/terms",
            controller_url.trim_end_matches('/')
        );
        let resp = http_client()?
            .get(&url)
            .send()
            .map_err(|e| format!("无法连接积分服务：{e}"))?;
        if !resp.status().is_success() {
            return Err(format!("积分查询失败（HTTP {}）", resp.status().as_u16()));
        }
        resp.json::<JoinTerms>()
            .map_err(|e| format!("积分响应解析失败：{e}"))
    }

    fn issue_pairing_code(&self, cfg: &LocalConfig) -> Result<String, String> {
        let url = format!(
            "{}/api/v1/account/pairing-codes",
            cfg.controller_url.trim_end_matches('/')
        );
        let resp = http_client()?
            .post(&url)
            .bearer_auth(cfg.auth_token())
            .json(&json!({}))
            .send()
            .map_err(|e| format!("无法连接配对服务：{e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "配对码签发被拒绝（HTTP {}）",
                resp.status().as_u16()
            ));
        }
        let value: Value = resp.json().map_err(|e| format!("配对响应解析失败：{e}"))?;
        let code = value["pairing_code"]
            .as_str()
            .filter(|c| c.starts_with("pair-"))
            .map(str::to_owned)
            .ok_or_else(|| "配对响应缺少配对码".to_owned())?;
        Ok(code)
    }

    fn fetch_platform_terms(&self, cfg: &LocalConfig) -> Result<JoinTerms, String> {
        let url = format!(
            "{}/api/v1/account/terms",
            cfg.controller_url.trim_end_matches('/')
        );
        get_json(&url, None)
    }

    fn exchange_device_session(&self, cfg: &LocalConfig) -> Result<DeviceSessionView, String> {
        let url = format!(
            "{}/api/v1/account/device-session",
            cfg.controller_url.trim_end_matches('/')
        );
        post_json(&url, Some(cfg.auth_token()), json!({}))
    }

    fn get_connection(&self, cfg: &LocalConfig, token: &str) -> Result<ConnectionView, String> {
        let url = format!(
            "{}/api/v1/account/connection",
            cfg.controller_url.trim_end_matches('/')
        );
        get_json(&url, Some(token))
    }

    fn get_usage(&self, cfg: &LocalConfig, token: &str, days: u32) -> Result<UsageView, String> {
        let url = format!(
            "{}/api/v1/account/usage?days={}",
            cfg.controller_url.trim_end_matches('/'),
            days.clamp(1, 90)
        );
        get_json(&url, Some(token))
    }

    fn transfer(
        &self,
        cfg: &LocalConfig,
        token: &str,
        credential_hash: &str,
        amount: i64,
        idempotency_key: &str,
    ) -> Result<(), String> {
        let url = format!(
            "{}/api/v1/account/transfers",
            cfg.controller_url.trim_end_matches('/')
        );
        let _: Value = post_json(
            &url,
            Some(token),
            json!({
                "credential_hash": credential_hash,
                "amount": amount,
                "idempotency_key": idempotency_key,
            }),
        )?;
        Ok(())
    }

    fn issue_credential(
        &self,
        cfg: &LocalConfig,
        token: &str,
        label: &str,
    ) -> Result<IssuedCredential, String> {
        let url = format!(
            "{}/api/v1/account/credentials",
            cfg.controller_url.trim_end_matches('/')
        );
        post_json(&url, Some(token), json!({ "label": label }))
    }

    fn rotate_credential(
        &self,
        cfg: &LocalConfig,
        token: &str,
        credential_hash: &str,
    ) -> Result<IssuedCredential, String> {
        let url = format!(
            "{}/api/v1/account/credentials/{}/rotate",
            cfg.controller_url.trim_end_matches('/'),
            credential_hash
        );
        post_json(&url, Some(token), json!({}))
    }

    fn revoke_credential(
        &self,
        cfg: &LocalConfig,
        token: &str,
        credential_hash: &str,
    ) -> Result<(), String> {
        let url = format!(
            "{}/api/v1/account/credentials/{}",
            cfg.controller_url.trim_end_matches('/'),
            credential_hash
        );
        let _: Value = delete_json(&url, Some(token))?;
        Ok(())
    }

    fn accept_terms(
        &self,
        cfg: &LocalConfig,
        token: &str,
        terms_version: &str,
    ) -> Result<(), String> {
        let url = format!(
            "{}/api/v1/account/terms/accept",
            cfg.controller_url.trim_end_matches('/')
        );
        let _: Value = post_json(&url, Some(token), json!({ "terms_version": terms_version }))?;
        Ok(())
    }

    fn self_invite_limits(
        &self,
        cfg: &LocalConfig,
        token: &str,
    ) -> Result<SelfInviteLimits, String> {
        let url = format!(
            "{}/api/v1/account/invites",
            cfg.controller_url.trim_end_matches('/')
        );
        get_json(&url, Some(token))
    }

    fn issue_self_invite(
        &self,
        cfg: &LocalConfig,
        token: &str,
    ) -> Result<IssuedInvite, String> {
        let url = format!(
            "{}/api/v1/account/invites",
            cfg.controller_url.trim_end_matches('/')
        );
        post_json(&url, Some(token), json!({}))
    }

    fn load_consumer_state(&self) -> Option<ConsumerState> {
        let bytes = fs::read(consumer_state_path()).ok()?;
        let state: ConsumerState = serde_json::from_slice(&bytes).ok()?;
        (state.version == 1).then_some(state)
    }

    fn save_consumer_state(&self, state: &ConsumerState) -> Result<(), String> {
        if state.version != 1 || !state.has_secret() {
            return Err("本地消费凭证无效".into());
        }
        save_json_private(&consumer_state_path(), state)
    }

    fn clear_consumer_state(&self) -> Result<(), String> {
        match fs::remove_file(consumer_state_path()) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("清除本地消费凭证失败：{err}")),
        }
    }

    fn read_system_proxy(&self) -> Result<SystemProxyConfig, String> {
        system_proxy::read_system_proxy()
    }

    fn write_system_proxy(&self, config: &SystemProxyConfig) -> Result<(), String> {
        system_proxy::write_system_proxy(config)
    }

    fn load_proxy_restore(&self) -> Option<ProxyRestoreSnapshot> {
        system_proxy::load_restore_snapshot()
    }

    fn save_proxy_restore(&self, snapshot: &ProxyRestoreSnapshot) -> Result<(), String> {
        system_proxy::save_restore_snapshot(snapshot)
    }

    fn clear_proxy_restore(&self) -> Result<(), String> {
        system_proxy::clear_restore_snapshot()
    }

    fn load_dark_mode(&self) -> Option<bool> {
        prefs::load().map(|p| p.dark_mode)
    }

    fn save_dark_mode(&self, dark: bool) {
        prefs::save(&UiPrefs { dark_mode: dark });
    }
}

/// Open an https/http URL in the OS default browser.
pub fn open_external(url: &str) -> Result<(), String> {
    let url = url.trim();
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("only http(s) links can be opened".into());
    }
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(target_os = "windows")]
    let mut command = {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "start", "", url]);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut command = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    let status = command
        .status()
        .map_err(|e| format!("cannot open browser: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("browser launcher failed".into())
    }
}

/// Helper for tests: parse a `WalletSummary` JSON payload without HTTP.
pub fn wallet_info_from_json(value: &Value) -> Result<WalletInfo, String> {
    serde_json::from_value(value.clone()).map_err(|e| format!("invalid wallet summary: {e}"))
}

/// Check a private file path has mode 0600 on unix (used in tests).
#[cfg(unix)]
pub fn is_private(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o777 == 0o600)
        .unwrap_or(false)
}
