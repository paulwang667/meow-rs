//! OS HTTP/HTTPS proxy control, conflict detection and 0600 restore snapshots.
//!
//! Only macOS and Windows are written automatically; on Linux the UI offers
//! manual instructions instead of guessing across desktop environments.
//! The OS proxy always points at the loopback forwarder
//! ([`crate::local_proxy`]), never at the upstream entry with embedded
//! credentials, so the plaintext proxy password stays out of system settings.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::bridge::{save_json_private, Bridge};
use crate::local_proxy::{LocalProxyForwarder, ProxyCredentials};
use crate::types::{ConnectionView, ConsumerState};

/// Snapshot of the OS HTTP/HTTPS proxy configuration we are allowed to touch.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemProxyConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    /// Windows `ProxyOverride`; macOS leaves user-defined bypass domains alone.
    pub bypass: String,
}

/// Written to `~/.meow/proxy-restore.json` (0600) before changing OS settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyRestoreSnapshot {
    pub version: u32,
    pub original: SystemProxyConfig,
    pub local_host: String,
    pub local_port: u16,
    pub written_ts_ms: u64,
    pub pid: u32,
}

impl Default for ProxyRestoreSnapshot {
    fn default() -> Self {
        Self {
            version: 1,
            original: SystemProxyConfig::default(),
            local_host: "127.0.0.1".into(),
            local_port: 0,
            written_ts_ms: 0,
            pid: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreAction {
    /// Current OS proxy still points at our loopback forwarder; restore now.
    Restore,
    /// OS proxy already equals the original settings; only clear the snapshot.
    AlreadyRestored,
    /// Another program took over the OS proxy; do not overwrite it.
    OwnedByOther,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreOutcome {
    NoSnapshot,
    Restored,
    AlreadyRestored,
    OwnedByOther,
}

/// Whether this platform supports automatic OS proxy writes.
pub fn supported() -> bool {
    cfg!(any(target_os = "macos", target_os = "windows"))
}

/// 0600 snapshot path (`~/.meow/proxy-restore.json`).
pub fn restore_path() -> PathBuf {
    meow_iroh::default_control_dir().join("proxy-restore.json")
}

/// True when an enabled OS proxy belongs to someone other than our loopback
/// forwarder.
pub fn conflicts_with(current: &SystemProxyConfig, local_host: &str, local_port: u16) -> bool {
    current.enabled
        && !(current.host.eq_ignore_ascii_case(local_host) && current.port == local_port)
}

pub fn conflict_message(current: &SystemProxyConfig) -> String {
    format!(
        "检测到其他软件已占用系统代理（{}:{}），请先关闭对方后再试；不会覆盖现有设置。",
        current.host, current.port
    )
}

pub fn manual_instructions(endpoint: &str, port: u16) -> String {
    format!(
        "当前系统不支持自动修改代理设置，请在系统网络设置中手动填写 HTTP 代理 {endpoint}:{port}，用户名与密码请在「复制连接配置」中获取。"
    )
}

pub fn restore_action(
    current: &SystemProxyConfig,
    snapshot: &ProxyRestoreSnapshot,
) -> RestoreAction {
    if current.enabled
        && snapshot.local_port != 0
        && current.host.eq_ignore_ascii_case(&snapshot.local_host)
        && current.port == snapshot.local_port
    {
        RestoreAction::Restore
    } else if current == &snapshot.original {
        RestoreAction::AlreadyRestored
    } else {
        RestoreAction::OwnedByOther
    }
}

pub fn load_restore_snapshot() -> Option<ProxyRestoreSnapshot> {
    let bytes = std::fs::read(restore_path()).ok()?;
    let snapshot: ProxyRestoreSnapshot = serde_json::from_slice(&bytes).ok()?;
    (snapshot.version == 1).then_some(snapshot)
}

pub fn save_restore_snapshot(snapshot: &ProxyRestoreSnapshot) -> Result<(), String> {
    save_json_private(&restore_path(), snapshot)
}

pub fn clear_restore_snapshot() -> Result<(), String> {
    match std::fs::remove_file(restore_path()) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("无法清除代理还原快照：{err}")),
    }
}

pub fn new_snapshot(
    original: SystemProxyConfig,
    local_host: &str,
    local_port: u16,
) -> ProxyRestoreSnapshot {
    ProxyRestoreSnapshot {
        version: 1,
        original,
        local_host: local_host.to_owned(),
        local_port,
        written_ts_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64,
        pid: std::process::id(),
    }
}

/// Best-effort restore of a previously saved OS proxy snapshot. Shared by
/// crash recovery, mode switching, revocation, tray quit and signal handlers.
pub fn restore_system_proxy_snapshot(bridge: &dyn Bridge) -> Result<RestoreOutcome, String> {
    let Some(snapshot) = bridge.load_proxy_restore() else {
        return Ok(RestoreOutcome::NoSnapshot);
    };
    let current = bridge.read_system_proxy();
    let action = match &current {
        Ok(value) => restore_action(value, &snapshot),
        // Without a readable current state, still try to write the snapshot
        // back so we do not leave a stale OS proxy behind.
        Err(_) => RestoreAction::Restore,
    };
    let outcome = match action {
        RestoreAction::Restore => {
            bridge.write_system_proxy(&snapshot.original)?;
            RestoreOutcome::Restored
        }
        RestoreAction::AlreadyRestored => RestoreOutcome::AlreadyRestored,
        RestoreAction::OwnedByOther => RestoreOutcome::OwnedByOther,
    };
    bridge.clear_proxy_restore()?;
    if let Some(mut state) = bridge.load_consumer_state() {
        if state.system_proxy_enabled {
            state.system_proxy_enabled = false;
            let _ = bridge.save_consumer_state(&state);
        }
    }
    Ok(outcome)
}

/// Result of a successful OS proxy enable, including the owned loopback
/// forwarder and the snapshot needed to restore the previous settings.
#[derive(Clone)]
pub struct EnabledProxy {
    pub original: SystemProxyConfig,
    pub snapshot: ProxyRestoreSnapshot,
    pub forwarder: Arc<LocalProxyForwarder>,
}

impl std::fmt::Debug for EnabledProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnabledProxy")
            .field("original", &self.original)
            .field("snapshot", &self.snapshot)
            .field("local_addr", &self.forwarder.addr())
            .finish()
    }
}

/// Validate preconditions, start the loopback forwarder, write the 0600
/// restore snapshot and only then point the OS proxy at our loopback port.
/// Any failure rolls back every prior step.
pub fn enable(
    bridge: &dyn Bridge,
    state: &ConsumerState,
    connection: &ConnectionView,
) -> Result<EnabledProxy, String> {
    let endpoint = if !state.endpoint.is_empty() {
        state.endpoint.as_str()
    } else {
        connection.endpoint.as_str()
    };
    let port = if state.port != 0 {
        state.port
    } else {
        connection.port
    };
    if !supported() {
        return Err(manual_instructions(endpoint, port));
    }
    if !state.has_secret() {
        return Err("请先签发消费凭证，再开启系统代理。".into());
    }
    let available = connection
        .credentials
        .iter()
        .find(|cred| cred.credential_hash == state.credential_hash)
        .map(|cred| cred.available_points)
        .unwrap_or(0);
    if available <= 0 {
        return Err("消费凭证可用积分不足，请先划转额度再开启系统代理。".into());
    }
    // A leftover snapshot from a previous abnormal exit must be restored
    // before we inspect the current OS proxy state.
    if bridge.load_proxy_restore().is_some() {
        let _ = restore_system_proxy_snapshot(bridge);
    }

    let current = bridge.read_system_proxy()?;
    let forwarder = Arc::new(LocalProxyForwarder::start(ProxyCredentials {
        endpoint: endpoint.to_owned(),
        port,
        proxy_user: state.proxy_user.clone(),
        proxy_pass: state.proxy_pass.clone(),
    })?);
    let local_addr = forwarder.addr();
    let local_host = local_addr.ip().to_string();
    let local_port = local_addr.port();
    if conflicts_with(&current, &local_host, local_port) {
        return Err(conflict_message(&current));
    }

    let snapshot = new_snapshot(current.clone(), &local_host, local_port);
    bridge.save_proxy_restore(&snapshot)?;
    let desired = SystemProxyConfig {
        enabled: true,
        host: local_host.clone(),
        port: local_port,
        bypass: current.bypass.clone(),
    };
    if let Err(err) = bridge.write_system_proxy(&desired) {
        let _ = bridge.clear_proxy_restore();
        return Err(err);
    }
    let mut updated = state.clone();
    updated.system_proxy_enabled = true;
    if let Err(err) = bridge.save_consumer_state(&updated) {
        let _ = bridge.write_system_proxy(&current);
        let _ = bridge.clear_proxy_restore();
        return Err(err);
    }
    Ok(EnabledProxy {
        original: current,
        snapshot,
        forwarder,
    })
}

/// Restore the OS proxy and clear the local enabled flag.
pub fn disable_system_proxy(bridge: &dyn Bridge) -> Result<RestoreOutcome, String> {
    restore_system_proxy_snapshot(bridge)
}

/// Read the current OS proxy settings.
pub fn read_system_proxy() -> Result<SystemProxyConfig, String> {
    #[cfg(target_os = "macos")]
    {
        macos::read()
    }
    #[cfg(target_os = "windows")]
    {
        windows::read()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Err("当前平台不支持自动读取系统代理".into())
    }
}

/// Write the OS HTTP/HTTPS proxy settings.
pub fn write_system_proxy(config: &SystemProxyConfig) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        macos::write(config)
    }
    #[cfg(target_os = "windows")]
    {
        windows::write(config)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = config;
        Err("当前平台不支持自动修改系统代理".into())
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::process::Command;

    use super::*;

    fn run(args: &[&str]) -> Result<String, String> {
        let output = Command::new("networksetup")
            .args(args)
            .output()
            .map_err(|e| format!("无法调用 networksetup：{e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.to_ascii_lowercase().contains("administrator")
                || stderr.to_ascii_lowercase().contains("privilege")
            {
                return Err(
                    "macOS 修改系统代理需要管理员授权；请在系统弹窗中确认，或手动配置 HTTP 代理。"
                        .into(),
                );
            }
            return Err(format!("读取/修改系统代理失败：{}", stderr.trim()));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn active_service() -> Result<String, String> {
        let text = run(&["-listallnetworkservices"])?;
        let mut services = Vec::new();
        for line in text.lines().skip(1) {
            let name = line.trim();
            if name.is_empty()
                || name.starts_with('*')
                || name.starts_with("An asterisk")
                || name.starts_with("There aren't")
            {
                continue;
            }
            services.push(name.to_owned());
        }
        services
            .iter()
            .find(|name| name.eq_ignore_ascii_case("Wi-Fi"))
            .or_else(|| services.first())
            .cloned()
            .ok_or_else(|| "未找到可用的活动网络服务".into())
    }

    fn parse_proxy(text: &str) -> SystemProxyConfig {
        let mut cfg = SystemProxyConfig::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            match key.trim().to_ascii_lowercase().as_str() {
                "enabled" => cfg.enabled = value.trim().eq_ignore_ascii_case("yes"),
                "server" => cfg.host = value.trim().to_owned(),
                "port" => cfg.port = value.trim().parse().unwrap_or(0),
                _ => {}
            }
        }
        cfg
    }

    pub fn read() -> Result<SystemProxyConfig, String> {
        let service = active_service()?;
        let web = parse_proxy(&run(&["-getwebproxy", &service])?);
        let secure = parse_proxy(&run(&["-getsecurewebproxy", &service])?);
        // Both HTTP and HTTPS proxies are managed together; if the user has
        // divergent settings, report them as occupied rather than guessing.
        if web.enabled != secure.enabled
            || (web.enabled && (web.host != secure.host || web.port != secure.port))
        {
            return Ok(SystemProxyConfig {
                enabled: true,
                host: if web.host.is_empty() {
                    secure.host
                } else {
                    web.host
                },
                port: if web.port != 0 { web.port } else { secure.port },
                bypass: String::new(),
            });
        }
        Ok(web)
    }

    pub fn write(config: &SystemProxyConfig) -> Result<(), String> {
        let service = active_service()?;
        let (host, port) = if config.enabled {
            (config.host.as_str(), config.port.to_string())
        } else {
            ("Off", String::new())
        };
        if config.enabled {
            run(&["-setwebproxy", &service, host, &port])?;
            run(&["-setsecurewebproxy", &service, host, &port])?;
        } else {
            run(&["-setwebproxy", &service, "Off"])?;
            run(&["-setsecurewebproxy", &service, "Off"])?;
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use std::ffi::c_void;
    use std::ptr;

    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    use super::*;

    const SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const INTERNET_OPTION_REFRESH: u32 = 37;
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;

    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut c_void,
            dw_option: u32,
            lp_buffer: *mut c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }

    fn parse_server(server: &str) -> SystemProxyConfig {
        let mut cfg = SystemProxyConfig {
            enabled: false,
            host: String::new(),
            port: 0,
            bypass: String::new(),
        };
        let first = server
            .split(';')
            .find_map(|part| {
                part.trim()
                    .strip_prefix("http=")
                    .or_else(|| Some(part.trim()))
            })
            .unwrap_or("");
        let first = first
            .strip_prefix("http://")
            .or_else(|| first.strip_prefix("https://"))
            .unwrap_or(first);
        if let Some((host, port)) = first.rsplit_once(':') {
            cfg.host = host.trim().to_owned();
            cfg.port = port.trim().parse().unwrap_or(0);
        }
        cfg
    }

    pub fn read() -> Result<SystemProxyConfig, String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu
            .open_subkey_with_flags(SUBKEY, KEY_READ)
            .map_err(|e| format!("无法读取系统代理配置：{e}"))?;
        let enabled: u32 = key.get_value("ProxyEnable").unwrap_or(0);
        let server: String = key.get_value("ProxyServer").unwrap_or_default();
        let bypass: String = key.get_value("ProxyOverride").unwrap_or_default();
        let mut cfg = parse_server(&server);
        cfg.enabled = enabled != 0;
        cfg.bypass = bypass;
        Ok(cfg)
    }

    pub fn write(config: &SystemProxyConfig) -> Result<(), String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu
            .create_subkey_with_flags(SUBKEY, KEY_WRITE)
            .map_err(|e| format!("无法写入系统代理配置：{e}"))?;
        let server = if config.enabled {
            format!(
                "http={}:{};https={}:{}",
                config.host, config.port, config.host, config.port
            )
        } else {
            String::new()
        };
        key.set_value("ProxyEnable", &(u32::from(config.enabled)))
            .map_err(|e| format!("无法写入 ProxyEnable：{e}"))?;
        key.set_value("ProxyServer", &server)
            .map_err(|e| format!("无法写入 ProxyServer：{e}"))?;
        if !config.bypass.is_empty() {
            key.set_value("ProxyOverride", &config.bypass)
                .map_err(|e| format!("无法写入 ProxyOverride：{e}"))?;
        }
        unsafe {
            InternetSetOptionW(
                ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                ptr::null_mut(),
                0,
            );
            InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_REFRESH, ptr::null_mut(), 0);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflict_detection_ignores_our_own_loopback() {
        let ours = SystemProxyConfig {
            enabled: true,
            host: "127.0.0.1".into(),
            port: 54321,
            bypass: String::new(),
        };
        assert!(!conflicts_with(&ours, "127.0.0.1", 54321));
        assert!(conflicts_with(&ours, "127.0.0.1", 7890));
        assert!(conflicts_with(&ours, "proxy.corp.local", 8080));
        let disabled = SystemProxyConfig {
            enabled: false,
            host: "proxy.corp.local".into(),
            port: 8080,
            bypass: String::new(),
        };
        assert!(!conflicts_with(&disabled, "127.0.0.1", 54321));
    }

    #[test]
    fn snapshot_roundtrips_all_fields() {
        let original = SystemProxyConfig {
            enabled: true,
            host: "10.0.0.1".into(),
            port: 3128,
            bypass: "localhost;*.internal".into(),
        };
        let snapshot = new_snapshot(original.clone(), "127.0.0.1", 54321);
        let value = serde_json::to_vec(&snapshot).unwrap();
        let decoded: ProxyRestoreSnapshot = serde_json::from_slice(&value).unwrap();
        assert_eq!(decoded, snapshot);
        assert_eq!(decoded.original, original);
        assert_eq!(decoded.local_port, 54321);
        assert_eq!(decoded.pid, std::process::id());
    }

    #[test]
    fn restore_action_distinguishes_ours_original_and_other_owner() {
        let original = SystemProxyConfig {
            enabled: false,
            host: String::new(),
            port: 0,
            bypass: String::new(),
        };
        let snapshot = new_snapshot(original.clone(), "127.0.0.1", 54321);
        let ours = SystemProxyConfig {
            enabled: true,
            host: "127.0.0.1".into(),
            port: 54321,
            bypass: String::new(),
        };
        assert_eq!(restore_action(&ours, &snapshot), RestoreAction::Restore);
        assert_eq!(
            restore_action(&original, &snapshot),
            RestoreAction::AlreadyRestored
        );
        let other = SystemProxyConfig {
            enabled: true,
            host: "127.0.0.1".into(),
            port: 7890,
            bypass: String::new(),
        };
        assert_eq!(
            restore_action(&other, &snapshot),
            RestoreAction::OwnedByOther
        );
    }

    #[test]
    fn conflict_and_manual_messages_do_not_leak_credentials() {
        let current = SystemProxyConfig {
            enabled: true,
            host: "proxy.corp.local".into(),
            port: 8080,
            bypass: String::new(),
        };
        let msg = conflict_message(&current);
        assert!(msg.contains("proxy.corp.local:8080"));
        assert!(msg.contains("不会覆盖"));
        let manual = manual_instructions("proxy.miaonode.example", 443);
        assert!(manual.contains("proxy.miaonode.example:443"));
        assert!(!manual.contains("ps_"));
    }
}
