//! Per-user background service installation for the edge agent.
//!
//! Shared by `meow iroh-join --install-service` and the desktop control
//! panel so both write the same unit / launchd plist / scheduled task.
//! Nothing here needs administrator privileges: the service runs in the
//! calling user's session (`systemd --user`, `launchd gui/<uid>`, or a
//! per-user `ONLOGON` scheduled task).

use std::path::Path;

/// launchd label of the macOS user agent.
pub const EDGE_SERVICE_LABEL: &str = "io.github.meow-rs.edge";

/// systemd user unit name on Linux.
pub const EDGE_SERVICE_UNIT: &str = "meow-edge.service";

/// Windows scheduled-task name.
pub const EDGE_SERVICE_TASK: &str = "meow-edge";

/// Install (or refresh) the per-user service that keeps
/// `<edge_exe> iroh-edge --config <config_path>` running.
///
/// `edge_exe` must be the `meow` binary that implements `iroh-edge`; the CLI
/// passes its own executable, the GUI resolves the bundled binary. Errors are
/// plain operator-facing strings (never contain secrets).
pub fn install_edge_service(edge_exe: &Path, config_path: &Path) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        install_linux(edge_exe, config_path)
    }
    #[cfg(target_os = "macos")]
    {
        install_macos(edge_exe, config_path)
    }
    #[cfg(target_os = "windows")]
    {
        install_windows(edge_exe, config_path)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (edge_exe, config_path);
        Err("service installation is not supported on this OS".to_owned())
    }
}

/// Remove the per-user service if it is present. Best-effort: missing
/// service files or unavailable service managers are not errors, because the
/// caller is usually clearing local state after a revoke.
pub fn uninstall_edge_service() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let _ = uninstall_linux();
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let _ = uninstall_macos();
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        let _ = uninstall_windows();
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn linux_unit_dir() -> std::path::PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| std::path::PathBuf::from(".config"))
        .join("systemd/user")
}

#[cfg(target_os = "linux")]
fn install_linux(edge_exe: &Path, config_path: &Path) -> Result<(), String> {
    let dir = linux_unit_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let unit = dir.join(EDGE_SERVICE_UNIT);
    let exe_s = edge_exe.to_string_lossy();
    let cfg_s = config_path.to_string_lossy();
    let content = format!(
        "[Unit]\nDescription=meow residential edge\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=\"{exe_s}\" iroh-edge --config \"{cfg_s}\"\nRestart=always\nRestartSec=5\n\n[Install]\nWantedBy=default.target\n"
    );
    std::fs::write(&unit, content).map_err(|e| format!("cannot write {}: {e}", unit.display()))?;
    let reload = std::process::Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status();
    let enabled = std::process::Command::new("systemctl")
        .args(["--user", "enable", "--now", EDGE_SERVICE_UNIT])
        .status();
    if !reload.is_ok_and(|s| s.success()) || !enabled.is_ok_and(|s| s.success()) {
        return Err(format!(
            "unit written to {} but systemctl --user failed; run: systemctl --user enable --now {EDGE_SERVICE_UNIT}",
            unit.display()
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn uninstall_linux() -> bool {
    let unit = linux_unit_dir().join(EDGE_SERVICE_UNIT);
    let _ = std::process::Command::new("systemctl")
        .args(["--user", "disable", "--now", EDGE_SERVICE_UNIT])
        .status();
    let removed = match std::fs::remove_file(&unit) {
        Ok(()) => true,
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    };
    let _ = std::process::Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status();
    removed
}

#[cfg(target_os = "macos")]
fn macos_plist_path() -> Result<std::path::PathBuf, String> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(std::path::PathBuf::from)
        .ok_or_else(|| "cannot determine home directory".to_owned())?;
    Ok(home
        .join("Library/LaunchAgents")
        .join(format!("{EDGE_SERVICE_LABEL}.plist")))
}

#[cfg(target_os = "macos")]
fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn install_macos(edge_exe: &Path, config_path: &Path) -> Result<(), String> {
    let plist = macos_plist_path()?;
    if let Some(dir) = plist.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let exe_s = xml_escape(&edge_exe.to_string_lossy());
    let cfg_s = xml_escape(&config_path.to_string_lossy());
    let content = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>{EDGE_SERVICE_LABEL}</string>\n<key>ProgramArguments</key><array><string>{exe_s}</string><string>iroh-edge</string><string>--config</string><string>{cfg_s}</string></array>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><true/>\n</dict></plist>\n"
    );
    std::fs::write(&plist, content)
        .map_err(|e| format!("cannot write {}: {e}", plist.display()))?;
    let plist_arg = plist.to_string_lossy();
    let _ = std::process::Command::new("launchctl")
        .args(["unload", plist_arg.as_ref()])
        .status();
    let loaded = std::process::Command::new("launchctl")
        .args(["load", "-w", plist_arg.as_ref()])
        .status();
    if !loaded.is_ok_and(|s| s.success()) {
        return Err(format!(
            "agent written to {} but launchctl failed; run: launchctl load -w {}",
            plist.display(),
            plist.display()
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn uninstall_macos() -> bool {
    let Ok(plist) = macos_plist_path() else {
        return false;
    };
    if plist.exists() {
        let _ = std::process::Command::new("launchctl")
            .args(["unload", "-w", &plist.to_string_lossy()])
            .status();
        match std::fs::remove_file(&plist) {
            Ok(()) => true,
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        }
    } else {
        true
    }
}

#[cfg(target_os = "windows")]
fn install_windows(edge_exe: &Path, config_path: &Path) -> Result<(), String> {
    let task = format!(
        "\"{}\" iroh-edge --config \"{}\"",
        edge_exe.to_string_lossy(),
        config_path.to_string_lossy()
    );
    let status = std::process::Command::new("schtasks")
        .args([
            "/Create",
            "/SC",
            "ONLOGON",
            "/TN",
            EDGE_SERVICE_TASK,
            "/TR",
            &task,
            "/F",
        ])
        .status();
    if !status.is_ok_and(|s| s.success()) {
        return Err(format!("schtasks /Create failed for {EDGE_SERVICE_TASK}"));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn uninstall_windows() -> bool {
    let _ = std::process::Command::new("schtasks")
        .args(["/Delete", "/TN", EDGE_SERVICE_TASK, "/F"])
        .status();
    true
}
