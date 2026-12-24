//! Local status/command IPC for the desktop edge agent.
//!
//! No TCP or Unix socket is opened: the edge writes a 0600 status snapshot and
//! polls a 0600 command file on a dedicated OS thread. Both live in a 0700
//! directory (default `~/.meow`), so the GUI can display state and pause /
//! resume / stop the agent without exposing a network listener or forwarding
//! any secret outside the user's own home directory.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::edge::StreamAdmission;

/// Status snapshot filename inside the control directory.
pub const EDGE_STATUS_FILE: &str = "edge-status.json";
/// Command filename inside the control directory.
pub const EDGE_COMMAND_FILE: &str = "edge-command.json";
/// Poll interval for the dedicated OS control thread.
pub const CONTROL_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Commands the desktop control panel may send to a running edge agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlCommand {
    /// Refuse new tunneled streams while staying connected to the gateway.
    Pause,
    /// Resume accepting streams.
    Resume,
    /// Gracefully stop the edge agent (the user-level service manager may
    /// restart it unless the service was uninstalled first).
    Stop,
}

/// 0600 status snapshot consumed by the GUI. Never contains tokens or keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeStatus {
    pub edge_id: String,
    pub owner_id: String,
    pub running: bool,
    pub paused: bool,
    pub connected: bool,
    pub egress_ip: Option<String>,
    pub bytes_relayed: u64,
    /// Streams currently admitted on the live gateway connection.
    #[serde(default)]
    pub active_streams: u64,
    /// Configured per-edge stream admission cap.
    #[serde(default)]
    pub max_streams: u64,
    /// Streams refused with `REPLY_BUSY` because admission was full.
    #[serde(default)]
    pub busy_rejects: u64,
    pub updated_ts_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CommandEnvelope {
    nonce: u64,
    command: ControlCommand,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn nonce() -> u64 {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    (ts & !0xffff) | (SEQ.fetch_add(1, Ordering::Relaxed) & 0xffff)
}

/// Directory holding `edge-status.json` / `edge-command.json`.
pub fn default_control_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("MEOW_IROH_CONTROL_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".meow")
}

fn ensure_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("cannot create control dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn write_private(path: &Path, body: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_dir(parent)?;
    }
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
        .map_err(|e| format!("cannot open control file: {e}"))?;
    use std::io::Write as _;
    file.write_all(body)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("cannot write control file: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("cannot rename control file: {e}"))?;
    Ok(())
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Read the latest status snapshot written by a running edge agent.
pub fn read_status() -> Option<EdgeStatus> {
    read_status_from(&default_control_dir().join(EDGE_STATUS_FILE))
}

fn read_status_from(path: &Path) -> Option<EdgeStatus> {
    read_json(path)
}

/// Submit a command to a running edge agent in the default control directory.
pub fn send_command(command: ControlCommand) -> Result<u64, String> {
    send_command_to(&default_control_dir().join(EDGE_COMMAND_FILE), command)
}

fn send_command_to(path: &Path, command: ControlCommand) -> Result<u64, String> {
    let n = nonce();
    let body = serde_json::to_vec(&CommandEnvelope { nonce: n, command })
        .map_err(|e| format!("cannot serialize command: {e}"))?;
    write_private(path, &body)?;
    Ok(n)
}

/// Runtime state shared between the edge data path and the control thread.
#[derive(Debug)]
pub struct EdgeControl {
    edge_id: String,
    owner_id: String,
    paused: AtomicBool,
    bytes_relayed: AtomicU64,
    connected: AtomicBool,
    egress_ip: Mutex<Option<String>>,
    admission: RwLock<Arc<StreamAdmission>>,
    stop_tx: watch::Sender<bool>,
    stop_rx: watch::Receiver<bool>,
    status_path: PathBuf,
    command_path: PathBuf,
    last_nonce: Mutex<u64>,
}

impl EdgeControl {
    /// Create the control state for one edge. Writes an initial `running: true`
    /// snapshot immediately so the GUI can see the agent even before it dials.
    pub fn new(
        edge_id: impl Into<String>,
        owner_id: impl Into<String>,
        dir: Option<PathBuf>,
    ) -> Result<Arc<Self>, String> {
        let dir = dir.unwrap_or_else(default_control_dir);
        ensure_dir(&dir)?;
        let (stop_tx, stop_rx) = watch::channel(false);
        let state = Arc::new(Self {
            edge_id: edge_id.into(),
            owner_id: owner_id.into(),
            paused: AtomicBool::new(false),
            bytes_relayed: AtomicU64::new(0),
            connected: AtomicBool::new(false),
            egress_ip: Mutex::new(None),
            admission: RwLock::new(Arc::new(StreamAdmission::new(
                crate::transport::DEFAULT_MAX_BIDI_STREAMS,
            ))),
            stop_tx,
            stop_rx,
            status_path: dir.join(EDGE_STATUS_FILE),
            command_path: dir.join(EDGE_COMMAND_FILE),
            last_nonce: Mutex::new(0),
        });
        state.write_status(true);
        Ok(state)
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    pub fn is_stopped(&self) -> bool {
        *self.stop_rx.borrow()
    }

    pub fn stop_receiver(&self) -> watch::Receiver<bool> {
        self.stop_rx.clone()
    }

    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }

    pub fn add_bytes(&self, n: u64) {
        self.bytes_relayed.fetch_add(n, Ordering::Relaxed);
    }

    pub fn set_connected(&self, connected: bool) {
        self.connected.store(connected, Ordering::Release);
    }

    pub fn set_egress_ip(&self, ip: Option<String>) {
        *self.egress_ip.lock() = ip;
    }

    /// Point status snapshots at the live stream admission controller so the
    /// GUI and CLI see active streams, the configured cap and busy rejects.
    pub fn set_admission(&self, admission: Arc<StreamAdmission>) {
        *self.admission.write() = admission;
    }

    /// Atomically write the 0600 status snapshot.
    pub fn write_status(&self, running: bool) {
        let admission = Arc::clone(&self.admission.read());
        let payload = EdgeStatus {
            edge_id: self.edge_id.clone(),
            owner_id: self.owner_id.clone(),
            running,
            paused: self.is_paused(),
            connected: self.connected.load(Ordering::Acquire),
            egress_ip: self.egress_ip.lock().clone(),
            bytes_relayed: self.bytes_relayed.load(Ordering::Relaxed),
            active_streams: admission.active() as u64,
            max_streams: admission.max() as u64,
            busy_rejects: admission.busy_rejects(),
            updated_ts_ms: now_ms(),
        };
        if let Ok(body) = serde_json::to_vec_pretty(&payload) {
            let _ = write_private(&self.status_path, &body);
        }
    }

    /// Consume at most one unseen command from the 0600 command file.
    pub fn take_command(&self) -> Option<ControlCommand> {
        let envelope: CommandEnvelope = read_json(&self.command_path)?;
        let mut last = self.last_nonce.lock();
        if envelope.nonce <= *last {
            return None;
        }
        *last = envelope.nonce;
        // Rename-away to avoid re-reading the same command after a restart.
        let consumed = self.command_path.with_extension("json.consumed");
        let _ = fs::rename(&self.command_path, &consumed);
        let _ = fs::remove_file(&consumed);
        Some(envelope.command)
    }

    /// Apply a command received from the control panel.
    pub fn apply(&self, cmd: ControlCommand) {
        match cmd {
            ControlCommand::Pause => self.paused.store(true, Ordering::Release),
            ControlCommand::Resume => self.paused.store(false, Ordering::Release),
            ControlCommand::Stop => self.stop(),
        }
    }
}

/// Stop guard: writes `running: false` when the edge agent exits.
pub struct EdgeControlGuard {
    state: Arc<EdgeControl>,
}

impl EdgeControlGuard {
    pub fn new(state: Arc<EdgeControl>) -> Self {
        Self { state }
    }
}

impl Drop for EdgeControlGuard {
    fn drop(&mut self) {
        self.state.set_connected(false);
        self.state.write_status(false);
    }
}

/// Spawn the dedicated OS thread polling commands and refreshing status.
/// Returns a guard that writes `running: false` on drop.
pub fn spawn_control_loop(state: Arc<EdgeControl>) -> EdgeControlGuard {
    let worker = Arc::clone(&state);
    std::thread::Builder::new()
        .name("meow-iroh-control".into())
        .spawn(move || {
            while !worker.is_stopped() {
                if let Some(cmd) = worker.take_command() {
                    worker.apply(cmd);
                }
                worker.write_status(true);
                std::thread::sleep(CONTROL_POLL_INTERVAL);
            }
            worker.write_status(false);
        })
        .expect("spawn meow-iroh-control thread");
    EdgeControlGuard::new(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(tempfile::TempDir);

    fn dir() -> Dir {
        Dir(tempfile::tempdir().unwrap())
    }

    #[test]
    fn status_and_command_files_are_private_and_roundtrip() {
        let d = dir();
        let state = EdgeControl::new("edge-1", "owner-1", Some(d.0.path().to_path_buf())).unwrap();
        let snap = read_status_from(&state.status_path).unwrap();
        assert_eq!(snap.edge_id, "edge-1");
        assert_eq!(snap.owner_id, "owner-1");
        assert!(snap.running && !snap.paused && !snap.connected);
        assert_eq!(snap.bytes_relayed, 0);
        assert_eq!(snap.active_streams, 0);
        assert_eq!(
            snap.max_streams,
            crate::transport::DEFAULT_MAX_BIDI_STREAMS as u64
        );
        assert_eq!(snap.busy_rejects, 0);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&state.status_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        assert_eq!(state.take_command(), None);
        send_command_to(&state.command_path, ControlCommand::Pause).unwrap();
        // Replaying the same envelope must not re-apply.
        assert_eq!(state.take_command(), Some(ControlCommand::Pause));
        assert_eq!(state.take_command(), None);
        state.apply(ControlCommand::Pause);
        state.add_bytes(42);
        state.set_connected(true);
        state.set_egress_ip(Some("203.0.113.7".into()));
        state.write_status(true);

        let snap = read_status_from(&state.status_path).unwrap();
        assert!(snap.paused && snap.connected);
        assert_eq!(snap.bytes_relayed, 42);
        assert_eq!(snap.egress_ip.as_deref(), Some("203.0.113.7"));

        send_command_to(&state.command_path, ControlCommand::Resume).unwrap();
        assert_eq!(state.take_command(), Some(ControlCommand::Resume));
        state.apply(ControlCommand::Resume);
        assert!(!state.is_paused());

        send_command_to(&state.command_path, ControlCommand::Stop).unwrap();
        assert_eq!(state.take_command(), Some(ControlCommand::Stop));
        state.apply(ControlCommand::Stop);
        assert!(state.is_stopped());

        drop(EdgeControlGuard::new(state));
        let snap = read_status_from(&d.0.path().join(EDGE_STATUS_FILE)).unwrap();
        assert!(!snap.running && !snap.connected);
    }

    #[test]
    fn status_reports_stream_admission_counters() {
        let d = dir();
        let state = EdgeControl::new("edge-1", "owner-1", Some(d.0.path().to_path_buf())).unwrap();
        let admission = Arc::new(StreamAdmission::new(2));
        state.set_admission(Arc::clone(&admission));
        let held = admission.try_acquire().unwrap();
        let _held2 = admission.try_acquire().unwrap();
        assert!(admission.try_acquire().is_none(), "capacity is two");
        state.write_status(true);
        let snap = read_status_from(&state.status_path).unwrap();
        assert_eq!(snap.active_streams, 2);
        assert_eq!(snap.max_streams, 2);
        assert_eq!(snap.busy_rejects, 1);
        drop(held);
        state.write_status(true);
        let snap = read_status_from(&state.status_path).unwrap();
        assert_eq!(snap.active_streams, 1);
        assert_eq!(snap.busy_rejects, 1);
    }
}
