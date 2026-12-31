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
#[path = "contribution.rs"]
mod contribution;

/// Status snapshot filename inside the control directory.
pub const EDGE_STATUS_FILE: &str = "edge-status.json";
/// Command filename inside the control directory.
pub const EDGE_COMMAND_FILE: &str = "edge-command.json";
/// Poll interval for the dedicated OS control thread.
pub const CONTROL_POLL_INTERVAL: Duration = Duration::from_secs(1);

// Allow two short retries while a newly confirmed Android network settles.
// Never accelerate policy denials or change the steady-state poll interval.
fn heartbeat_delay(mobile_startup: bool, transient: bool, retries: &mut u8) -> Duration {
    if mobile_startup && transient && *retries < 2 {
        *retries += 1;
        Duration::from_secs(u64::from(*retries))
    } else {
        Duration::from_secs(10)
    }
}

/// Android account requests and heartbeats share the same bounded, APK-supplied trust set.
pub fn mobile_roots(pem: &str) -> Result<Vec<reqwest::Certificate>, &'static str> {
    const BAD: &str = "invalid Android portal trust set";
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut remaining = pem.trim();
    let mut roots = Vec::new();
    while !remaining.is_empty() {
        if roots.len() == 2 || !remaining.starts_with(BEGIN) {
            return Err(BAD);
        }
        let end = remaining.find(END).ok_or(BAD)? + END.len();
        let block = &remaining[..end];
        if block[BEGIN.len()..end - END.len()].contains("-----") {
            return Err(BAD);
        }
        let mut parsed =
            reqwest::Certificate::from_pem_bundle(block.as_bytes()).map_err(|_| BAD)?;
        if parsed.len() != 1 {
            return Err(BAD);
        }
        roots.append(&mut parsed);
        remaining = remaining[end..].trim_start();
    }
    if roots.is_empty() {
        return Err(BAD);
    }
    Ok(roots)
}

/// Commands the desktop control panel may send to a running edge agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlCommand {
    /// Cancel existing streams and refuse new streams while staying connected to the gateway.
    Pause,
    /// Resume accepting streams.
    Resume,
    /// Gracefully stop the edge agent (the user-level service manager may
    /// restart it unless the service was uninstalled first).
    Stop,
}

/// Optional, display-only projection. It cannot authorize a dial or change pause state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoDisplay {
    pub version: String,
    pub country: Option<String>,
    pub kind: String,
    pub verified_at: Option<u64>,
    pub valid_until: u64,
    pub consented: bool,
    pub admission: String,
    pub credit_enabled: bool,
}

impl GeoDisplay {
    pub fn current(&self, now: u64) -> bool {
        self.version == meow_common::geo::POLICY
            && !self.credit_enabled
            && (1..=35).contains(&self.valid_until.saturating_sub(now))
            && matches!(
                self.kind.as_str(),
                "residential" | "business" | "datacenter" | "unknown"
            )
            && matches!(
                self.admission.as_str(),
                "closed" | "paused" | "consent_required" | "unverified" | "blocked" | "ready"
            )
            && (self.admission != "ready" || (self.consented && self.country.is_some()))
            && match (&self.country, self.verified_at) {
                (Some(cc), Some(at)) => {
                    cc.len() == 2
                        && cc.bytes().all(|c| c.is_ascii_uppercase())
                        && at > 0
                        && at <= now
                        && self.valid_until <= at.saturating_add(900)
                }
                (None, None) => self.kind == "unknown",
                _ => false,
            }
    }
}

/// 0600 status snapshot consumed by the GUI. Never contains tokens or keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeStatus {
    pub edge_id: String,
    pub owner_id: String,
    pub running: bool,
    pub paused: bool,
    #[serde(default)]
    pub remote_paused: bool,
    pub connected: bool,
    pub egress_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo: Option<GeoDisplay>,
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

/// Persist the directory entry too. A synced temporary file alone does not
/// guarantee that its rename survives power loss.
fn write_durable(path: &Path, body: &[u8]) -> Result<(), String> {
    write_private(path, body)?;
    #[cfg(unix)]
    fs::File::open(path.parent().ok_or("missing state directory")?)
        .and_then(|parent| parent.sync_all())
        .map_err(|e| format!("cannot sync state directory: {e}"))?;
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

#[derive(Debug, Default, Clone, Copy)]
struct PauseSources {
    resource: bool,
    budget: bool,
    local: bool,
    remote: bool,
}

/// Runtime state shared between the edge data path and the control thread.
#[derive(Debug)]
pub struct EdgeControl {
    edge_id: String,
    owner_id: String,
    pause_sources: Mutex<PauseSources>,
    budget: Mutex<contribution::Budget>,
    paused: watch::Sender<bool>,
    bytes_relayed: AtomicU64,
    connected: AtomicBool,
    egress_ip: Mutex<Option<String>>,
    geo: Mutex<Option<GeoDisplay>>,
    admission: RwLock<Arc<StreamAdmission>>,
    stop_tx: watch::Sender<bool>,
    stop_rx: watch::Receiver<bool>,
    local_hold: Option<PathBuf>,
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
        Self::with_usage_dir(edge_id, owner_id, &dir, &dir)
    }

    /// Frequent status writes belong in tmpfs. Quota reservations and local holds survive reboot.
    pub fn with_usage_dir(
        edge_id: impl Into<String>,
        owner_id: impl Into<String>,
        dir: &Path,
        usage_dir: &Path,
    ) -> Result<Arc<Self>, String> {
        ensure_dir(dir)?;
        if dir != usage_dir {
            ensure_dir(usage_dir)?;
        }
        let (stop_tx, stop_rx) = watch::channel(false);
        use sha2::Digest;
        let edge_id = edge_id.into();
        let usage = usage_dir.join(format!(
            "usage-{}.json",
            hex::encode(sha2::Sha256::digest(edge_id.as_bytes()))
        ));
        let local_hold = (dir != usage_dir).then(|| usage.with_extension("hold"));
        let mut sources = PauseSources::default();
        if let Some(path) = &local_hold {
            sources.remote = true; // require a fresh, complete heartbeat
            sources.local = match fs::read(path) {
                Ok(data) => data != b"resume",
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(_) => return Err("cannot verify local hold".into()),
            };
        }
        let state = Arc::new(Self {
            local_hold,
            budget: Mutex::new(contribution::Budget::new(usage)),
            edge_id,
            owner_id: owner_id.into(),
            pause_sources: Mutex::new(sources),
            paused: watch::channel(false).0,
            bytes_relayed: AtomicU64::new(0),
            connected: AtomicBool::new(false),
            egress_ip: Mutex::new(None),
            geo: Mutex::new(None),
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

    fn sync_pause(&self, sources: PauseSources) {
        self.paused.send_if_modified(|paused| {
            let next = sources.resource
                || sources.budget
                || sources.local
                || sources.remote
                || self.is_stopped();
            let changed = *paused != next;
            *paused = next;
            changed
        });
    }

    pub(crate) fn apply_limits(
        &self,
        limits: meow_common::contribution::ContributionLimits,
    ) -> bool {
        let mut budget = self.budget.lock();
        let changed = budget.limits != limits;
        budget.set(limits);
        drop(budget);
        self.refresh_budget();
        changed
    }

    /// Independent of local, account, and budget holds. A new pause invalidates old streams.
    pub fn resource_pressure(&self, slow: bool, stop: bool) {
        self.budget.lock().throttle = slow;
        let mut sources = self.pause_sources.lock();
        sources.resource = stop;
        self.sync_pause(*sources);
    }

    fn refresh_budget(&self) {
        let mut b = self.budget.lock();
        let mut sources = self.pause_sources.lock();
        sources.budget = b.blocked(now_ms() / 1000);
        self.sync_pause(*sources);
    }

    pub(crate) async fn allowance(&self, wanted: usize, upload: bool) -> std::io::Result<usize> {
        loop {
            if self.is_paused() {
                return Err(std::io::Error::other("contribution paused"));
            }
            let n = self.budget.lock().grant(wanted, upload, now_ms() / 1000);
            if n != 0 {
                return Ok(n);
            }
            self.refresh_budget();
            if !self.is_paused() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    fn set_remote_pause(&self, paused: bool) {
        let mut sources = self.pause_sources.lock();
        sources.remote = paused;
        self.sync_pause(*sources);
    }

    pub fn is_paused(&self) -> bool {
        *self.paused.borrow()
    }

    pub(crate) fn pause_receiver(&self) -> watch::Receiver<bool> {
        self.paused.subscribe()
    }

    pub fn is_stopped(&self) -> bool {
        *self.stop_rx.borrow()
    }

    pub fn stop_receiver(&self) -> watch::Receiver<bool> {
        self.stop_rx.clone()
    }

    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
        self.paused.send_replace(true);
    }

    /// Only aggregate counters leave the device. A remote pause is independent
    /// of a local pause, including while the gateway is reconnecting.
    pub(crate) async fn sync_portal(&self, file: &crate::EdgeConfigFile) -> Result<(), String> {
        #[derive(Deserialize)]
        struct Desired {
            edge_id: String,
            paused: bool,
            #[serde(default)]
            geo: serde_json::Value,
            #[serde(default)]
            limits: Option<meow_common::contribution::ContributionLimits>,
        }
        let mut client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5));
        #[cfg(target_os = "android")]
        {
            let pem = file
                .ca_cert_pem
                .as_deref()
                .ok_or("missing Android portal CA")?;
            client = client.tls_certs_only(mobile_roots(pem)?).no_proxy();
        }
        #[cfg(not(target_os = "android"))]
        if let Some(pem) = &file.ca_cert_pem {
            let ca =
                reqwest::Certificate::from_pem(pem.as_bytes()).map_err(|_| "invalid portal CA")?;
            client = client.add_root_certificate(ca);
        }
        let client = client.build().map_err(|_| "cannot build portal client")?;
        let url = reqwest::Url::parse(&format!(
            "{}/api/v1/account/edge-heartbeat",
            file.controller_url.trim_end_matches('/')
        ))
        .map_err(|_| "invalid portal URL")?;
        if url.scheme() != "https"
            && !(url.scheme() == "http"
                && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
        {
            return Err("device heartbeat requires HTTPS".into());
        }
        let started = tokio::time::Instant::now();
        let mut last_ok = None;
        let mut startup_retries = 0;
        // A fresh process must learn any outstanding hold before forwarding.
        self.set_remote_pause(true);
        loop {
            let flags = *self.pause_sources.lock();
            let body = serde_json::json!({
                "local_paused":flags.local || flags.resource, "remote_paused":flags.remote,
                "uptime_secs":started.elapsed().as_secs(),
                "active_streams":self.admission.read().active(),
                "connected":self.is_connected(),
                "bytes_relayed":self.bytes_relayed.load(Ordering::Relaxed),
            });
            let report = self.budget.lock().report(now_ms() / 1000);
            let response = client
                .post(url.clone())
                .header("x-meow-contribution", report)
                .bearer_auth(&file.device_token)
                .json(&body)
                .send()
                .await;
            let mut transient = false;
            let desired = match response {
                Ok(r) if r.status().is_success() => r
                    .json::<Desired>()
                    .await
                    .inspect_err(|e| {
                        transient = e.is_timeout();
                    })
                    .ok(),
                Err(e) => {
                    transient = e.is_timeout() || e.is_connect();
                    None
                }
                Ok(r) if matches!(r.status().as_u16(), 401 | 403) => {
                    self.set_remote_pause(true);
                    None
                }
                _ => None,
            };
            if let Some(d) = desired.filter(|d| d.edge_id == self.edge_id) {
                if self.local_hold.is_some()
                    && !d
                        .limits
                        .is_some_and(meow_common::contribution::ContributionLimits::valid)
                {
                    self.set_remote_pause(true);
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    continue;
                }
                last_ok = Some(tokio::time::Instant::now());
                if d.paused {
                    self.set_remote_pause(true);
                }
                let updated = d.limits.is_some_and(|limits| self.apply_limits(limits));
                self.set_remote_pause(d.paused);
                // Ignore unsupported metadata independently of the safety command.
                *self.geo.lock() = serde_json::from_value::<GeoDisplay>(d.geo)
                    .ok()
                    .filter(|g| g.current(now_ms() / 1000));
                // Send a prompt acknowledgement after a change, once cancelled
                // streams have had a chance to release their permits.
                if updated || flags.remote != d.paused {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            } else {
                *self.geo.lock() = None;
                if last_ok.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
                    self.set_remote_pause(true);
                }
            }
            tokio::time::sleep(heartbeat_delay(
                cfg!(target_os = "android") && last_ok.is_none(),
                transient,
                &mut startup_retries,
            ))
            .await;
        }
    }

    pub fn add_bytes(&self, n: u64) {
        self.bytes_relayed.fetch_add(n, Ordering::Relaxed);
    }

    /// Transport status only. Admission still depends on the current pause sources.
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    pub fn set_connected(&self, connected: bool) {
        self.connected.store(connected, Ordering::Release);
    }

    pub fn set_egress_ip(&self, ip: Option<String>) {
        let mut current = self.egress_ip.lock();
        if *current != ip {
            *self.geo.lock() = None;
        }
        *current = ip;
    }

    /// Point status snapshots at the live stream admission controller so the
    /// GUI and CLI see active streams, the configured cap and busy rejects.
    pub fn set_admission(&self, admission: Arc<StreamAdmission>) {
        *self.admission.write() = admission;
    }

    /// Atomically write the 0600 status snapshot.
    pub fn write_status(&self, running: bool) {
        self.refresh_budget();
        let admission = Arc::clone(&self.admission.read());
        let payload = EdgeStatus {
            edge_id: self.edge_id.clone(),
            owner_id: self.owner_id.clone(),
            running,
            paused: self.is_paused() && admission.active() == 0,
            remote_paused: self.pause_sources.lock().remote,
            connected: self.is_connected(),
            egress_ip: self.egress_ip.lock().clone(),
            geo: self
                .geo
                .lock()
                .as_ref()
                .filter(|g| running && g.current(now_ms() / 1000))
                .cloned(),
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
            ControlCommand::Pause | ControlCommand::Resume => {
                let mut sources = self.pause_sources.lock();
                let pause = cmd == ControlCommand::Pause;
                if let Some(path) = &self.local_hold {
                    if write_durable(path, if pause { b"pause" } else { b"resume" }).is_err() {
                        sources.local = true;
                        self.sync_pause(*sources);
                        return;
                    }
                }
                sources.local = pause;
                self.sync_pause(*sources);
            }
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

    /// Use the production heartbeat and status writer, without a transport,
    /// relay, local service or real device key.
    #[tokio::test]
    #[ignore = "scripts/check-geo-clients.cjs"]
    async fn regional_clients_heartbeat() {
        let root = PathBuf::from(std::env::var_os("MEOW_TEST_CLIENTS").unwrap());
        let input: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("fixture.json")).unwrap()).unwrap();
        let addr: std::net::SocketAddr = serde_json::from_value(input["addr"].clone()).unwrap();
        assert!(addr.ip().is_loopback());
        let cfg: crate::EdgeConfigFile = serde_json::from_value(serde_json::json!({
            "version":1,"gateway_id":"gateway","key_path":"unused","relay_urls":[],
            "controller_url":format!("http://{addr}"),"edge_id":"ab".repeat(32),
            "report_token":"rpt-test","device_token":input["device_token"],"owner_id":"owner-e2e",
            "subject_id":"subject","agreement_version":"test","terms_version":"test"
        }))
        .unwrap();
        let state = EdgeControl::new(&cfg.edge_id, &cfg.owner_id, Some(root.clone())).unwrap();
        state.set_connected(true);
        tokio::select! {
            res = state.sync_portal(&cfg) => panic!("heartbeat stopped: {res:?}"),
            _ = tokio::time::sleep(Duration::from_secs(180)) => panic!("lab timeout"),
            _ = async {
                while !root.join("done").exists() {
                    state.write_status(true);
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
            } => {}
        }
    }

    #[tokio::test]
    async fn portal_heartbeat_reports_only_counters_and_observes_holds() {
        use axum::{http::HeaderMap, routing::post, Json, Router};
        use serde_json::{json, Value};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let d = dir();
        let state = EdgeControl::new("edge-1", "owner-1", Some(d.0.path().into())).unwrap();
        state.set_egress_ip(Some("203.0.113.7".into()));
        state.add_bytes(128);
        let cfg: crate::EdgeConfigFile = serde_json::from_value(json!({
            "version":1,"gateway_id":"gateway","key_path":"unused","relay_urls":[],
            "controller_url":format!("http://{addr}"),"edge_id":"edge-1",
            "report_token":"rpt-test","device_token":"dev-test","owner_id":"owner-1",
            "subject_id":"subject","agreement_version":"test","terms_version":"test"
        }))
        .unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let app = Router::new().route(
            "/api/v1/account/edge-heartbeat",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let tx = tx.clone();
                async move {
                    assert_eq!(headers["authorization"], "Bearer dev-test");
                    let paused = body["remote_paused"] == false;
                    let (ack, observed) = tokio::sync::oneshot::channel();
                    tx.send((body, ack)).await.unwrap();
                    let _ = observed.await;
                    let now = now_ms() / 1000;
                    let geo = if paused {
                        json!({"unsupported":true})
                    } else {
                        json!({"version":"geo-pilot-v1","country":"SG","kind":"datacenter",
                            "verified_at":now,"valid_until":now+25,"consented":false,
                            "admission":"closed","credit_enabled":false})
                    };
                    Json(json!({"paused":paused,"edge_id":"edge-1","geo":geo}))
                }
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        tokio::select! {
            res = state.sync_portal(&cfg) => panic!("unexpected end: {res:?}"),
            result = tokio::time::timeout(Duration::from_secs(5),async {
                for (i, paused) in [true,false,true].into_iter().enumerate() {
                    // Inspect the last acknowledged snapshot before the next reply can replace it.
                    let (beat, ack) = rx.recv().await.unwrap();
                    assert_eq!(beat["remote_paused"],paused);
                    if i>0 {
                        state.write_status(true);
                        let snap=read_status_from(&state.status_path).unwrap();
                        assert_eq!(snap.geo.is_some(),!paused);
                        if let Some(g)=snap.geo {
                            assert!(!g.current(g.valid_until));
                            assert_eq!(g.country.as_deref(),Some("SG"));
                        }
                    }
                    assert_eq!(beat["bytes_relayed"],128);
                    assert_eq!(beat.as_object().unwrap().len(),6);
                    assert!(!beat.to_string().contains("203.0.113"));
                    ack.send(()).unwrap();
                }
            }) => result.expect("no acknowledged hold")
        }
        server.abort();
    }

    #[tokio::test]
    async fn resident_pressure_cancels_old_generation_and_preserves_owner_hold() {
        let d = dir();
        let c = EdgeControl::new("edge", "owner", Some(d.0.path().into())).unwrap();
        let mut watch = c.pause_receiver();
        c.resource_pressure(true, false);
        assert!(c.allowance(128 * 1024, true).await.unwrap() <= 6554);
        c.resource_pressure(false, true);
        assert!(c.is_paused() && watch.has_changed().unwrap());
        watch.borrow_and_update();
        c.set_remote_pause(true);
        c.resource_pressure(false, false);
        assert!(c.is_paused());
        c.set_remote_pause(false);
        assert!(!c.is_paused());
        assert!(watch.has_changed().unwrap());
    }

    #[test]
    fn mobile_trust_never_falls_back_to_default_roots() {
        for pem in [
            "",
            "garbage",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----",
        ] {
            assert!(mobile_roots(pem).is_err());
        }
    }

    #[test]
    fn bounded_mobile_startup_retries_only_before_first_heartbeat() {
        let mut retries = 0;
        for (booting, transient, expected) in [
            (false, true, 10),
            (true, false, 10),
            (true, true, 1),
            (true, true, 2),
            (true, true, 10),
        ] {
            assert_eq!(
                heartbeat_delay(booting, transient, &mut retries),
                Duration::from_secs(expected)
            );
        }
    }

    #[test]
    fn resident_restart_preserves_holds_and_refuses_corrupt_storage() {
        let volume = tempfile::tempdir().unwrap();
        let reboot = || {
            EdgeControl::with_usage_dir(
                "node",
                "user",
                &volume.path().join("run"),
                &volume.path().join("state"),
            )
            .unwrap()
        };
        let first = reboot();
        first.apply(ControlCommand::Pause);
        drop(first);
        let second = reboot();
        second.set_remote_pause(false);
        assert!(second.is_paused(), "local hold lost across power loss");
        second.apply(ControlCommand::Resume);
        let resumed = reboot();
        assert!(resumed.is_paused());
        resumed.set_remote_pause(false);
        assert!(!resumed.is_paused());
        let usage = volume.path().join("state").join(format!(
            "usage-{}.json",
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b"node"))
        ));
        fs::write(usage, b"{").unwrap();
        let third = reboot();
        third.apply_limits(Default::default());
        third.set_remote_pause(false);
        assert!(third.is_paused(), "corruption bypassed at default limits");
    }

    #[test]
    fn independent_pause_sources() {
        let d = dir();
        let state = EdgeControl::new("edge-1", "owner-1", Some(d.0.path().into())).unwrap();
        state.apply(ControlCommand::Pause);
        state.set_remote_pause(true);
        state.set_remote_pause(false);
        assert!(state.is_paused());
        state.set_remote_pause(true);
        state.apply(ControlCommand::Resume);
        assert!(state.is_paused());
        state.set_remote_pause(false);
        assert!(!state.is_paused());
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
