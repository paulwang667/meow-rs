//! Edge agent — the lightweight program that runs on a NAT-ed desktop.
//!
//! It does not need the whole meow kernel: its only job is to dial the gateway,
//! hold the connection, and for each accepted bi stream: read OPEN → apply the
//! local ACL → open a real TCP connection **from this host** → reply → copy
//! bytes both ways. The destination sees this machine's residential IP because
//! the TCP socket is created here, not at the gateway.
//!
//! Secret key is persisted so the EndpointId survives restarts; the gateway
//! registers edges by that stable id.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use iroh::{Endpoint, EndpointId, SecretKey};
use meow_common::{MeowError, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{debug, info, warn};

use crate::acl;
use crate::control::{spawn_control_loop, EdgeControl, EdgeControlGuard};
use crate::egress::{
    spawn_egress_reporter, EgressProbe, EgressReportConfig, EgressReporterGuard, HttpEgressProbe,
    DEFAULT_EGRESS_URL,
};
use crate::wire::{self, HelloFrame, OpenReply, OpenRequest, WireError};

#[path = "resident.rs"]
pub mod resident;

/// Edge configuration for a single run.
#[derive(Debug, Clone)]
pub struct EdgeConfig {
    /// Path to a 32-byte raw secret key file. Generated on first run.
    pub key_path: std::path::PathBuf,
    /// Gateway's EndpointId (hex). The edge dials this id via iroh relay/DHT.
    pub gateway_id: EndpointId,
    /// Optional explicit relay URLs; empty uses the iroh defaults (N0 presets).
    pub relay_urls: Vec<String>,
    /// Text echo service returning this host's public IP. `None` disables the
    /// probe (HELLO reports an empty egress). Defaults to DEFAULT_EGRESS_URL.
    pub egress_probe_url: Option<String>,
    /// OBS-03: how often to re-probe the egress IP and report changes to the
    /// gateway. `None` disables periodic re-probing. Defaults to 5 minutes.
    pub egress_reprobe_interval: Option<Duration>,
    /// P3: automatic reporting to the controller's egress compliance API.
    pub egress_report: Option<EgressReportConfig>,
    /// Per-edge admission token sent in HELLO (SEC-01). The gateway stores
    /// only a SHA-256 digest; the cleartext never leaves this process.
    pub token: Option<String>,
    /// OBS-06: explicit owner-consent declaration + ToS acceptance. When
    /// `compliance_required` is set, `run()` fails closed if either is missing.
    /// The declaration text is never logged or transmitted.
    pub owner_consent: Option<String>,
    pub accepts_tos: bool,
    pub compliance_required: bool,
    /// P3 phase 2: optional local status/command IPC for the desktop GUI.
    pub control: Option<Arc<EdgeControl>>,
    /// Maximum concurrent data streams served on one gateway connection. Also
    /// drives the edge endpoint's QUIC transport stream limit. Default 256.
    pub max_streams: usize,
    /// Reconnect backoff bounds.
    pub reconnect_min: Duration,
    pub reconnect_max: Duration,
}

impl EdgeConfig {
    pub fn new(key_path: impl AsRef<Path>, gateway_id: EndpointId) -> Self {
        Self {
            key_path: key_path.as_ref().to_path_buf(),
            gateway_id,
            relay_urls: Vec::new(),
            egress_probe_url: Some(DEFAULT_EGRESS_URL.to_owned()),
            egress_reprobe_interval: Some(Duration::from_secs(300)),
            egress_report: None,
            token: None,
            owner_consent: None,
            accepts_tos: false,
            compliance_required: false,
            control: None,
            max_streams: crate::transport::DEFAULT_MAX_BIDI_STREAMS,
            reconnect_min: Duration::from_secs(1),
            reconnect_max: Duration::from_secs(30),
        }
    }
}

/// Initial per-direction scratch buffer. Keeps mostly-idle residential streams
/// cheap while still moving 4 KiB per syscall.
const EDGE_COPY_BUF_SIZE: usize = 4 * 1024;
/// Bulk scratch buffer once a direction has proven to carry real traffic.
const EDGE_COPY_BULK_BUF_SIZE: usize = 32 * 1024;
/// Bytes a direction must relay before its scratch buffer is upgraded.
const EDGE_COPY_BULK_UPGRADE_BYTES: u64 = 128 * 1024;
/// Default idle window for the surviving copy direction after its peer
/// reached EOF, so a half-closed connection that goes silent cannot pin a
/// stream permit forever.
pub const EDGE_TEARDOWN_LINGER: Duration = Duration::from_secs(30);

/// Timeouts guarding each data-stream setup and teardown step on the edge. A
/// stuck client or target must not pin a stream permit or a Tokio task
/// indefinitely.
#[derive(Debug, Clone, Copy)]
pub struct EdgeTimeouts {
    /// Maximum wait for the gateway's OPEN frame after a stream is accepted.
    pub open_read: Duration,
    /// Maximum wait for DNS resolution of a domain target.
    pub resolve: Duration,
    /// Maximum wait for the outbound TCP connect to the target.
    pub connect: Duration,
    /// Idle window for the surviving copy direction after the other side
    /// reached EOF. `Duration::ZERO` disables the bound.
    pub teardown: Duration,
}

impl Default for EdgeTimeouts {
    fn default() -> Self {
        Self {
            open_read: Duration::from_secs(5),
            resolve: Duration::from_secs(5),
            connect: Duration::from_secs(10),
            teardown: EDGE_TEARDOWN_LINGER,
        }
    }
}

/// Per-edge stream admission: a semaphore with fixed capacity plus counters
/// exposed in [`EdgeStatus`]. Permits are RAII handles, so normal completion,
/// refusal, timeout, cancellation and task failure all release capacity.
#[derive(Debug)]
pub struct StreamAdmission {
    max: usize,
    permits: Arc<Semaphore>,
    active: AtomicUsize,
    busy_rejects: AtomicU64,
}

impl StreamAdmission {
    pub fn new(max: usize) -> Self {
        let max = max.clamp(1, crate::transport::MAX_BIDI_STREAMS_LIMIT);
        Self {
            max,
            permits: Arc::new(Semaphore::new(max)),
            active: AtomicUsize::new(0),
            busy_rejects: AtomicU64::new(0),
        }
    }

    /// Reserve one stream slot, or record a busy rejection when full.
    pub fn try_acquire(self: &Arc<Self>) -> Option<StreamPermit> {
        match Arc::clone(&self.permits).try_acquire_owned() {
            Ok(permit) => {
                self.active.fetch_add(1, Ordering::Relaxed);
                Some(StreamPermit {
                    _permit: permit,
                    admission: Arc::clone(self),
                })
            }
            Err(_) => {
                self.busy_rejects.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    pub fn max(&self) -> usize {
        self.max
    }

    pub fn active(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    pub fn busy_rejects(&self) -> u64 {
        self.busy_rejects.load(Ordering::Relaxed)
    }
}

/// Holds one admitted stream slot for the lifetime of the stream handler.
#[derive(Debug)]
pub struct StreamPermit {
    _permit: OwnedSemaphorePermit,
    admission: Arc<StreamAdmission>,
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        self.admission.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Load a persisted secret key, or generate + save one (mode 0600).
pub fn load_or_create_secret(path: &Path) -> Result<[u8; 32]> {
    if path.exists() {
        let bytes = std::fs::read(path)
            .map_err(|e| MeowError::Config(format!("iroh edge key read failed: {e}")))?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            MeowError::Config(format!(
                "iroh edge key at {} is not 32 bytes",
                path.display()
            ))
        })?;
        return Ok(arr);
    }
    let sk = SecretKey::generate();
    let bytes = sk.to_bytes();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| MeowError::Config(format!("iroh edge key dir create failed: {e}")))?;
    }
    std::fs::write(path, bytes)
        .map_err(|e| MeowError::Config(format!("iroh edge key write failed: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(bytes)
}

/// Resolve the full [`EndpointId`] for the secret stored at `path`.
///
/// On first run the key is generated and persisted exactly as in [`run`], so
/// this is safe to call before the edge ever starts. The **full** id (not the
/// `fmt_short()` prefix shown in operational logs) is what an operator must
/// paste into the gateway's `endpoint-id` field.
pub fn endpoint_id_from_key(path: &Path) -> Result<EndpointId> {
    let secret = load_or_create_secret(path)?;
    Ok(SecretKey::from_bytes(&secret).public())
}

/// Joined devices synchronize the owner's remote hold even while the gateway
/// is disconnected. Legacy configs without a device credential remain local.
pub async fn run_enrolled(config: EdgeConfig, file: &crate::EdgeConfigFile) -> Result<()> {
    if file.device_token.is_empty() {
        return run(config).await;
    }
    let control = config
        .control
        .clone()
        .ok_or_else(|| MeowError::Config("missing edge control".into()))?;
    if config.compliance_required {
        crate::compliance::enforce_edge_compliance(&crate::compliance::ConsentGate::new(
            config.owner_consent.clone(),
            config.accepts_tos,
        ))?;
    }
    if endpoint_id_from_key(&config.key_path)?.to_string() != file.edge_id {
        return Err(MeowError::Config(
            "edge identity differs from enrollment".into(),
        ));
    }
    tokio::select! {
        biased;
        result = control.sync_portal(file) => result.map_err(MeowError::Config),
        result = run(config) => result,
    }
}

/// Run the edge agent forever, reconnecting with exponential backoff.
pub async fn run(config: EdgeConfig) -> Result<()> {
    // OBS-06: fail closed before touching any key or network when the caller
    // (the production CLI) requires explicit owner consent + ToS acceptance.
    if config.compliance_required {
        let gate =
            crate::compliance::ConsentGate::new(config.owner_consent.clone(), config.accepts_tos);
        crate::compliance::enforce_edge_compliance(&gate)?;
    }
    let secret = load_or_create_secret(&config.key_path)?;
    let sk = SecretKey::from_bytes(&secret);
    let endpoint_id = sk.public();
    let max_streams =
        crate::transport::validate_max_streams(config.max_streams).map_err(MeowError::Config)?;
    // UP-02/03: pin to explicitly configured relays when provided; otherwise
    // keep the n0 default preset. `wss://` URLs are accepted as a TLS/WebSocket
    // fallback and canonicalized by iroh for handshake signatures.
    let relay = crate::relay::relay_mode(&config.relay_urls)?;
    let endpoint = Endpoint::builder(iroh::endpoint::presets::N0)
        .secret_key(sk)
        .transport_config(crate::transport::edge_transport_config(max_streams))
        .alpns(vec![wire::ALPN.to_vec()])
        .relay_mode(relay)
        .bind()
        .await
        .map_err(|e| MeowError::Proxy(format!("iroh edge bind failed: {e}")))?;

    // Print the FULL EndpointId: this is the value the operator must put in
    // the gateway's `endpoint-id` field. fmt_short() is only for log brevity
    // and is not long enough to configure the gateway with.
    info!(
        id = %endpoint_id,
        "iroh edge online — put this full id in the gateway's endpoint-id; dialing gateway {}",
        config.gateway_id.fmt_short()
    );

    // P3: start the dedicated egress reporter thread; its guard stops the
    // thread when `run` returns (e.g. in tests or on shutdown).
    let _reporter_guard: Option<EgressReporterGuard> = match &config.egress_report {
        Some(report) => Some(
            spawn_egress_reporter(report.clone())
                .map_err(|e| MeowError::Config(format!("iroh egress reporter: {e}")))?,
        ),
        None => None,
    };
    let probe: Option<Arc<dyn EgressProbe>> = config
        .egress_probe_url
        .as_ref()
        .map(|u| Arc::new(HttpEgressProbe::new(u.clone())) as Arc<dyn EgressProbe>);
    let _control_guard: Option<EdgeControlGuard> = config
        .control
        .as_ref()
        .map(|c| spawn_control_loop(Arc::clone(c)));
    let control = config.control.clone();
    let admission = Arc::new(StreamAdmission::new(max_streams));
    if let Some(c) = &control {
        c.set_admission(Arc::clone(&admission));
    }
    let timeouts = EdgeTimeouts::default();
    let geo_pilot = std::env::var("MEOW_EDGE_GEO_PILOT").as_deref() == Ok("1");

    let mut backoff = config.reconnect_min;
    loop {
        if control.as_ref().is_some_and(|c| c.is_stopped()) {
            break;
        }
        tokio::select! {
            _ = wait_stop(control.as_ref()) => break,
            res = endpoint.connect(config.gateway_id, wire::ALPN) => {
                match res {
                    Ok(conn) => {
                        info!(peer = %config.gateway_id.fmt_short(), "iroh edge connected to gateway");
                        backoff = config.reconnect_min;
                        if let Some(c) = &control {
                            c.set_connected(true);
                        }
                        // Report identity + egress on a fresh control stream before
                        // serving data. Probe failures are non-fatal: HELLO carries an
                        // empty egress and the gateway keeps the edge usable.
                        send_hello(&conn, probe.as_deref(), config.token.as_deref(), control.as_deref(), geo_pilot).await;
                        // OBS-03: periodic egress re-probe on this connection. The
                        // task opens fresh control streams and exits when the conn
                        // closes or is aborted on reconnect.
                        let reprober = match (config.egress_reprobe_interval, probe.as_ref()) {
                            (Some(interval), Some(p)) => {
                                Some(spawn_egress_reprober(conn.clone(), Arc::clone(p), interval))
                            }
                            _ => None,
                        };
                        serve_connection(
                            &conn,
                            Arc::new(StrictAcl),
                            control.clone(),
                            Arc::clone(&admission),
                            timeouts,
                        )
                        .await;
                        if let Some(handle) = reprober {
                            handle.abort();
                        }
                        if let Some(c) = &control {
                            c.set_connected(false);
                        }
                        warn!(peer = %config.gateway_id.fmt_short(), "iroh edge connection lost, reconnecting");
                    }
                    Err(e) => {
                        warn!(peer = %config.gateway_id.fmt_short(), err = %e, "iroh edge dial failed");
                    }
                }
            }
        }
        tokio::select! {
            _ = wait_stop(control.as_ref()) => break,
            _ = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(config.reconnect_max);
    }
    Ok(())
}

/// Resolve only when the local control panel asks the edge to stop.
async fn wait_stop(control: Option<&Arc<EdgeControl>>) {
    match control {
        Some(c) => {
            let mut rx = c.stop_receiver();
            while !*rx.borrow() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
        }
        None => std::future::pending::<()>().await,
    }
}

/// Open a unidirectional control stream and write the HELLO frame carrying
/// this edge's observed egress IP. Best-effort: a failure only means the
/// gateway records an unknown exit, never that the edge stops serving.
async fn send_hello(
    conn: &iroh::endpoint::Connection,
    probe: Option<&dyn EgressProbe>,
    token: Option<&str>,
    control: Option<&EdgeControl>,
    geo_pilot: bool,
) {
    let egress_ip = match probe {
        Some(p) => p.probe().await.unwrap_or_default(),
        None => String::new(),
    };
    let hello = HelloFrame {
        version: wire::WIRE_VERSION,
        egress_ip: egress_ip.clone(),
        capabilities: if geo_pilot && token.is_some_and(|t| !t.trim().is_empty()) {
            wire::CAP_GEO_PILOT
        } else {
            0
        },
        proto: std::str::from_utf8(wire::ALPN)
            .unwrap_or("meow-edge")
            .to_owned(),
        token: token.unwrap_or_default().to_owned(),
    };
    if let Some(c) = control {
        c.set_egress_ip(if egress_ip.is_empty() {
            None
        } else {
            Some(egress_ip.clone())
        });
    }
    match conn.open_uni().await {
        Ok(mut send) => {
            if let Err(e) = wire::write_hello(&mut send, &hello).await {
                debug!("iroh edge: failed to write HELLO: {e}");
                return;
            }
            let _ = send.finish();
            info!(egress = %if egress_ip.is_empty() { "unknown" } else { &egress_ip }, "iroh edge HELLO sent");
        }
        Err(e) => debug!("iroh edge: failed to open control stream: {e}"),
    }
}

/// OBS-03: spawn a background task that periodically re-probes this host's
/// public IP and reports changes to the gateway over fresh control streams.
/// The task exits when the connection closes or the returned handle is
/// aborted. `probe` is injectable so offline tests can drive it with a fixed
/// sequence and a paused Tokio clock.
pub fn spawn_egress_reprober(
    conn: iroh::endpoint::Connection,
    probe: Arc<dyn EgressProbe>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip the immediate first tick — HELLO already reported the initial
        // egress on connect; the first re-probe happens one interval later.
        tick.tick().await;
        let mut last: Option<String> = None;
        loop {
            tick.tick().await;
            if conn.close_reason().is_some() {
                break;
            }
            let Some(ip) = probe.probe().await else {
                continue;
            };
            if ip.is_empty() || last.as_deref() == Some(ip.as_str()) {
                continue;
            }
            match conn.open_uni().await {
                Ok(mut send) => {
                    if let Err(e) = wire::write_egress_update(&mut send, &ip).await {
                        debug!("iroh edge: failed to write egress update: {e}");
                        continue;
                    }
                    let _ = send.finish();
                    debug!(egress = %ip, "iroh edge egress update sent");
                    last = Some(ip);
                }
                Err(e) => debug!("iroh edge: failed to open egress-update stream: {e}"),
            }
        }
    })
}

/// The edge's admission policy. Production always uses [`StrictAcl`]; tests
/// can inject a looser policy to reach a local echo target while still
/// exercising the full iroh → OPEN → dial → copy path.
pub trait AclPolicy: Send + Sync + 'static {
    fn allow_target(&self, target: &wire::Target, port: u16) -> bool;
    fn allow_ip(&self, ip: std::net::IpAddr, port: u16) -> bool;
}

/// The real, mandatory SSRF boundary.
pub struct StrictAcl;

impl AclPolicy for StrictAcl {
    fn allow_target(&self, target: &wire::Target, port: u16) -> bool {
        acl::check_target(target, port).is_allowed()
    }
    fn allow_ip(&self, ip: std::net::IpAddr, port: u16) -> bool {
        acl::check_ip(ip, port).is_allowed()
    }
}

/// Connect an already-bound endpoint to `gateway_addr` and serve data streams
/// until the connection closes, using the mandatory [`StrictAcl`].
pub async fn connect_and_serve(
    endpoint: &Endpoint,
    gateway_addr: iroh::EndpointAddr,
) -> Result<()> {
    connect_and_serve_with_acl(endpoint, gateway_addr, Arc::new(StrictAcl)).await
}

/// Like [`connect_and_serve`] but with an injected ACL policy. Kept public for
/// offline tests that must reach a loopback target; never used by [`run`].
/// Does not send HELLO — use [`connect_and_serve_with_probe`] to exercise the
/// Phase 1 egress-reporting path.
pub async fn connect_and_serve_with_acl(
    endpoint: &Endpoint,
    gateway_addr: iroh::EndpointAddr,
    policy: Arc<dyn AclPolicy>,
) -> Result<()> {
    serve_once(endpoint, gateway_addr, policy, None, None, false).await
}

/// Test/advanced entry point: connect, report the given egress via HELLO, then
/// serve data streams. `probe` is injectable so offline tests can assert the
/// gateway recorded a specific exit IP without network access.
pub async fn connect_and_serve_with_probe(
    endpoint: &Endpoint,
    gateway_addr: iroh::EndpointAddr,
    policy: Arc<dyn AclPolicy>,
    probe: &dyn EgressProbe,
) -> Result<()> {
    serve_once(endpoint, gateway_addr, policy, Some(probe), None, false).await
}

/// Test/advanced entry point: connect, send HELLO with an explicit admission
/// token (SEC-01), then serve data streams. Used by offline token-auth e2e.
pub async fn connect_and_serve_with_token(
    endpoint: &Endpoint,
    gateway_addr: iroh::EndpointAddr,
    policy: Arc<dyn AclPolicy>,
    token: &str,
) -> Result<()> {
    serve_once(endpoint, gateway_addr, policy, None, Some(token), false).await
}

/// Explicit geo pilot opt-in for offline tests and callers managing their own endpoint.
/// Production uses the configured egress probe and MEOW_EDGE_GEO_PILOT=1 in [`run`].
pub async fn connect_and_serve_geo(
    endpoint: &Endpoint,
    gateway_addr: iroh::EndpointAddr,
    policy: Arc<dyn AclPolicy>,
    token: &str,
    egress_ip: std::net::IpAddr,
) -> Result<()> {
    if token.trim().is_empty() {
        return Err(MeowError::Config(
            "iroh geo requires an admission token".into(),
        ));
    }
    let probe = crate::egress::StaticEgressProbe(egress_ip.to_string());
    serve_once(
        endpoint,
        gateway_addr,
        policy,
        Some(&probe),
        Some(token),
        true,
    )
    .await
}

/// Test/advanced entry point: connect to the gateway and serve data streams
/// with explicit admission control and per-phase timeouts. Production [`run`]
/// uses the same path with the configured stream cap and default timeouts.
pub async fn connect_and_serve_with_options(
    endpoint: &Endpoint,
    gateway_addr: iroh::EndpointAddr,
    policy: Arc<dyn AclPolicy>,
    control: Option<Arc<EdgeControl>>,
    admission: Arc<StreamAdmission>,
    timeouts: EdgeTimeouts,
) -> Result<()> {
    let conn = endpoint
        .connect(gateway_addr, wire::ALPN)
        .await
        .map_err(|e| MeowError::Proxy(format!("iroh edge connect failed: {e}")))?;
    serve_connection(&conn, policy, control, admission, timeouts).await;
    Ok(())
}

fn default_admission() -> Arc<StreamAdmission> {
    Arc::new(StreamAdmission::new(
        crate::transport::DEFAULT_MAX_BIDI_STREAMS,
    ))
}

async fn serve_once(
    endpoint: &Endpoint,
    gateway_addr: iroh::EndpointAddr,
    policy: Arc<dyn AclPolicy>,
    probe: Option<&dyn EgressProbe>,
    token: Option<&str>,
    geo_pilot: bool,
) -> Result<()> {
    let conn = endpoint
        .connect(gateway_addr, wire::ALPN)
        .await
        .map_err(|e| MeowError::Proxy(format!("iroh edge connect failed: {e}")))?;
    if probe.is_some() || token.is_some() {
        send_hello(&conn, probe, token, None, geo_pilot).await;
    }
    serve_connection(
        &conn,
        policy,
        None,
        default_admission(),
        EdgeTimeouts::default(),
    )
    .await;
    Ok(())
}

/// Serve one long-lived gateway connection: accept data streams until closed.
async fn serve_connection(
    conn: &iroh::endpoint::Connection,
    policy: Arc<dyn AclPolicy>,
    control: Option<Arc<EdgeControl>>,
    admission: Arc<StreamAdmission>,
    timeouts: EdgeTimeouts,
) {
    loop {
        let accepted = tokio::select! {
            biased;
            _ = wait_stop(control.as_ref()) => return,
            result = conn.accept_bi() => result,
        };
        let (send, recv) = match accepted {
            Ok(stream) => stream,
            Err(e) => {
                debug!("iroh edge accept_bi ended: {e}");
                return;
            }
        };
        let conn_id = conn.remote_id();
        // Subscribe before admission. Even if Resume follows Pause before the
        // task runs, changed() still invalidates this stream's generation.
        let mut pause = control.as_ref().map(|c| c.pause_receiver());
        let paused = pause.as_ref().is_some_and(|rx| *rx.borrow());
        let Some(permit) = (if paused {
            None
        } else {
            admission.try_acquire()
        }) else {
            // Admission is full: refuse immediately without parsing the OPEN.
            // The task is detached from the permit check and bounded by a write
            // timeout so a stalled peer cannot leak a task.
            let mut send = send;
            let _recv = recv;
            tokio::spawn(async move {
                let reply = OpenReply::refused(
                    wire::REPLY_BUSY,
                    if paused {
                        "edge paused"
                    } else {
                        "edge stream capacity reached"
                    },
                );
                let replied = tokio::time::timeout(timeouts.open_read, async {
                    if wire::write_reply(&mut send, &reply).await.is_ok() {
                        let _ = send.finish();
                    }
                })
                .await;
                if replied.is_err() {
                    debug!(
                        peer = %conn_id.fmt_short(),
                        "iroh edge busy reply timed out"
                    );
                }
            });
            continue;
        };
        let policy = Arc::clone(&policy);
        let control = control.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let relay = handle_stream(send, recv, policy.as_ref(), control.as_deref(), timeouts);
            let result = match pause.as_mut() {
                Some(rx) => tokio::select! {
                    biased;
                    _ = rx.changed() => return,
                    result = relay => result,
                },
                None => relay.await,
            };
            if let Err(e) = result {
                debug!(peer = %conn_id.fmt_short(), "iroh edge stream error: {e}");
            }
        });
    }
}

/// Handle one tunneled connection: OPEN → ACL → local dial → copy.
async fn handle_stream(
    mut send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
    policy: &dyn AclPolicy,
    control: Option<&EdgeControl>,
    timeouts: EdgeTimeouts,
) -> Result<()> {
    let open = match tokio::time::timeout(timeouts.open_read, wire::read_open(&mut recv)).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            // Could not even parse the request; best-effort refuse.
            let _ = wire::write_reply(
                &mut send,
                &OpenReply::refused(wire::REPLY_BAD_REQUEST, e.to_string()),
            )
            .await;
            return Err(edge_wire_err(e));
        }
        Err(_) => {
            let _ = wire::write_reply(
                &mut send,
                &OpenReply::refused(wire::REPLY_BAD_REQUEST, "open request timed out"),
            )
            .await;
            return Err(MeowError::Proxy("iroh edge open request timed out".into()));
        }
    };

    match handle_open(&open, policy, timeouts).await {
        Ok(mut upstream) => {
            wire::write_reply(&mut send, &OpenReply::ok())
                .await
                .map_err(edge_wire_err)?;
            // Full-duplex copy with half-close: each direction finishes
            // independently, so a client that sends FIN still reads the reply.
            copy_bidirectional(
                &mut recv,
                &mut send,
                &mut upstream,
                control,
                timeouts.teardown,
            )
            .await?;
            Ok(())
        }
        Err(reply) => {
            debug!(target = %format!("{}:{}", open.target.host(), open.port), code = reply.code, "iroh edge refused");
            wire::write_reply(&mut send, &reply)
                .await
                .map_err(edge_wire_err)?;
            Ok(())
        }
    }
}

/// Resolve + ACL-check + dial the real target from this host.
async fn handle_open(
    open: &OpenRequest,
    policy: &dyn AclPolicy,
    timeouts: EdgeTimeouts,
) -> std::result::Result<TcpStream, OpenReply> {
    // Pre-check on the literal target.
    if !policy.allow_target(&open.target, open.port) {
        return Err(OpenReply::refused(
            wire::REPLY_ACL_DENIED,
            "target blocked by edge ACL",
        ));
    }

    let addr = resolve_target(&open.target, open.port, timeouts.resolve)
        .await
        .map_err(|e| OpenReply::refused(wire::REPLY_DIAL_FAILED, format!("resolve failed: {e}")))?;

    // Authoritative check on the exact address we will dial (defeats DNS
    // rebinding to a private IP).
    if !policy.allow_ip(addr.ip(), open.port) {
        return Err(OpenReply::refused(
            wire::REPLY_ACL_DENIED,
            "resolved address blocked by edge ACL",
        ));
    }

    let stream = dial_tcp(addr, timeouts.connect).await.map_err(|e| {
        OpenReply::refused(
            wire::REPLY_DIAL_FAILED,
            if e.kind() == io::ErrorKind::TimedOut {
                "connect timed out".to_owned()
            } else {
                format!("connect failed: {e}")
            },
        )
    })?;
    Ok(stream)
}

/// Connect to the resolved target and disable Nagle on the upstream socket so
/// small interactive request bytes are not delayed behind unacknowledged data.
async fn dial_tcp(addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let connect = TcpStream::connect(addr);
    let stream = tokio::time::timeout(timeout, connect)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))??;
    if let Err(e) = stream.set_nodelay(true) {
        debug!(error = %e, "iroh edge: upstream TCP_NODELAY could not be set");
    }
    Ok(stream)
}

async fn resolve_target(
    target: &wire::Target,
    port: u16,
    timeout: Duration,
) -> io::Result<SocketAddr> {
    match target {
        wire::Target::Ipv4(b) => Ok(SocketAddr::from((*b, port))),
        wire::Target::Ipv6(b) => Ok(SocketAddr::from((*b, port))),
        wire::Target::Domain(d) => {
            let lookup = tokio::net::lookup_host((d.as_str(), port));
            let mut addrs = tokio::time::timeout(timeout, lookup).await.map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "DNS resolution timed out")
            })??;
            addrs
                .find(|a| acl::check_ip(a.ip(), port).is_allowed())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "domain resolved only to blocked addresses",
                    )
                })
        }
    }
}

/// Per-direction scratch buffer with a lazy bulk tier: start with an inline
/// 4 KiB buffer and upgrade once to a heap 32 KiB buffer after the direction
/// has moved enough bytes to amortize the allocation.
struct CopyScratch {
    small: [u8; EDGE_COPY_BUF_SIZE],
    bulk: Option<Vec<u8>>,
}

impl CopyScratch {
    fn new() -> Self {
        Self {
            small: [0u8; EDGE_COPY_BUF_SIZE],
            bulk: None,
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        match &mut self.bulk {
            Some(buf) => buf.as_mut_slice(),
            None => &mut self.small[..],
        }
    }

    fn maybe_upgrade(&mut self, total: u64) {
        if total >= EDGE_COPY_BULK_UPGRADE_BYTES && self.bulk.is_none() {
            self.bulk = Some(vec![0u8; EDGE_COPY_BULK_BUF_SIZE]);
        }
    }

    #[cfg(test)]
    fn is_bulk(&self) -> bool {
        self.bulk.is_some()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.bulk.as_ref().map_or(self.small.len(), Vec::len)
    }
}

/// Copy one direction, updating `progress` after every written chunk so a
/// half-closed connection's surviving direction can be bounded by idle time.
async fn copy_direction<R, W>(
    reader: &mut R,
    writer: &mut W,
    progress: &AtomicU64,
    control: Option<&EdgeControl>,
    upload: bool,
) -> io::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin + ?Sized,
    W: tokio::io::AsyncWrite + Unpin + ?Sized,
{
    let mut scratch = CopyScratch::new();
    let mut total = 0u64;
    loop {
        let n = {
            let buf = scratch.as_mut_slice();
            reader.read(buf).await?
        };
        if n == 0 {
            return Ok(total);
        }
        let mut sent = 0;
        while sent < n {
            let len = if let Some(c) = control {
                c.allowance(n - sent, upload).await?
            } else {
                n - sent
            };
            writer
                .write_all(&scratch.as_mut_slice()[sent..sent + len])
                .await?;
            sent += len;
            total = total.saturating_add(len as u64);
            progress.fetch_add(len as u64, Ordering::Relaxed);
            if let Some(c) = control {
                c.add_bytes(len as u64);
            }
        }
        scratch.maybe_upgrade(total);
    }
}

/// Bidirectional copy with independent half-close propagation.
async fn copy_bidirectional(
    client_recv: &mut iroh::endpoint::RecvStream,
    client_send: &mut iroh::endpoint::SendStream,
    upstream: &mut TcpStream,
    control: Option<&EdgeControl>,
    teardown: Duration,
) -> Result<()> {
    let (mut up_read, mut up_write) = tokio::io::split(upstream);
    let c2s_progress = AtomicU64::new(0);
    let s2c_progress = AtomicU64::new(0);

    // Each direction propagates its own half-close as soon as it reaches EOF,
    // independently of the other direction. A fatal copy error cancels the
    // opposite direction promptly so the handler (and its stream permit) is
    // released instead of waiting on a hung peer.
    let c2s = async {
        let res = copy_direction(
            &mut *client_recv,
            &mut up_write,
            &c2s_progress,
            control,
            true,
        )
        .await;
        let _ = up_write.shutdown().await;
        res
    };
    let s2c = async {
        let res = copy_direction(
            &mut up_read,
            &mut *client_send,
            &s2c_progress,
            control,
            false,
        )
        .await;
        let _ = client_send.finish();
        res
    };
    tokio::pin!(c2s);
    tokio::pin!(s2c);

    let mut c2s_out: Option<io::Result<u64>> = None;
    let mut s2c_out: Option<io::Result<u64>> = None;
    let linger_window = (!teardown.is_zero()).then_some(teardown);
    let linger = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(linger);
    let mut linger_armed = false;
    let mut linger_progress = 0u64;

    while c2s_out.is_none() || s2c_out.is_none() {
        if let Some(window) = linger_window {
            if c2s_out.is_some() || s2c_out.is_some() {
                let progress = if c2s_out.is_some() {
                    s2c_progress.load(Ordering::Relaxed)
                } else {
                    c2s_progress.load(Ordering::Relaxed)
                };
                if !linger_armed || progress != linger_progress {
                    linger_armed = true;
                    linger_progress = progress;
                    linger.as_mut().reset(tokio::time::Instant::now() + window);
                }
            }
        }
        tokio::select! {
            res = &mut c2s, if c2s_out.is_none() => {
                let failed = res.is_err();
                c2s_out = Some(res);
                if failed {
                    break;
                }
            }
            res = &mut s2c, if s2c_out.is_none() => {
                let failed = res.is_err();
                s2c_out = Some(res);
                if failed {
                    break;
                }
            }
            _ = &mut linger, if linger_armed => {
                // The surviving direction stayed idle for the full teardown
                // window; drop both halves so the stream permit is released.
                break;
            }
        }
    }
    for (direction, result) in [("c2s", c2s_out), ("s2c", s2c_out)] {
        if let Some(Err(e)) = result {
            return Err(MeowError::Proxy(format!("iroh edge {direction} copy: {e}")));
        }
    }
    Ok(())
}

#[allow(clippy::needless_pass_by_value)] // used as map_err(fn) callback — must take by value
fn edge_wire_err(e: WireError) -> MeowError {
    MeowError::Proxy(format!("iroh protocol: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn concurrent_transfers_share_one_budget_and_preserve_manual_pause() {
        use meow_common::contribution::ContributionLimits;
        let dir = tempfile::tempdir().unwrap();
        let state = EdgeControl::new("edge", "owner", Some(dir.path().into())).unwrap();
        state.apply_limits(ContributionLimits {
            daily_mib: 1,
            ..Default::default()
        });
        let progress = AtomicU64::new(0);
        let (mut up, mut down) = (Vec::new(), Vec::new());
        let data = vec![7u8; 2 << 20];
        let (mut a, mut b) = (&data[..], &data[..]);
        let result = tokio::join!(
            copy_direction(&mut a, &mut up, &progress, Some(&state), true),
            copy_direction(&mut b, &mut down, &progress, Some(&state), false)
        );
        assert!(result.0.is_err() && result.1.is_err());
        assert_eq!(up.len() + down.len(), 1 << 20);
        assert_eq!(progress.load(Ordering::Relaxed), 1 << 20);
        assert!(state.is_paused());
        state.apply(crate::control::ControlCommand::Pause);
        state.apply_limits(Default::default());
        assert!(state.is_paused());
        state.apply(crate::control::ControlCommand::Resume);
        assert!(!state.is_paused());
    }

    #[test]
    fn copy_scratch_starts_small_and_upgrades_once() {
        let mut scratch = CopyScratch::new();
        assert_eq!(scratch.len(), EDGE_COPY_BUF_SIZE);
        assert!(!scratch.is_bulk());

        scratch.maybe_upgrade(EDGE_COPY_BULK_UPGRADE_BYTES - 1);
        assert!(!scratch.is_bulk());

        scratch.maybe_upgrade(EDGE_COPY_BULK_UPGRADE_BYTES);
        assert!(scratch.is_bulk());
        assert_eq!(scratch.len(), EDGE_COPY_BULK_BUF_SIZE);
    }

    #[tokio::test]
    async fn dial_tcp_sets_nodelay_on_upstream_socket() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let stream = dial_tcp(addr, Duration::from_secs(2)).await.unwrap();
        assert!(
            stream.nodelay().unwrap(),
            "edge upstream socket must have TCP_NODELAY enabled"
        );
        accept.await.unwrap();
    }
}

#[cfg(test)]
#[path = "compose_live.rs"]
mod compose_live;
