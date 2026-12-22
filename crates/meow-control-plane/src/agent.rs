//! CP-04: agent mode — outbound long-lived connection with three multiplexed
//! channels (spec §3.2).
//!
//! A small agent runs beside each meow process. It opens **one outbound**
//! connection to the control plane (works behind NAT/CGNAT, no inbound port)
//! and multiplexes:
//! - `hello` — registration (id, name, tags, versions);
//! - `heartbeat` — versions, mode, uptime, traffic totals;
//! - `command` — a forwarded REST call to localhost `external-controller`,
//!   correlated by `request_id` so many commands can share the connection;
//! - `metrics` — batched samples.
//!
//! **Secrets stay at the edge.** The controller secret lives only in the
//! [`Agent`] and is passed to the [`CommandExecutor`] at execution time; it is
//! never part of any [`AgentMessage`] and never crosses the wire. A real
//! executor adds `Authorization: Bearer` locally when it calls the controller.
//!
//! The wire is abstracted by [`AgentLink`] (a bidirectional message pipe).
//! [`duplex`] provides an in-process pair for tests; a real transport wraps a
//! TLS stream. [`TlsConfig`] carries the mTLS material, but establishing real
//! sockets is deferred to real-node validation — consistent with the rest of
//! the control plane, where actual dispatch sits behind a trait.

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

use crate::observability::{FleetAggregator, FleetSample};
use crate::registry::{Heartbeat, InstanceRegistry, InstanceTags, RegisterInstance, Transport};

/// Errors from the agent link / hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    /// No live session for the instance.
    NotConnected(String),
    /// The peer closed its side of the pipe.
    LinkClosed,
    /// The command timed out waiting for a response.
    Timeout,
    /// The agent never sent a hello frame first.
    ExpectedHello,
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConnected(id) => write!(f, "agent not connected: {id}"),
            Self::LinkClosed => write!(f, "agent link closed"),
            Self::Timeout => write!(f, "agent command timed out"),
            Self::ExpectedHello => write!(f, "expected hello frame"),
        }
    }
}

impl std::error::Error for AgentError {}

// ─── Wire protocol ────────────────────────────────────────────────────────

/// First frame an agent sends after connecting. Registers the instance; the
/// endpoint is the outbound session itself, so NAT-ed instances need no
/// inbound reachability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloFrame {
    pub instance_id: String,
    pub name: String,
    #[serde(default)]
    pub tags: InstanceTags,
    pub agent_version: String,
    #[serde(default)]
    pub config_version: String,
}

/// Agent heartbeat, richer than the registry heartbeat (spec §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentHeartbeat {
    #[serde(default)]
    pub controller_version: String,
    #[serde(default)]
    pub config_version: String,
    #[serde(default)]
    pub config_hash: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub uptime_secs: u64,
    #[serde(default)]
    pub traffic_up: u64,
    #[serde(default)]
    pub traffic_down: u64,
    #[serde(default)]
    pub active_connections: u64,
}

impl From<&AgentHeartbeat> for Heartbeat {
    fn from(h: &AgentHeartbeat) -> Self {
        Heartbeat {
            controller_version: h.controller_version.clone(),
            config_version: h.config_version.clone(),
            uptime_secs: h.uptime_secs,
            active_connections: h.active_connections,
        }
    }
}

/// A REST command forwarded through the tunnel to the agent's local
/// `external-controller`. Correlated by `request_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandRequest {
    pub request_id: u64,
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
}

/// The agent's answer to a [`CommandRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandResponse {
    pub request_id: u64,
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A batched metrics sample (`/statistics` + `/connections` + `/logbook`).
///
/// `traffic_up`/`traffic_down` are byte deltas for the sample window, computed
/// on the agent from the kernel's cumulative counters. New fields default to
/// zero so frames produced by older agents still deserialize.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsFrame {
    pub ts_ms: u64,
    #[serde(default)]
    pub traffic_up: u64,
    #[serde(default)]
    pub traffic_down: u64,
    #[serde(default)]
    pub active_connections: u64,
    #[serde(default)]
    pub statistics: Value,
    #[serde(default)]
    pub connections: Value,
    #[serde(default)]
    pub logbook: Vec<Value>,
}

/// Cumulative byte counters read from the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Counters {
    up: u64,
    down: u64,
}

/// Read a numeric counter tolerating both camelCase and snake_case kernels,
/// and both `/statistics` (`uploadTotal`) and `/traffic` (`upTotal`) shapes.
/// `Int` serializes as a signed integer, so negative values are dropped rather
/// than wrapping.
fn read_counter(body: &Value, names: &[&str]) -> Option<u64> {
    names.iter().find_map(|name| body.get(name)).and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok()))
    })
}

/// Builds batched metrics frames from an agent's local controller.
///
/// The kernel's `/statistics` endpoint returns cumulative byte totals
/// (`uploadTotal`/`downloadTotal`); `/traffic` streams the same counters as
/// `upTotal`/`downTotal` plus per-second rates. The agent polls the
/// non-streaming snapshot — polling a streaming endpoint would never finish —
/// and computes window deltas locally. Active connections come from
/// `/connections`. Both raw bodies are kept in the frame for diagnostics.
#[derive(Debug, Default)]
pub struct MetricsCollector {
    last: Mutex<Option<Counters>>,
}

impl MetricsCollector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Turn one `/statistics` + `/connections` pair into a metrics frame.
    ///
    /// The first sample only establishes the baseline (zero delta), so a
    /// freshly started agent does not report a phantom traffic spike.
    /// Returns `None` when the statistics body is missing or malformed.
    pub fn sample(
        &self,
        ts_ms: u64,
        statistics: &Value,
        connections: &Value,
    ) -> Option<MetricsFrame> {
        let up = read_counter(
            statistics,
            &["uploadTotal", "upload_total", "upTotal", "up_total"],
        )?;
        let down = read_counter(
            statistics,
            &["downloadTotal", "download_total", "downTotal", "down_total"],
        )?;
        let (up_delta, down_delta) = {
            let mut last = self.last.lock();
            let prev = (*last).unwrap_or(Counters { up, down });
            let deltas = (up.saturating_sub(prev.up), down.saturating_sub(prev.down));
            *last = Some(Counters { up, down });
            deltas
        };
        let active = connections
            .get("connections")
            .and_then(Value::as_array)
            .map_or(0, |list| list.len() as u64);
        Some(MetricsFrame {
            ts_ms,
            traffic_up: up_delta,
            traffic_down: down_delta,
            active_connections: active,
            statistics: statistics.clone(),
            connections: connections.clone(),
            logbook: Vec::new(),
        })
    }
}

/// One message on the multiplexed agent connection. Note there is deliberately
/// no secret/token field — credentials never enter the wire protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentMessage {
    Hello(HelloFrame),
    Heartbeat(AgentHeartbeat),
    CommandReq(CommandRequest),
    CommandResp(CommandResponse),
    Metrics(MetricsFrame),
}

// ─── Link (transport abstraction) ─────────────────────────────────────────

/// A bidirectional message pipe. Concrete transports (a TLS stream framed as
/// length-prefixed JSON, or the in-process [`duplex`] pair) implement send and
/// receive over this interface via the two halves returned by [`split`].
///
/// We use a concrete struct over an async trait so the type stays simple and
/// object-safe-free: a link owns a sender and a receiver.
pub struct AgentLink {
    tx: mpsc::UnboundedSender<AgentMessage>,
    rx: mpsc::UnboundedReceiver<AgentMessage>,
}

impl fmt::Debug for AgentLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AgentLink")
    }
}

impl AgentLink {
    pub fn send(&self, msg: AgentMessage) -> Result<(), AgentError> {
        self.tx.send(msg).map_err(|_| AgentError::LinkClosed)
    }

    pub async fn recv(&mut self) -> Option<AgentMessage> {
        self.rx.recv().await
    }

    /// A cloneable handle for sending into this link (used by the hub to keep
    /// a per-instance command channel after the accept loop takes the link).
    pub fn sender(&self) -> mpsc::UnboundedSender<AgentMessage> {
        self.tx.clone()
    }

    /// Build a link from a concrete transport's message channels. Used by a
    /// framed TLS stream to implement `AgentLink` over a real socket.
    pub fn from_channels(
        tx: mpsc::UnboundedSender<AgentMessage>,
        rx: mpsc::UnboundedReceiver<AgentMessage>,
    ) -> Self {
        Self { tx, rx }
    }
}

/// Create an in-process linked pair `(agent_side, hub_side)`.
pub fn duplex() -> (AgentLink, AgentLink) {
    let (a_to_b_tx, b_rx) = mpsc::unbounded_channel();
    let (b_to_a_tx, a_rx) = mpsc::unbounded_channel();
    (
        AgentLink {
            tx: a_to_b_tx,
            rx: a_rx,
        },
        AgentLink {
            tx: b_to_a_tx,
            rx: b_rx,
        },
    )
}

// ─── Agent side ───────────────────────────────────────────────────────────

/// Outcome of forwarding a command to the local controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutcome {
    pub status: u16,
    pub body: Option<Value>,
    pub error: Option<String>,
}

impl CommandOutcome {
    pub fn ok(body: Option<Value>) -> Self {
        Self {
            status: 200,
            body,
            error: None,
        }
    }
}

/// Executes a command against the instance's local `external-controller`.
/// The controller secret is passed in per call so it stays in agent memory
/// and is added to the local request (Bearer header) by the real executor.
pub trait CommandExecutor: Send + Sync + fmt::Debug {
    fn execute(&self, req: &CommandRequest, secret: Option<&str>) -> CommandOutcome;
}

/// In-memory executor for tests. Records the (method, path) calls but NEVER
/// records the secret, so a test can assert secrets stay at the edge.
#[derive(Debug, Default)]
pub struct RecordingCommandExecutor {
    calls: DashMap<String, Vec<(String, String)>>,
}

impl RecordingCommandExecutor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn calls(&self, key: &str) -> Vec<(String, String)> {
        self.calls
            .get(key)
            .map(|v| v.value().clone())
            .unwrap_or_default()
    }

    /// All recorded calls as (method, path), in insertion order of keys.
    pub fn all_calls(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> =
            self.calls.iter().flat_map(|e| e.value().clone()).collect();
        out.sort();
        out
    }
}

impl CommandExecutor for RecordingCommandExecutor {
    fn execute(&self, req: &CommandRequest, _secret: Option<&str>) -> CommandOutcome {
        self.calls
            .entry(req.request_id.to_string())
            .or_default()
            .push((req.method.clone(), req.path.clone()));
        CommandOutcome::ok(Some(serde_json::json!({"forwarded": true})))
    }
}

/// The agent process state. Holds the local controller secret (never sent on
/// the wire) and the executor that talks to localhost.
#[derive(Debug)]
pub struct Agent {
    instance_id: String,
    name: String,
    tags: InstanceTags,
    agent_version: String,
    /// Local-only controller secret. Never serialized into an AgentMessage.
    secret: Option<String>,
    executor: Arc<dyn CommandExecutor>,
    /// Windowed byte-delta state for metrics reporting.
    collector: MetricsCollector,
    /// Request ids for local executor calls only; these never cross the link.
    metric_seq: AtomicU64,
}

impl Agent {
    pub fn new<E: CommandExecutor + 'static>(
        instance_id: impl Into<String>,
        name: impl Into<String>,
        executor: Arc<E>,
    ) -> Self {
        Self {
            instance_id: instance_id.into(),
            name: name.into(),
            tags: InstanceTags::default(),
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            secret: None,
            executor,
            collector: MetricsCollector::new(),
            metric_seq: AtomicU64::new(1),
        }
    }

    pub fn with_secret(mut self, secret: impl Into<String>) -> Self {
        self.secret = Some(secret.into());
        self
    }

    pub fn with_tags(mut self, tags: InstanceTags) -> Self {
        self.tags = tags;
        self
    }

    pub fn with_agent_version(mut self, version: impl Into<String>) -> Self {
        self.agent_version = version.into();
        self
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// Send the hello frame that registers this agent.
    pub fn hello(&self, link: &AgentLink) -> Result<(), AgentError> {
        link.send(AgentMessage::Hello(HelloFrame {
            instance_id: self.instance_id.clone(),
            name: self.name.clone(),
            tags: self.tags.clone(),
            agent_version: self.agent_version.clone(),
            config_version: String::new(),
        }))
    }

    pub fn heartbeat(&self, link: &AgentLink, hb: AgentHeartbeat) -> Result<(), AgentError> {
        link.send(AgentMessage::Heartbeat(hb))
    }

    pub fn metrics(&self, link: &AgentLink, frame: MetricsFrame) -> Result<(), AgentError> {
        link.send(AgentMessage::Metrics(frame))
    }

    /// Collect a real metrics sample from the local controller and send it
    /// upstream. `GET /statistics` supplies cumulative byte counters and
    /// `GET /connections` the active session count — both executed locally
    /// with the controller secret, which never leaves this host.
    ///
    /// Returns the frame that was sent, or `None` when the kernel did not
    /// return a usable statistics body. A link failure is still an error so
    /// callers can retry on the next interval.
    pub fn collect_metrics(
        &self,
        link: &AgentLink,
        ts_ms: u64,
    ) -> Result<Option<MetricsFrame>, AgentError> {
        let Some(frame) = self.sample_metrics(ts_ms) else {
            return Ok(None);
        };
        self.metrics(link, frame.clone())?;
        Ok(Some(frame))
    }

    /// Collect one real metrics sample without sending it on a link. A
    /// long-lived daemon calls this on a blocking worker and sends the frame
    /// through its own channel, so the link stays free for command responses.
    pub fn sample_metrics(&self, ts_ms: u64) -> Option<MetricsFrame> {
        let secret = self.secret.as_deref();
        let stats_req = CommandRequest {
            request_id: self.metric_seq.fetch_add(1, Ordering::Relaxed),
            method: "GET".into(),
            path: "/statistics".into(),
            body: None,
        };
        let stats = self.executor.execute(&stats_req, secret);
        if stats.status < 200 || stats.status >= 300 {
            return None;
        }
        let statistics = stats.body?;

        let conn_req = CommandRequest {
            request_id: self.metric_seq.fetch_add(1, Ordering::Relaxed),
            method: "GET".into(),
            path: "/connections".into(),
            body: None,
        };
        let conn = self.executor.execute(&conn_req, secret);
        let connections = if (200..300).contains(&conn.status) {
            conn.body.unwrap_or(Value::Null)
        } else {
            Value::Null
        };

        self.collector.sample(ts_ms, &statistics, &connections)
    }

    /// Serve inbound commands until the link closes. Each command is executed
    /// locally with the secret and answered on the same connection. The real
    /// executor uses `reqwest::blocking`, so it runs on a blocking worker to
    /// keep the async agent loop responsive.
    pub async fn serve(&self, link: &mut AgentLink) -> Result<(), AgentError> {
        while let Some(msg) = link.recv().await {
            if let AgentMessage::CommandReq(req) = msg {
                let request_id = req.request_id;
                let executor = Arc::clone(&self.executor);
                let secret = self.secret.clone();
                let outcome =
                    tokio::task::spawn_blocking(move || executor.execute(&req, secret.as_deref()))
                        .await
                        .unwrap_or(CommandOutcome {
                            status: 502,
                            body: None,
                            error: Some("local command executor failed".into()),
                        });
                link.send(AgentMessage::CommandResp(CommandResponse {
                    request_id,
                    status: outcome.status,
                    body: outcome.body,
                    error: outcome.error,
                }))?;
            }
        }
        Ok(())
    }
}

// ─── Control-plane hub ────────────────────────────────────────────────────

/// Per-instance live session: a cloneable sender into that agent's link.
#[derive(Debug)]
struct Session {
    tx: mpsc::UnboundedSender<AgentMessage>,
}

/// The control-plane side of agent mode. Holds live sessions, routes command
/// responses to waiting callers by `request_id`, and feeds heartbeats into the
/// shared [`InstanceRegistry`] so agent instances share the CP-01 state
/// machine and health endpoints.
#[derive(Debug)]
pub struct AgentHub {
    registry: Arc<InstanceRegistry>,
    sessions: DashMap<String, Session>,
    pending: DashMap<u64, oneshot::Sender<CommandResponse>>,
    metrics: DashMap<String, Vec<MetricsFrame>>,
    heartbeats: DashMap<String, AgentHeartbeat>,
    /// OBS-05: every accepted metrics frame also becomes a fleet sample.
    fleet: Arc<FleetAggregator>,
    seq: AtomicU64,
}

impl AgentHub {
    pub fn new(registry: Arc<InstanceRegistry>) -> Self {
        Self {
            registry,
            sessions: DashMap::new(),
            pending: DashMap::new(),
            metrics: DashMap::new(),
            heartbeats: DashMap::new(),
            fleet: Arc::new(FleetAggregator::new()),
            seq: AtomicU64::new(1),
        }
    }

    /// Share the control plane's fleet aggregator so agent-reported metrics
    /// are visible through `GET /api/v1/metrics/fleet` and the Prometheus
    /// endpoint. Wire this in `AppState` so `agent` and `fleet` are the same
    /// instance; the default is a private aggregator for unit tests.
    pub fn with_fleet(mut self, fleet: Arc<FleetAggregator>) -> Self {
        self.fleet = fleet;
        self
    }

    pub fn is_connected(&self, instance_id: &str) -> bool {
        self.sessions.contains_key(instance_id)
    }

    pub fn connected_count(&self) -> usize {
        self.sessions.len()
    }

    /// Accept a new agent connection: read the mandatory hello, register the
    /// session and the instance, then serve inbound frames until close.
    /// Returns the instance id once the hello has been processed.
    pub async fn accept(&self, mut link: AgentLink, now_ms: u64) -> Result<String, AgentError> {
        let first = link.recv().await.ok_or(AgentError::LinkClosed)?;
        let AgentMessage::Hello(hello) = first else {
            return Err(AgentError::ExpectedHello);
        };

        // Register (or refresh) the instance in agent transport mode.
        self.registry.register(
            RegisterInstance {
                id: hello.instance_id.clone(),
                name: hello.name.clone(),
                tags: hello.tags.clone(),
                transport: Transport::Agent,
                endpoint: format!("agent://{}", hello.instance_id),
                controller_version: hello.agent_version.clone(),
                config_version: hello.config_version.clone(),
            },
            now_ms,
        );
        let _ = self.registry.heartbeat(
            &hello.instance_id,
            Heartbeat {
                controller_version: hello.agent_version.clone(),
                config_version: hello.config_version.clone(),
                ..Heartbeat::default()
            },
            now_ms,
        );

        let instance_id = hello.instance_id.clone();
        self.sessions
            .insert(instance_id.clone(), Session { tx: link.sender() });

        // Inbound frames: heartbeats, metrics, command responses.
        while let Some(msg) = link.recv().await {
            match msg {
                AgentMessage::Heartbeat(hb) => {
                    self.heartbeats.insert(instance_id.clone(), hb.clone());
                    // Refresh with wall-clock time on every heartbeat: a
                    // long-lived link must keep the CP-01 TTL fresh, not
                    // freeze it at the accept timestamp.
                    let _ = self.registry.heartbeat(
                        &instance_id,
                        (&hb).into(),
                        crate::server::now_ms().max(now_ms),
                    );
                }
                AgentMessage::Metrics(frame) => {
                    // OBS-05: the agent computed the windowed byte deltas
                    // locally from /statistics; fold them into the same
                    // bounded time series the fleet endpoints read.
                    self.fleet.record(FleetSample {
                        ts_ms: frame.ts_ms,
                        instance_id: instance_id.clone(),
                        traffic_up: frame.traffic_up,
                        traffic_down: frame.traffic_down,
                        active_connections: frame.active_connections,
                    });
                    self.metrics
                        .entry(instance_id.clone())
                        .or_default()
                        .push(frame);
                }
                AgentMessage::CommandResp(resp) => {
                    if let Some((_, oneshot_tx)) = self.pending.remove(&resp.request_id) {
                        let _ = oneshot_tx.send(resp);
                    }
                }
                // Agents never send Hello/CommandReq upstream; ignore stray ones.
                AgentMessage::Hello(_) | AgentMessage::CommandReq(_) => {}
            }
        }

        self.sessions.remove(&instance_id);
        Ok(instance_id)
    }

    /// Dispatch a command to a connected agent and await its response.
    pub async fn dispatch(
        &self,
        instance_id: &str,
        method: impl Into<String>,
        path: impl Into<String>,
        body: Option<Value>,
        timeout: Duration,
    ) -> Result<CommandResponse, AgentError> {
        let session = self
            .sessions
            .get(instance_id)
            .ok_or_else(|| AgentError::NotConnected(instance_id.to_owned()))?;
        let request_id = self.seq.fetch_add(1, Ordering::Relaxed);
        let (resp_tx, resp_rx) = oneshot::channel();
        self.pending.insert(request_id, resp_tx);

        let sent = session.tx.send(AgentMessage::CommandReq(CommandRequest {
            request_id,
            method: method.into(),
            path: path.into(),
            body,
        }));
        drop(session);
        if sent.is_err() {
            self.pending.remove(&request_id);
            return Err(AgentError::LinkClosed);
        }

        match tokio::time::timeout(timeout, resp_rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) => Err(AgentError::LinkClosed),
            Err(_) => {
                self.pending.remove(&request_id);
                Err(AgentError::Timeout)
            }
        }
    }

    pub fn last_heartbeat(&self, instance_id: &str) -> Option<AgentHeartbeat> {
        self.heartbeats.get(instance_id).map(|h| h.value().clone())
    }

    pub fn metrics(&self, instance_id: &str) -> Vec<MetricsFrame> {
        self.metrics
            .get(instance_id)
            .map(|m| m.value().clone())
            .unwrap_or_default()
    }
}

/// mTLS material for the agent↔control-plane connection (spec §8). Establishing
/// the real TLS stream is deferred; this config is the seam where a real
/// transport picks up its CA and identity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsConfig {
    /// CA certificate used to verify the peer.
    pub ca_cert: Option<PathBuf>,
    /// This side's certificate (agent client cert or server cert).
    pub cert: Option<PathBuf>,
    /// This side's private key.
    pub key: Option<PathBuf>,
    /// Expected server name (SNI) for the agent's outbound dial.
    pub server_name: Option<String>,
}

impl TlsConfig {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether both cert and key are present (enough for a mutual identity).
    pub fn has_identity(&self) -> bool {
        self.cert.is_some() && self.key.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;

    fn hub() -> Arc<AgentHub> {
        Arc::new(AgentHub::new(Arc::new(InstanceRegistry::new())))
    }

    fn heartbeat() -> AgentHeartbeat {
        AgentHeartbeat {
            controller_version: "1.2.3".into(),
            config_version: "v9".into(),
            config_hash: "abc".into(),
            mode: "rule".into(),
            uptime_secs: 42,
            traffic_up: 100,
            traffic_down: 200,
            active_connections: 3,
        }
    }

    #[tokio::test]
    async fn accept_hello_registers_agent_instance() {
        let registry = Arc::new(InstanceRegistry::new());
        let h = Arc::new(AgentHub::new(Arc::clone(&registry)));
        let (agent_link, hub_link) = duplex();
        let agent = Agent::new(
            "nat-1",
            "nat-one",
            Arc::new(RecordingCommandExecutor::new()),
        )
        .with_tags(InstanceTags {
            region: Some("ap-east".into()),
            role: None,
        });
        agent.hello(&agent_link).unwrap();

        let h_accept = Arc::clone(&h);
        let accept = tokio::spawn(async move { h_accept.accept(hub_link, 1000).await });
        // Wait for the session to be registered by the accept loop.
        for _ in 0..50 {
            if h.is_connected("nat-1") {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(h.is_connected("nat-1"));
        let instance = registry.get("nat-1").unwrap();
        assert_eq!(instance.transport, Transport::Agent);
        assert_eq!(instance.endpoint, "agent://nat-1");
        assert_eq!(
            instance.tags.region.as_deref(),
            Some("ap-east"),
            "tags from hello are preserved"
        );
        assert_eq!(instance.state, crate::registry::InstanceState::Online);
        accept.abort();
    }

    #[tokio::test]
    async fn command_roundtrip_uses_request_id() {
        let h = hub();
        let (agent_link, hub_link) = duplex();
        let exec = Arc::new(RecordingCommandExecutor::new());
        let agent = Agent::new("a", "a", Arc::clone(&exec));
        agent.hello(&agent_link).unwrap();
        let h_accept = Arc::clone(&h);
        let accept = tokio::spawn(async move { h_accept.accept(hub_link, 1000).await });
        let agent_task = tokio::spawn(async move {
            let mut link = agent_link;
            agent.serve(&mut link).await
        });
        // Wait until the session is live.
        for _ in 0..50 {
            if h.is_connected("a") {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(h.is_connected("a"));

        let resp = h
            .dispatch(
                "a",
                "POST",
                "/cache/dns/flush",
                Some(json!({"x": 1})),
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        assert!(resp.status >= 200 && resp.status < 300);
        assert_eq!(resp.request_id, 1);
        assert_eq!(
            exec.calls("1"),
            vec![("POST".into(), "/cache/dns/flush".into())]
        );

        drop(h);
        accept.abort();
        agent_task.abort();
    }

    #[tokio::test]
    async fn secret_never_appears_in_wire_messages() {
        let agent = Agent::new("a", "a", Arc::new(RecordingCommandExecutor::new()))
            .with_secret("super-secret-value");
        let (link, mut peer) = duplex();
        agent.hello(&link).unwrap();
        agent
            .heartbeat(
                &link,
                AgentHeartbeat {
                    mode: "rule".into(),
                    ..heartbeat()
                },
            )
            .unwrap();
        // The protocol has no secret field, so serialized frames cannot carry
        // the credential under a secret/token key. Verify the frames the peer
        // receives carry no secret/token field and no secret value anywhere.
        let hello = peer.recv().await.unwrap();
        let hello_json = serde_json::to_value(&hello).unwrap();
        assert!(hello_json.get("secret").is_none());
        assert!(hello_json.get("token").is_none());
        assert!(!hello_json.to_string().contains("super-secret-value"));
        let hb = peer.recv().await.unwrap();
        assert!(!serde_json::to_string(&hb)
            .unwrap()
            .contains("super-secret-value"));
        assert!(matches!(hb, AgentMessage::Heartbeat(_)));
    }

    #[tokio::test]
    async fn dispatch_to_unknown_agent_is_error() {
        let h = hub();
        let err = h
            .dispatch("missing", "GET", "/", None, Duration::from_millis(10))
            .await
            .unwrap_err();
        assert_eq!(err, AgentError::NotConnected("missing".into()));
    }

    #[tokio::test]
    async fn heartbeat_and_metrics_flow_into_hub() {
        let registry = Arc::new(InstanceRegistry::new());
        let fleet = Arc::new(crate::observability::FleetAggregator::new());
        let h = AgentHub::new(Arc::clone(&registry)).with_fleet(Arc::clone(&fleet));
        let (agent_link, hub_link) = duplex();
        let agent = Agent::new("m", "m", Arc::new(RecordingCommandExecutor::new()));
        agent.hello(&agent_link).unwrap();
        agent.heartbeat(&agent_link, heartbeat()).unwrap();
        agent
            .metrics(
                &agent_link,
                MetricsFrame {
                    ts_ms: 1234,
                    traffic_up: 10,
                    traffic_down: 20,
                    active_connections: 3,
                    statistics: json!({"uploadTotal": 100, "downloadTotal": 200}),
                    connections: json!({"connections": [{"id": "c1"}, {"id": "c2"}, {"id": "c3"}]}),
                    logbook: vec![json!({"event": "x"})],
                },
            )
            .unwrap();
        drop(agent_link);

        h.accept(hub_link, 1000).await.unwrap();
        assert_eq!(h.last_heartbeat("m").unwrap().uptime_secs, 42);
        assert_eq!(h.metrics("m").len(), 1);
        let totals = fleet.totals();
        assert_eq!(totals.instances, 1);
        assert_eq!(totals.traffic_up, 10);
        assert_eq!(totals.traffic_down, 20);
        assert_eq!(totals.active_connections, 3);
        let instance = registry.get("m").unwrap();
        assert_eq!(instance.config_version, "v9");
        assert_eq!(instance.controller_version, "1.2.3");
        assert_eq!(instance.state, crate::registry::InstanceState::Online);
    }

    #[test]
    fn heartbeat_converts_to_registry_heartbeat() {
        let hb = heartbeat();
        let r: Heartbeat = (&hb).into();
        assert_eq!(r.controller_version, "1.2.3");
        assert_eq!(r.config_version, "v9");
        assert_eq!(r.active_connections, 3);
    }

    /// Local executor returning canned controller bodies by path.
    #[derive(Debug, Default)]
    struct StubExecutor {
        stats: parking_lot::Mutex<Value>,
        conns: parking_lot::Mutex<Value>,
        seen: parking_lot::Mutex<Vec<(String, String, Option<String>)>>,
    }

    impl CommandExecutor for StubExecutor {
        fn execute(&self, req: &CommandRequest, secret: Option<&str>) -> CommandOutcome {
            self.seen.lock().push((
                req.method.clone(),
                req.path.clone(),
                secret.map(str::to_owned),
            ));
            let body = match req.path.as_str() {
                "/statistics" => self.stats.lock().clone(),
                "/connections" => self.conns.lock().clone(),
                _ => Value::Null,
            };
            CommandOutcome::ok(Some(body))
        }
    }

    #[test]
    fn collector_computes_windowed_deltas_and_active_connections() {
        let collector = MetricsCollector::new();
        let connections = json!({"connections": [{"id": "a"}, {"id": "b"}]});

        // Baseline: no phantom spike on the first sample.
        let first = collector
            .sample(
                1000,
                &json!({"uploadTotal": 500, "downloadTotal": 800}),
                &connections,
            )
            .unwrap();
        assert_eq!((first.traffic_up, first.traffic_down), (0, 0));
        assert_eq!(first.active_connections, 2);

        let second = collector
            .sample(
                2000,
                &json!({"uploadTotal": 620, "downloadTotal": 950}),
                &json!({"connections": []}),
            )
            .unwrap();
        assert_eq!((second.traffic_up, second.traffic_down), (120, 150));
        assert_eq!(second.active_connections, 0);

        // Counter reset (kernel restart) must not wrap into a huge delta.
        let third = collector
            .sample(
                3000,
                &json!({"uploadTotal": 10, "downloadTotal": 20}),
                &connections,
            )
            .unwrap();
        assert_eq!((third.traffic_up, third.traffic_down), (0, 0));
    }

    #[test]
    fn collector_accepts_snake_case_and_traffic_shaped_counters() {
        let collector = MetricsCollector::new();
        let stats = json!({"upload_total": 7, "download_total": 11});
        let frame = collector.sample(1, &stats, &Value::Null).unwrap();
        assert_eq!(frame.statistics, stats);
        // A /traffic frame uses upTotal/downTotal; the same parser handles it.
        let collector = MetricsCollector::new();
        collector.sample(1, &json!({"upTotal": 3, "downTotal": 4}), &Value::Null);
        let frame = collector
            .sample(2, &json!({"upTotal": 8, "downTotal": 14}), &Value::Null)
            .unwrap();
        assert_eq!((frame.traffic_up, frame.traffic_down), (5, 10));
    }

    #[test]
    fn collector_rejects_malformed_statistics() {
        let collector = MetricsCollector::new();
        assert!(collector
            .sample(1, &json!({"uploadTotal": 1}), &Value::Null)
            .is_none());
        assert!(collector.sample(1, &Value::Null, &Value::Null).is_none());
    }

    #[test]
    fn metrics_frame_deserializes_old_frames() {
        let frame: MetricsFrame = serde_json::from_value(json!({
            "ts_ms": 1,
            "statistics": {"upload": 1}
        }))
        .unwrap();
        assert_eq!(frame.traffic_up, 0);
        assert_eq!(frame.traffic_down, 0);
        assert_eq!(frame.active_connections, 0);
    }

    #[tokio::test]
    async fn collect_metrics_sends_real_sample_with_local_secret() {
        let exec = Arc::new(StubExecutor {
            stats: parking_lot::Mutex::new(json!({"uploadTotal": 100, "downloadTotal": 200})),
            conns: parking_lot::Mutex::new(json!({"connections": [{"id": "c1"}]})),
            ..Default::default()
        });
        let agent = Agent::new("m", "m", Arc::clone(&exec)).with_secret("local-secret");
        let (agent_link, mut hub_link) = duplex();

        let first = agent.collect_metrics(&agent_link, 1000).unwrap().unwrap();
        assert_eq!((first.traffic_up, first.traffic_down), (0, 0));
        assert_eq!(first.active_connections, 1);
        match hub_link.recv().await.unwrap() {
            AgentMessage::Metrics(f) => assert_eq!(f.ts_ms, 1000),
            other => panic!("unexpected frame: {other:?}"),
        }

        *exec.stats.lock() = json!({"uploadTotal": 130, "downloadTotal": 260});
        let second = agent.collect_metrics(&agent_link, 2000).unwrap().unwrap();
        assert_eq!((second.traffic_up, second.traffic_down), (30, 60));

        let seen = exec.seen.lock().clone();
        assert_eq!(seen.len(), 4);
        assert_eq!(seen[0].0, "GET");
        assert_eq!(seen[0].1, "/statistics");
        assert_eq!(seen[1].1, "/connections");
        assert!(seen
            .iter()
            .all(|(_, _, s)| s == &Some("local-secret".to_owned())));
        // The secret is local only: it never appears on the wire frame.
        assert!(!serde_json::to_string(&second)
            .unwrap()
            .contains("local-secret"));
    }

    #[test]
    fn tls_config_identity() {
        let tls = TlsConfig::new();
        assert!(!tls.has_identity());
        let tls = TlsConfig {
            cert: Some(PathBuf::from("c.pem")),
            key: Some(PathBuf::from("k.pem")),
            ..TlsConfig::default()
        };
        assert!(tls.has_identity());
    }
}
