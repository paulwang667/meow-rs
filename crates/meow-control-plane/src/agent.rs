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
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsFrame {
    pub ts_ms: u64,
    #[serde(default)]
    pub statistics: Value,
    #[serde(default)]
    pub connections: Value,
    #[serde(default)]
    pub logbook: Vec<Value>,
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

    /// Serve inbound commands until the link closes. Each command is executed
    /// locally with the secret and answered on the same connection.
    pub async fn serve(&self, link: &mut AgentLink) -> Result<(), AgentError> {
        while let Some(msg) = link.recv().await {
            if let AgentMessage::CommandReq(req) = msg {
                let outcome = self.executor.execute(&req, self.secret.as_deref());
                link.send(AgentMessage::CommandResp(CommandResponse {
                    request_id: req.request_id,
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
            seq: AtomicU64::new(1),
        }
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
                    let _ = self.registry.heartbeat(&instance_id, (&hb).into(), now_ms);
                }
                AgentMessage::Metrics(frame) => {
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
        let h = AgentHub::new(Arc::clone(&registry));
        let (agent_link, hub_link) = duplex();
        let agent = Agent::new("m", "m", Arc::new(RecordingCommandExecutor::new()));
        agent.hello(&agent_link).unwrap();
        agent.heartbeat(&agent_link, heartbeat()).unwrap();
        agent
            .metrics(
                &agent_link,
                MetricsFrame {
                    ts_ms: 1234,
                    statistics: json!({"upload": 100}),
                    connections: json!({"active": 3}),
                    logbook: vec![json!({"event": "x"})],
                },
            )
            .unwrap();
        drop(agent_link);

        h.accept(hub_link, 1000).await.unwrap();
        assert_eq!(h.last_heartbeat("m").unwrap().uptime_secs, 42);
        assert_eq!(h.metrics("m").len(), 1);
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
