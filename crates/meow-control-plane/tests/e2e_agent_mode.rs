//! End-to-end HTTP tests for CP-04 (agent mode).
//!
//! Establish a real in-process agent session over the duplex transport, then
//! drive the control-plane HTTP API: list agents, inspect heartbeat/metrics,
//! dispatch a command over the tunnel (which the agent forwards locally with
//! its own secret), and verify RBAC plus audit. Secrets stay at the edge —
//! the control plane never holds or transmits them.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use meow_control_plane::agent::{
    duplex, Agent, AgentHeartbeat, AgentHub, MetricsFrame, RecordingCommandExecutor, TlsConfig,
};
use meow_control_plane::config::ConfigStore;
use meow_control_plane::operation::{OperationEngine, RecordingOperationActuator};
use meow_control_plane::rbac::{AuthStore, Principal, Role};
use meow_control_plane::registry::{InstanceRegistry, InstanceTags};
use meow_control_plane::rollout::{MaintenanceWindow, RolloutEngine};
use meow_control_plane::server::{
    build_router, AppState, DEFAULT_AGENT_COMMAND_TIMEOUT_MS, DEFAULT_HEARTBEAT_TTL_MS,
};
use meow_control_plane::{
    AlertLog, AuditLog, DriftDetector, FleetAggregator, RecordingActuator, RecordingConfigFetcher,
    SecurityStore,
};
use serde_json::{json, Value};
use tower::ServiceExt;

struct Fixture {
    router: Router,
    hub: Arc<AgentHub>,
    registry: Arc<InstanceRegistry>,
    audit: Arc<AuditLog>,
    exec: Arc<RecordingCommandExecutor>,
}

fn fixture() -> Fixture {
    let mut auth = AuthStore::new();
    auth.insert(
        "viewer-token",
        Principal {
            id: "u-viewer".into(),
            name: "viewer".into(),
            role: Role::Viewer,
        },
    );
    auth.insert(
        "operator-token",
        Principal {
            id: "u-op".into(),
            name: "operator".into(),
            role: Role::Operator,
        },
    );

    let registry = Arc::new(InstanceRegistry::new());
    let hub = Arc::new(AgentHub::new(Arc::clone(&registry)));
    let audit = Arc::new(AuditLog::new());
    let exec = Arc::new(RecordingCommandExecutor::new());
    let state = AppState {
        agent: Arc::clone(&hub),
        registry: Arc::clone(&registry),
        auth: Arc::new(auth),
        audit: Arc::clone(&audit),
        config: Arc::new(ConfigStore::new()),
        rollout: Arc::new(RolloutEngine::new(
            Arc::new(RecordingActuator::new()),
            MaintenanceWindow::new(0, 0),
        )),
        operation: Arc::new(OperationEngine::new(Arc::new(
            RecordingOperationActuator::new(),
        ))),
        security: Arc::new(SecurityStore::new()),
        alerts: Arc::new(AlertLog::new()),
        drift: Arc::new(DriftDetector::new(Arc::new(RecordingConfigFetcher::new()))),
        fleet: Arc::new(FleetAggregator::new()),
        heartbeat_ttl_ms: DEFAULT_HEARTBEAT_TTL_MS,
        agent_command_timeout_ms: DEFAULT_AGENT_COMMAND_TIMEOUT_MS,
    };
    Fixture {
        router: build_router(state),
        hub,
        registry,
        audit,
        exec,
    }
}

async fn call(
    router: &Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(t) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let req_body = body.map_or_else(Body::empty, |v| Body::from(v.to_string()));
    let req = builder.body(req_body).unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, json)
}

const OP: &str = "operator-token";
const VIEW: &str = "viewer-token";

/// Connect an agent over the duplex transport and wait until its session is
/// registered in the hub. Returns the agent task handle (kept alive).
async fn connect_agent(f: &Fixture, id: &str) -> tokio::task::JoinHandle<()> {
    let (agent_link, hub_link) = duplex();
    let agent = Agent::new(id, format!("{id}-name"), Arc::clone(&f.exec))
        .with_secret("local-controller-secret")
        .with_tags(InstanceTags {
            region: Some("ap-east".into()),
            role: None,
        });
    agent.hello(&agent_link).unwrap();
    agent
        .heartbeat(
            &agent_link,
            AgentHeartbeat {
                controller_version: "1.2.3".into(),
                config_version: "v7".into(),
                config_hash: "deadbeef".into(),
                mode: "rule".into(),
                uptime_secs: 99,
                traffic_up: 1000,
                traffic_down: 2000,
                active_connections: 5,
            },
        )
        .unwrap();
    agent
        .metrics(
            &agent_link,
            MetricsFrame {
                ts_ms: 12345,
                traffic_up: 100,
                traffic_down: 200,
                active_connections: 5,
                statistics: json!({"upload_total": 1000}),
                connections: json!({"active": 5}),
                logbook: vec![json!({"event": "connected"})],
            },
        )
        .unwrap();

    let hub = Arc::clone(&f.hub);
    let accept = tokio::spawn(async move {
        let _ = hub.accept(hub_link, 1000).await;
    });
    let agent_task = tokio::spawn(async move {
        let mut link = agent_link;
        let _ = agent.serve(&mut link).await;
    });

    for _ in 0..100 {
        if f.hub.is_connected(id) {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(f.hub.is_connected(id), "agent session should be live");
    // Keep the accept task alive alongside the agent task.
    tokio::spawn(async move {
        let _ = accept.await;
    });
    agent_task
}

#[tokio::test]
async fn agent_registers_and_is_listed_over_http() {
    let f = fixture();
    let _agent = connect_agent(&f, "nat-edge").await;

    // Instance appears via the CP-01 endpoint in agent transport mode.
    let (s, instances) = call(&f.router, "GET", "/api/v1/instances", Some(VIEW), None).await;
    assert_eq!(s, StatusCode::OK);
    let found = instances["instances"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == "nat-edge")
        .unwrap();
    assert_eq!(found["transport"], "agent");
    assert_eq!(found["state"], "online");
    assert_eq!(found["config_version"], "v7");

    // Agents endpoint lists only live agent sessions.
    let (s, agents) = call(&f.router, "GET", "/api/v1/agents", Some(VIEW), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(agents["count"], 1);
    assert_eq!(agents["agents"][0], "nat-edge");

    // Heartbeat + metrics snapshots.
    let (s, hb) = call(
        &f.router,
        "GET",
        "/api/v1/agents/nat-edge/heartbeat",
        Some(VIEW),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(hb["uptime_secs"], 99);
    assert_eq!(hb["mode"], "rule");

    let (s, metrics) = call(
        &f.router,
        "GET",
        "/api/v1/agents/nat-edge/metrics",
        Some(VIEW),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(metrics["count"], 1);
    assert_eq!(metrics["metrics"][0]["statistics"]["upload_total"], 1000);
}

#[tokio::test]
async fn command_dispatch_over_tunnel_with_rbac_and_audit() {
    let f = fixture();
    let _agent = connect_agent(&f, "cmd-edge").await;

    // Viewer cannot dispatch a command over the agent tunnel.
    let (s, _) = call(
        &f.router,
        "POST",
        "/api/v1/agents/cmd-edge/command",
        Some(VIEW),
        Some(json!({"method": "POST", "path": "/cache/dns/flush"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Operator dispatches; the response comes back through the tunnel.
    let (s, resp) = call(
        &f.router,
        "POST",
        "/api/v1/agents/cmd-edge/command",
        Some(OP),
        Some(json!({
            "method": "POST",
            "path": "/cache/dns/flush",
            "body": {"force": true}
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(resp["status"], 200);
    assert_eq!(resp["body"]["forwarded"], true);

    // The command was executed locally by the agent.
    let calls = f.exec.all_calls();
    assert!(!calls.is_empty(), "agent executed the forwarded command");
    assert!(calls.contains(&("POST".into(), "/cache/dns/flush".into())));

    // Audit captured the command; the local secret never appears anywhere in
    // the control-plane state (audit diff, registry, hub).
    let events = f.audit.snapshot();
    assert!(events.iter().any(|e| e.action == "agent.command"));
    for e in &events {
        if let Some(diff) = &e.diff {
            assert!(!diff.to_string().contains("local-controller-secret"));
        }
    }
    assert!(!serde_json::to_string(&f.registry.list())
        .unwrap()
        .contains("local-controller-secret"));
}

#[tokio::test]
async fn command_to_unknown_agent_is_not_found() {
    let f = fixture();
    let (s, _) = call(
        &f.router,
        "POST",
        "/api/v1/agents/ghost/command",
        Some(OP),
        Some(json!({"method": "GET", "path": "/"})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[test]
fn tls_config_is_edge_held() {
    // TLS material is configured per side; the control plane never stores an
    // agent's controller secret (only CA/identity paths live here).
    let tls = TlsConfig {
        ca_cert: Some("ca.pem".into()),
        cert: Some("server.pem".into()),
        key: Some("server.key".into()),
        server_name: None,
    };
    assert!(tls.has_identity());
}
