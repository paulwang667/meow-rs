//! End-to-end tests for OBS-05 real agent metrics reporting.
//!
//! A real axum server stands in for the kernel's local
//! `external-controller` and serves `GET /statistics` + `GET /connections`
//! behind a Bearer check. The tests verify the agent reads those endpoints
//! over real HTTP with the controller secret applied locally, computes
//! windowed byte deltas, ships the frames through the agent link, and that
//! the control plane folds them into the fleet endpoints
//! (`GET /api/v1/metrics/fleet`, `GET /api/v1/agents/{id}/metrics`).
//! No secret or raw provider data leaks into the wire frames or responses.

use std::sync::{mpsc, Arc, Mutex};

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, Request, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use axum::Router;
use meow_control_plane::agent::{duplex, Agent, AgentHub};
use meow_control_plane::config::ConfigStore;
use meow_control_plane::operation::{OperationEngine, RecordingOperationActuator};
use meow_control_plane::rbac::{AuthStore, Principal, Role};
use meow_control_plane::registry::InstanceRegistry;
use meow_control_plane::rollout::{MaintenanceWindow, RecordingActuator, RolloutEngine};
use meow_control_plane::server::{
    build_router, AppState, DEFAULT_AGENT_COMMAND_TIMEOUT_MS, DEFAULT_HEARTBEAT_TTL_MS,
};
use meow_control_plane::{
    AlertLog, AuditLog, DriftDetector, FleetAggregator, HttpCommandExecutor,
    RecordingConfigFetcher, SecurityStore,
};
use serde_json::{json, Value};
use tower::ServiceExt;

/// `(method, path, authorization)` recorded for one kernel request.
type Call = (String, String, Option<String>);

#[derive(Clone, Default)]
struct MockKernel {
    /// Cumulative counters served by `/statistics` (camelCase like the kernel).
    stats: Arc<Mutex<Value>>,
    /// Connection table served by `/connections`.
    conns: Arc<Mutex<Value>>,
    /// Every request seen by the mock controller.
    calls: Arc<Mutex<Vec<Call>>>,
    /// Expected Bearer token (empty disables the check).
    token: Arc<String>,
}

impl MockKernel {
    fn set_stats(&self, upload: i64, download: i64) {
        *self.stats.lock().unwrap() = json!({
            "uploadTotal": upload,
            "downloadTotal": download,
            "proxies": {"edge": {"upload": upload, "download": download}}
        });
    }

    fn set_connections(&self, count: usize) {
        let connections: Vec<Value> = (0..count).map(|i| json!({"id": format!("c{i}")})).collect();
        *self.conns.lock().unwrap() = json!({"connections": connections, "memory": 0});
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

async fn handler(State(k): State<MockKernel>, req: Request<Body>) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let auth = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let path = parts.uri.path().to_owned();
    let method = parts.method.as_str().to_owned();
    k.calls
        .lock()
        .unwrap()
        .push((method, path.clone(), auth.clone()));

    let expected = format!("Bearer {}", k.token);
    if !k.token.is_empty() && auth.as_deref() != Some(expected.as_str()) {
        return (StatusCode::UNAUTHORIZED, Json(json!({}))).into_response();
    }
    match path.as_str() {
        "/statistics" => (StatusCode::OK, Json(k.stats.lock().unwrap().clone())).into_response(),
        "/connections" => (StatusCode::OK, Json(k.conns.lock().unwrap().clone())).into_response(),
        _ => (StatusCode::NOT_FOUND, Json(json!({}))).into_response(),
    }
}

fn spawn_kernel(token: &str) -> (String, MockKernel) {
    let kernel = MockKernel {
        token: Arc::new(token.to_owned()),
        ..Default::default()
    };
    kernel.set_stats(0, 0);
    kernel.set_connections(0);
    let (tx, rx) = mpsc::channel();
    let k = kernel.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tx.send(format!("http://{addr}")).unwrap();
            let app = Router::new()
                .route("/statistics", axum::routing::get(handler))
                .route("/connections", axum::routing::get(handler))
                .with_state(k);
            axum::serve(listener, app).await.unwrap();
        });
    });
    (rx.recv().unwrap(), kernel)
}

fn state_with(
    registry: Arc<InstanceRegistry>,
    hub: Arc<AgentHub>,
    fleet: Arc<FleetAggregator>,
) -> AppState {
    let mut auth = AuthStore::new();
    auth.insert(
        "viewer-token",
        Principal {
            id: "u-viewer".into(),
            name: "viewer".into(),
            role: Role::Viewer,
        },
    );
    AppState {
        registry,
        auth: Arc::new(auth),
        audit: Arc::new(AuditLog::new()),
        config: Arc::new(ConfigStore::new()),
        rollout: Arc::new(RolloutEngine::new(
            Arc::new(RecordingActuator::new()),
            MaintenanceWindow::new(0, 0),
        )),
        operation: Arc::new(OperationEngine::new(Arc::new(
            RecordingOperationActuator::new(),
        ))),
        agent: hub,
        security: Arc::new(SecurityStore::new()),
        alerts: Arc::new(AlertLog::new()),
        drift: Arc::new(DriftDetector::new(Arc::new(RecordingConfigFetcher::new()))),
        fleet,
        heartbeat_ttl_ms: DEFAULT_HEARTBEAT_TTL_MS,
        agent_command_timeout_ms: DEFAULT_AGENT_COMMAND_TIMEOUT_MS,
    }
}

async fn get(router: &Router, path: &str) -> (StatusCode, Value) {
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(path)
                .header(header::AUTHORIZATION, "Bearer viewer-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

#[test]
fn agent_metrics_reach_fleet_endpoints_over_real_http() {
    let (base, kernel) = spawn_kernel("controller-secret");
    // The executor is created in sync context; it is dropped after the tokio
    // runtime returns so reqwest's blocking client is never dropped inside it.
    let executor = Arc::new(HttpCommandExecutor::new(&base));
    let agent = Agent::new("edge-1", "edge-one", executor).with_secret("controller-secret");
    let fleet = Arc::new(FleetAggregator::new());
    let registry = Arc::new(InstanceRegistry::new());
    let hub = Arc::new(AgentHub::new(Arc::clone(&registry)).with_fleet(Arc::clone(&fleet)));

    // A multi-thread runtime lets the hub accept loop run on a worker while
    // the agent's blocking HTTP calls stay in sync context. reqwest::blocking
    // must never be dropped inside a tokio runtime context.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (agent_link, hub_link) = duplex();
    agent.hello(&agent_link).unwrap();
    let h = Arc::clone(&hub);
    let accept = rt.spawn(async move { h.accept(hub_link, 1000).await });
    for _ in 0..500 {
        if hub.is_connected("edge-1") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(hub.is_connected("edge-1"));

    // Baseline sample: establishes the counter baseline, zero delta.
    kernel.set_stats(1000, 2000);
    kernel.set_connections(1);
    let first = agent.collect_metrics(&agent_link, 1000).unwrap().unwrap();
    assert_eq!((first.traffic_up, first.traffic_down), (0, 0));
    assert_eq!(first.active_connections, 1);

    // Second sample: 300/500 bytes in the window, two active sessions.
    kernel.set_stats(1300, 2500);
    kernel.set_connections(2);
    let second = agent.collect_metrics(&agent_link, 2000).unwrap().unwrap();
    assert_eq!((second.traffic_up, second.traffic_down), (300, 500));
    assert_eq!(second.active_connections, 2);

    for _ in 0..500 {
        if hub.metrics("edge-1").len() >= 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert_eq!(hub.metrics("edge-1").len(), 2);
    accept.abort();
    drop(agent_link);

    // The shared aggregator holds the latest per-instance sample.
    let totals = fleet.totals();
    assert_eq!(totals.instances, 1);
    assert_eq!(totals.traffic_up, 300);
    assert_eq!(totals.traffic_down, 500);
    assert_eq!(totals.active_connections, 2);

    let router = build_router(state_with(registry, hub, fleet));
    rt.block_on(async {
        let (status, body) = get(&router, "/api/v1/metrics/fleet").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["totals"]["instances"], 1);
        assert_eq!(body["totals"]["traffic_up"], 300);
        assert_eq!(body["totals"]["traffic_down"], 500);
        assert_eq!(body["totals"]["active_connections"], 2);
        assert_eq!(body["history_len"], 2);

        let (status, body) = get(&router, "/api/v1/agents/edge-1/metrics").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["count"], 2);
        let frames = body["metrics"].as_array().unwrap();
        assert_eq!(frames[1]["traffic_up"], 300);
        assert_eq!(frames[1]["traffic_down"], 500);
        assert_eq!(frames[1]["active_connections"], 2);
        // No secret, no raw provider/userinfo in the wire frames or responses.
        let text = body.to_string();
        assert!(!text.contains("controller-secret"));
        assert!(!text.contains("Bearer"));
    });
    drop(agent);

    // The kernel really received both GETs with the secret on the header.
    let calls = kernel.calls();
    let stats_calls = calls.iter().filter(|(_, p, _)| p == "/statistics").count();
    let conn_calls = calls.iter().filter(|(_, p, _)| p == "/connections").count();
    assert_eq!(stats_calls, 2);
    assert_eq!(conn_calls, 2);
    assert!(calls
        .iter()
        .all(|(m, _, a)| m == "GET" && a.as_deref() == Some("Bearer controller-secret")));
    assert!(calls
        .iter()
        .all(|(_, p, _)| !p.contains("controller-secret")));
}

#[test]
fn agent_metrics_tolerate_unreachable_kernel() {
    // Port 1 is reserved and not listening; no secret or URL may leak.
    let executor = Arc::new(HttpCommandExecutor::new("http://127.0.0.1:1"));
    let agent = Agent::new("edge-1", "edge-one", executor).with_secret("controller-secret");
    let (agent_link, _hub_link) = duplex();
    let frame = agent.collect_metrics(&agent_link, 1000).unwrap();
    assert!(frame.is_none());
    drop(agent);
}
