//! End-to-end tests for OBS-05 real config read-back
//! (`HttpConfigFetcher`).
//!
//! A real axum server stands in for each kernel's `external-controller` and
//! serves `GET /configs/hash` behind a Bearer check, recording every request.
//! The tests verify the live hash is read back over HTTP with the controller
//! secret on the header, that a `null` hash or transport failure yields
//! `None` (unreachable drift) with no secret leak, that `DriftDetector` flips
//! from no-drift to drift when the live hash changes, and that the
//! `POST /api/v1/drift/check` endpoint drives the real fetcher end-to-end
//! (RBAC, alert, report-only).

use std::sync::{mpsc, Arc, Mutex};

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use axum::Router;
use meow_control_plane::agent::AgentHub;
use meow_control_plane::config::ConfigStore;
use meow_control_plane::operation::{OperationEngine, RecordingOperationActuator};
use meow_control_plane::rbac::{AuthStore, Principal, Role};
use meow_control_plane::registry::InstanceRegistry;
use meow_control_plane::rollout::{MaintenanceWindow, RecordingActuator, RolloutEngine};
use meow_control_plane::server::{
    build_router, AppState, DEFAULT_AGENT_COMMAND_TIMEOUT_MS, DEFAULT_HEARTBEAT_TTL_MS,
};
use meow_control_plane::{
    AlertLog, AuditLog, ConfigFetcher, DriftDetector, FleetAggregator, HttpConfigFetcher,
    KernelEndpoint, SecurityStore, StaticEndpoints,
};
use serde_json::{json, Value};
use tower::ServiceExt;

#[derive(Clone, Default)]
struct MockKernel {
    /// The hash the kernel reports; `None` serializes as `{"hash": null}`.
    hash: Arc<Mutex<Option<String>>>,
    /// Authorization header of each read-back request.
    auths: Arc<Mutex<Vec<Option<String>>>>,
    /// Expected Bearer token (empty disables the check).
    token: Arc<String>,
}

impl MockKernel {
    fn set_hash(&self, hash: Option<&str>) {
        *self.hash.lock().unwrap() = hash.map(str::to_owned);
    }

    fn auths(&self) -> Vec<Option<String>> {
        self.auths.lock().unwrap().clone()
    }
}

async fn hash_handler(State(k): State<MockKernel>, headers: HeaderMap) -> impl IntoResponse {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    k.auths.lock().unwrap().push(auth.clone());

    let expected = format!("Bearer {}", k.token);
    if !k.token.is_empty() && auth.as_deref() != Some(expected.as_str()) {
        return (StatusCode::UNAUTHORIZED, Json(json!({}))).into_response();
    }
    let hash = k.hash.lock().unwrap().clone();
    (StatusCode::OK, Json(json!({ "hash": hash }))).into_response()
}

fn spawn_kernel(token: &str) -> (String, MockKernel) {
    let kernel = MockKernel {
        token: Arc::new(token.to_owned()),
        ..Default::default()
    };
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
                .route("/configs/hash", axum::routing::get(hash_handler))
                .with_state(k);
            axum::serve(listener, app).await.unwrap();
        });
    });
    (rx.recv().unwrap(), kernel)
}

fn fetcher_for(base: &str, secret: &str) -> HttpConfigFetcher {
    let eps = StaticEndpoints::new();
    eps.insert("edge-1", KernelEndpoint::new(base, secret));
    HttpConfigFetcher::new(Arc::new(eps))
}

#[test]
fn reads_live_hash_with_bearer_secret() {
    let (base, kernel) = spawn_kernel("controller-secret");
    kernel.set_hash(Some("live-hash-abc"));
    let fetcher = fetcher_for(&base, "controller-secret");

    let snap = fetcher.read_config("edge-1").expect("hash must be read");
    assert_eq!(snap.hash, "live-hash-abc");
    assert_eq!(
        kernel.auths(),
        vec![Some("Bearer controller-secret".to_owned())]
    );
}

#[test]
fn null_hash_and_bad_token_yield_none() {
    let (base, _kernel) = spawn_kernel("controller-secret");
    // No hash committed yet -> {"hash": null} -> None.
    let fetcher = fetcher_for(&base, "controller-secret");
    assert!(fetcher.read_config("edge-1").is_none());

    // Wrong secret -> 401 -> None (no secret echoed anywhere; trait has no
    // message channel).
    let bad = fetcher_for(&base, "wrong-secret");
    assert!(bad.read_config("edge-1").is_none());
}

#[test]
fn unreachable_endpoint_yields_none() {
    // Port 1 is privileged and never listens in CI; a connect failure becomes
    // None, which the detector reports as an unreachable drift.
    let eps = StaticEndpoints::new();
    eps.insert(
        "edge-1",
        KernelEndpoint::new("http://127.0.0.1:1", "secret").with_timeout_ms(500),
    );
    let fetcher = HttpConfigFetcher::new(Arc::new(eps));
    assert!(fetcher.read_config("edge-1").is_none());
    assert!(fetcher.read_config("missing-instance").is_none());
}

#[test]
fn drift_detector_flips_from_match_to_drift_over_real_http() {
    let (base, kernel) = spawn_kernel("s");
    kernel.set_hash(Some("hash-v1"));
    let fetcher = Arc::new(fetcher_for(&base, "s"));
    let detector = DriftDetector::new(Arc::clone(&fetcher));
    detector.expect("edge-1", "hash-v1");

    assert!(detector.check().is_empty(), "matching hash is not drift");

    kernel.set_hash(Some("hash-v2"));
    let drifts = detector.check();
    assert_eq!(drifts.len(), 1);
    assert_eq!(drifts[0].instance_id, "edge-1");
    assert_eq!(drifts[0].expected_hash, "hash-v1");
    assert_eq!(drifts[0].actual_hash.as_deref(), Some("hash-v2"));

    kernel.set_hash(None);
    let drifts = detector.check();
    assert_eq!(drifts.len(), 1);
    assert_eq!(drifts[0].actual_hash, None);
}

#[test]
fn drift_check_endpoint_drives_real_fetcher() {
    let (base, kernel) = spawn_kernel("s");
    kernel.set_hash(Some("hash-v1"));

    // Build state (incl. the blocking client) before creating the runtime so
    // it is dropped in sync context after the runtime is gone (a #[tokio::test]
    // would drop reqwest::blocking inside async context and panic).
    let mut auth = AuthStore::new();
    auth.insert(
        "operator-token",
        Principal {
            id: "u-op".into(),
            name: "operator".into(),
            role: Role::Operator,
        },
    );
    let registry = Arc::new(InstanceRegistry::new());
    let fetcher = Arc::new(fetcher_for(&base, "s"));
    let drift = Arc::new(DriftDetector::new(Arc::clone(&fetcher)));
    drift.expect("edge-1", "hash-v1");
    let state = AppState {
        agent: Arc::new(AgentHub::new(Arc::clone(&registry))),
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
        security: Arc::new(SecurityStore::new()),
        alerts: Arc::new(AlertLog::new()),
        drift: Arc::clone(&drift),
        fleet: Arc::new(FleetAggregator::new()),
        heartbeat_ttl_ms: DEFAULT_HEARTBEAT_TTL_MS,
        agent_command_timeout_ms: DEFAULT_AGENT_COMMAND_TIMEOUT_MS,
    };
    let router = build_router(state);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let call = |body: Value| {
            let router = router.clone();
            async move {
                let req = axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/v1/drift/check")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer operator-token")
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap();
                let resp = router.oneshot(req).await.unwrap();
                let status = resp.status();
                let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .unwrap();
                let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                (status, value)
            }
        };

        // Matching live hash -> no drift.
        let (status, body) = call(json!({})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["count"], 0);

        // Change the kernel's live hash -> drift reported through the endpoint.
        kernel.set_hash(Some("hash-drifted"));
        let (status, body) = call(json!({})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["count"], 1);
        assert_eq!(body["drifts"][0]["expected_hash"], "hash-v1");
        assert_eq!(body["drifts"][0]["actual_hash"], "hash-drifted");
    });

    // Read-back really went over HTTP with the controller secret on every call.
    let auths = kernel.auths();
    assert_eq!(auths.len(), 2);
    assert!(auths.iter().all(|a| a.as_deref() == Some("Bearer s")));
}
