//! End-to-end tests for CP-02 real config distribution (`HttpActuator`).
//!
//! A real axum server stands in for the meow kernel's `external-controller`.
//! The tests drive the synchronous Actuator directly and assert on the exact
//! HTTP requests it emits: base64 payload, Bearer secret, `force=true`, the
//! PUT→save ordering, health probing, failure short-circuits and secret
//! redaction. One test runs the full RolloutEngine canary→full fan-out over
//! real HTTP via `RegistryEndpoints`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::routing::{get, post, put};
use axum::Router;
use base64::Engine as _;
use meow_control_plane::config::ConfigVersion;
use meow_control_plane::registry::{InstanceRegistry, InstanceTags, RegisterInstance, Transport};
use meow_control_plane::rollout::{
    Actuator, MaintenanceWindow, RolloutEngine, RolloutStatus, RolloutStrategy,
};
use meow_control_plane::{HttpActuator, KernelEndpoint, RegistryEndpoints, StaticEndpoints};
use serde_json::Value;

#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    uri: String,
    auth: Option<String>,
    body: String,
}

#[derive(Clone, Default)]
struct MockKernel {
    requests: Arc<Mutex<Vec<Recorded>>>,
    fail_put: Arc<AtomicBool>,
    fail_save: Arc<AtomicBool>,
}

impl MockKernel {
    fn record(&self, method: &str, uri: &Uri, headers: &HeaderMap, body: &str) {
        self.requests.lock().unwrap().push(Recorded {
            method: method.into(),
            uri: uri.to_string(),
            auth: headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            body: body.into(),
        });
    }

    fn calls(&self) -> Vec<Recorded> {
        self.requests.lock().unwrap().clone()
    }
}

async fn put_configs(
    State(k): State<MockKernel>,
    headers: HeaderMap,
    uri: Uri,
    body: String,
) -> StatusCode {
    k.record("PUT", &uri, &headers, &body);
    if k.fail_put.load(Ordering::Relaxed) {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::OK
    }
}

async fn save_config(State(k): State<MockKernel>, headers: HeaderMap, uri: Uri) -> StatusCode {
    k.record("POST", &uri, &headers, "");
    if k.fail_save.load(Ordering::Relaxed) {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::OK
    }
}

async fn version(State(k): State<MockKernel>, headers: HeaderMap, uri: Uri) -> StatusCode {
    k.record("GET", &uri, &headers, "");
    StatusCode::OK
}

/// Spawn a mock kernel on an ephemeral port. Returns its base URL and the
/// shared recording/failure state.
fn spawn_kernel() -> (String, MockKernel) {
    let kernel = MockKernel::default();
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
                .route("/configs", put(put_configs))
                .route("/api/config/save", post(save_config))
                .route("/version", get(version))
                .with_state(k);
            axum::serve(listener, app).await.unwrap();
        });
    });
    let base = rx.recv().unwrap();
    (base, kernel)
}

fn version_yaml(tag: &str) -> ConfigVersion {
    ConfigVersion {
        id: tag.chars().take(16).collect(),
        template_id: "tpl".into(),
        rendered_yaml: format!("mode: direct\nport: 7890\nid: {tag}"),
        hash: format!("hash-{tag}"),
        created_by: "test".into(),
        created_at_ms: 1,
    }
}

#[test]
fn apply_sends_base64_payload_bearer_and_saves() {
    let (base, kernel) = spawn_kernel();
    let eps = StaticEndpoints::new();
    eps.insert("i1", KernelEndpoint::new(base, "controller-secret"));
    let actuator = HttpActuator::new(Arc::new(eps));

    let v = version_yaml("v1");
    let result = actuator.apply("i1", &v);
    assert!(result.ok, "apply failed: {}", result.message);

    let calls = kernel.calls();
    assert_eq!(calls.len(), 2, "PUT /configs then POST /api/config/save");
    assert_eq!(calls[0].method, "PUT");
    assert!(calls[0].uri.starts_with("/configs?force=true"));
    assert_eq!(calls[0].auth.as_deref(), Some("Bearer controller-secret"));

    let body: Value = serde_json::from_str(&calls[0].body).unwrap();
    let b64 = body["payload"].as_str().unwrap();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .unwrap();
    assert_eq!(String::from_utf8(decoded).unwrap(), v.rendered_yaml);

    assert_eq!(calls[1].method, "POST");
    assert_eq!(calls[1].uri, "/api/config/save");
    assert_eq!(calls[1].auth.as_deref(), Some("Bearer controller-secret"));
}

#[test]
fn health_probes_version_endpoint_with_bearer() {
    let (base, kernel) = spawn_kernel();
    let eps = StaticEndpoints::new();
    eps.insert("i1", KernelEndpoint::new(base, "tok"));
    let actuator = HttpActuator::new(Arc::new(eps));

    let probe = actuator.health("i1");
    assert!(probe.healthy, "probe failed: {}", probe.detail);
    let calls = kernel.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "GET");
    assert_eq!(calls[0].uri, "/version");
    assert_eq!(calls[0].auth.as_deref(), Some("Bearer tok"));
}

#[test]
fn failed_put_does_not_save() {
    let (base, kernel) = spawn_kernel();
    kernel.fail_put.store(true, Ordering::Relaxed);
    let eps = StaticEndpoints::new();
    eps.insert("i1", KernelEndpoint::new(base, "s"));
    let actuator = HttpActuator::new(Arc::new(eps));

    let result = actuator.apply("i1", &version_yaml("v1"));
    assert!(!result.ok);
    assert_eq!(result.message, "put /configs: HTTP 500");
    let calls = kernel.calls();
    assert_eq!(calls.len(), 1, "save must not run after a failed PUT");
    assert_eq!(calls[0].method, "PUT");
}

#[test]
fn failed_save_is_reported() {
    let (base, kernel) = spawn_kernel();
    kernel.fail_save.store(true, Ordering::Relaxed);
    let eps = StaticEndpoints::new();
    eps.insert("i1", KernelEndpoint::new(base, "s"));
    let actuator = HttpActuator::new(Arc::new(eps));

    let result = actuator.apply("i1", &version_yaml("v1"));
    assert!(!result.ok);
    assert_eq!(result.message, "post /api/config/save: HTTP 500");
    assert_eq!(kernel.calls().len(), 2);
}

#[test]
fn transport_error_message_redacts_secret() {
    // Port 1 is reserved and has no listener → connection failure.
    let eps = StaticEndpoints::new();
    eps.insert(
        "i1",
        KernelEndpoint::new("http://127.0.0.1:1", "super-secret-token"),
    );
    let actuator = HttpActuator::new(Arc::new(eps));

    let result = actuator.apply("i1", &version_yaml("v1"));
    assert!(!result.ok);
    assert!(
        !result.message.contains("super-secret-token"),
        "secret leaked into error message: {}",
        result.message
    );
    assert_eq!(result.message, "put /configs: connection failed");

    let probe = actuator.health("i1");
    assert!(!probe.healthy);
    assert!(!probe.detail.contains("super-secret-token"));
}

#[test]
fn rollout_canary_then_full_distributes_over_real_http() {
    let (base, kernel) = spawn_kernel();
    let registry = Arc::new(InstanceRegistry::new());
    for id in ["i1", "i2", "i3"] {
        registry.register(
            RegisterInstance {
                id: id.into(),
                name: format!("{id}-name"),
                tags: InstanceTags {
                    region: Some("ap-east".into()),
                    role: None,
                },
                transport: Transport::Direct,
                endpoint: base.clone(),
                controller_version: "1.2.3".into(),
                config_version: String::new(),
            },
            1000,
        );
    }
    let endpoints = RegistryEndpoints::new(Arc::clone(&registry));
    endpoints.set_secret("i1", "s1");
    endpoints.set_secret("i2", "s2");
    endpoints.set_secret("i3", "s3");
    let actuator = HttpActuator::new(Arc::new(endpoints));
    let engine = RolloutEngine::new(Arc::new(actuator), MaintenanceWindow::new(0, 0));

    let v = version_yaml("v2");
    let rollout = engine
        .start(
            &v,
            "ap-east",
            RolloutStrategy::Canary,
            vec!["i1".into(), "i2".into(), "i3".into()],
            2000,
        )
        .unwrap();
    assert_eq!(rollout.status, RolloutStatus::Completed);
    assert_eq!(rollout.canary_instance.as_deref(), Some("i1"));
    assert!(rollout.results.iter().all(|r| r.ok));

    // 3 instances × (PUT + save) = 6 writes, plus 1 canary health probe
    // (GET /version) = 7 calls, all over real HTTP.
    let calls = kernel.calls();
    assert_eq!(calls.len(), 7);
    assert_eq!(calls.iter().filter(|c| c.method == "PUT").count(), 3);
    assert_eq!(calls.iter().filter(|c| c.method == "POST").count(), 3);
    assert_eq!(calls.iter().filter(|c| c.method == "GET").count(), 1);
    let auths: Vec<&str> = calls.iter().filter_map(|c| c.auth.as_deref()).collect();
    assert!(auths.contains(&"Bearer s1"));
    assert!(auths.contains(&"Bearer s2"));
    assert!(auths.contains(&"Bearer s3"));
}
