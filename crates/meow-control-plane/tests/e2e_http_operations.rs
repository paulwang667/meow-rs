//! End-to-end tests for CP-03 real bulk operation dispatch
//! (`HttpOperationActuator`).
//!
//! A real axum server stands in for each kernel's `external-controller` and
//! records every request (method, path, body, Bearer). The tests verify all
//! nine actions map to the correct kernel endpoint with the right payload,
//! that missing payload fields fail with an explicit message, that transport
//! errors never leak the secret, and that `OperationEngine` fans out the real
//! actuator over HTTP with bounded concurrency.

use std::sync::{mpsc, Arc, Mutex};

use axum::extract::State;
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::routing::any;
use axum::{body::Bytes, Router};
use meow_control_plane::config::ConfigVersion;
use meow_control_plane::registry::{InstanceRegistry, InstanceTags, RegisterInstance, Transport};
use meow_control_plane::{
    Actuator, HttpActuator, HttpOperationActuator, OperationAction, OperationEngine,
    OperationRequest, OperationStatus, RegistryEndpoints, StaticEndpoints,
};
use serde_json::{json, Value};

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
}

impl MockKernel {
    fn calls(&self) -> Vec<Recorded> {
        self.requests.lock().unwrap().clone()
    }
}

async fn catch_all(
    State(k): State<MockKernel>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let content = String::from_utf8_lossy(&body).into_owned();
    k.requests.lock().unwrap().push(Recorded {
        method: method.to_string(),
        uri: uri.to_string(),
        auth: headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        body: content,
    });
    StatusCode::OK
}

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
                .route("/{*rest}", any(catch_all))
                .route("/", any(catch_all))
                .with_state(k);
            axum::serve(listener, app).await.unwrap();
        });
    });
    (rx.recv().unwrap(), kernel)
}

fn actuator_for(base: &str, secret: &str) -> HttpOperationActuator {
    let eps = StaticEndpoints::new();
    eps.insert("i1", KernelEndpointFor::new(base, secret));
    HttpOperationActuator::new(Arc::new(eps))
}

// Local alias so the helper stays readable.
type KernelEndpointFor = meow_control_plane::KernelEndpoint;

fn run_action(action: OperationAction, payload: &Value) -> (Recorded, MockKernel) {
    let (base, kernel) = spawn_kernel();
    let act = actuator_for(&base, "controller-secret");
    use meow_control_plane::OperationActuator;
    let outcome = act.execute("i1", action, payload);
    assert!(outcome.ok, "{action} failed: {}", outcome.message);
    let calls = kernel.calls();
    assert_eq!(calls.len(), 1, "{action} should emit exactly one request");
    (calls.into_iter().next().unwrap(), kernel)
}

#[test]
fn all_nine_actions_map_to_kernel_endpoints() {
    let cases: Vec<(OperationAction, Value, &str, &str, Option<Value>)> = vec![
        (
            OperationAction::ModeSwitch,
            json!({"mode": "rule"}),
            "PATCH",
            "/configs",
            Some(json!({"mode": "rule"})),
        ),
        (
            OperationAction::LogLevel,
            json!({"level": "debug"}),
            "PATCH",
            "/configs",
            Some(json!({"log-level": "debug"})),
        ),
        (
            OperationAction::GroupSelect,
            json!({"group": "g1", "name": "proxy-a"}),
            "PUT",
            "/api/proxy-groups/g1/select",
            Some(json!({"name": "proxy-a"})),
        ),
        (
            OperationAction::DnsFlush,
            json!({}),
            "POST",
            "/cache/dns/flush",
            None,
        ),
        (
            OperationAction::FakeIpFlush,
            json!({}),
            "POST",
            "/cache/fakeip/flush",
            None,
        ),
        (
            OperationAction::ProviderRefresh,
            json!({"name": "p1"}),
            "PUT",
            "/providers/proxies/p1",
            None,
        ),
        (
            OperationAction::SubscriptionRefresh,
            json!({"name": "s1"}),
            "POST",
            "/api/subscriptions/s1/refresh",
            None,
        ),
        (
            OperationAction::ConnectionClose,
            json!({}),
            "DELETE",
            "/connections",
            None,
        ),
        (
            OperationAction::ConfigApply,
            json!({"payload": "bW9kZTogZGlyZWN0"}),
            "PUT",
            "/configs",
            Some(json!({"payload": "bW9kZTogZGlyZWN0"})),
        ),
    ];

    for (action, payload, method, path, expected_body) in cases {
        let (call, _) = run_action(action, &payload);
        assert_eq!(call.method, method, "{action} method");
        assert_eq!(call.uri, path, "{action} path");
        assert_eq!(
            call.auth.as_deref(),
            Some("Bearer controller-secret"),
            "{action} auth"
        );
        match expected_body {
            Some(expected) => {
                let actual: Value = serde_json::from_str(&call.body).unwrap();
                assert_eq!(actual, expected, "{action} body");
            }
            None => assert!(call.body.is_empty(), "{action} should have no body"),
        }
    }
}

#[test]
fn missing_payload_field_fails_without_http_call() {
    let (base, kernel) = spawn_kernel();
    let act = actuator_for(&base, "s");
    use meow_control_plane::OperationActuator;
    let outcome = act.execute("i1", OperationAction::ModeSwitch, &json!({}));
    assert!(!outcome.ok);
    assert_eq!(outcome.message, "payload.mode required");
    assert!(
        kernel.calls().is_empty(),
        "no request on validation failure"
    );
}

#[test]
fn transport_error_redacts_secret() {
    let eps = StaticEndpoints::new();
    eps.insert(
        "i1",
        KernelEndpointFor::new("http://127.0.0.1:1", "super-secret-token"),
    );
    let act = HttpOperationActuator::new(Arc::new(eps));
    use meow_control_plane::OperationActuator;
    let outcome = act.execute("i1", OperationAction::DnsFlush, &json!({}));
    assert!(!outcome.ok);
    assert!(!outcome.message.contains("super-secret-token"));
    assert_eq!(outcome.message, "dns_flush: connection failed");
}

#[test]
fn operation_engine_fans_out_real_http_with_bounded_concurrency() {
    // Use a plain #[test] with an explicit runtime: reqwest::blocking owns a
    // runtime that must be dropped outside an async context. Creating the
    // actuator before `block_on` and letting it drop afterwards guarantees
    // that (a #[tokio::test] would drop it inside async context and panic).
    let (base, kernel) = spawn_kernel();
    let registry = Arc::new(InstanceRegistry::new());
    for id in ["i1", "i2", "i3", "i4"] {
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
    for id in ["i1", "i2", "i3", "i4"] {
        endpoints.set_secret(id, format!("secret-{id}"));
    }
    let actuator = HttpOperationActuator::new(Arc::new(endpoints));
    let engine = OperationEngine::new(Arc::new(actuator));
    let request = OperationRequest {
        action: OperationAction::DnsFlush,
        group: "ap-east".into(),
        payload: json!({}),
        concurrency: 2,
        stop_on_error: false,
    };
    let targets = vec!["i1".into(), "i2".into(), "i3".into(), "i4".into()];

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let op = rt.block_on(engine.execute(request, targets, 1000));

    assert_eq!(op.status, OperationStatus::Completed);
    assert_eq!(op.results.len(), 4);
    assert!(op.results.iter().all(|r| r.ok));
    assert!(op.peak_concurrency >= 1 && op.peak_concurrency <= 2);

    let calls = kernel.calls();
    assert_eq!(calls.len(), 4, "one flush per instance over real HTTP");
    assert!(calls
        .iter()
        .all(|c| c.method == "POST" && c.uri == "/cache/dns/flush"));
    let auths: Vec<String> = calls.iter().filter_map(|c| c.auth.clone()).collect();
    for id in ["i1", "i2", "i3", "i4"] {
        let expected = format!("Bearer secret-{id}");
        assert!(
            auths.contains(&expected),
            "missing auth {expected}; got {auths:?}"
        );
    }
}

#[test]
fn http_actuator_still_works_after_refactor() {
    // Sanity: rollout's HttpActuator shares the same endpoint resolver and
    // secret handling; a real PUT + save still lands on the kernel.
    let (base, kernel) = spawn_kernel();
    let eps = StaticEndpoints::new();
    eps.insert("i1", KernelEndpointFor::new(base, "tok"));
    let act = HttpActuator::new(Arc::new(eps));
    let v = ConfigVersion {
        id: "v1".into(),
        template_id: "t".into(),
        rendered_yaml: "mode: direct".into(),
        hash: "hash-v1".into(),
        created_by: "test".into(),
        created_at_ms: 1,
    };
    let result = act.apply("i1", &v);
    assert!(result.ok, "{}", result.message);
    let calls = kernel.calls();
    assert_eq!(calls.len(), 2);
    assert!(calls[0].uri.starts_with("/configs?force=true"));
    assert_eq!(calls[1].uri, "/api/config/save");
}
