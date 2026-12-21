//! End-to-end HTTP tests for CP-01 + SEC-03.
//!
//! Drive the axum router in-process with `oneshot` (no real socket). Covers
//! the auth middleware, role enforcement, the instance health lifecycle, and
//! that mutating actions land in the append-only audit log with secrets
//! redacted.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use meow_control_plane::agent::AgentHub;
use meow_control_plane::config::ConfigStore;
use meow_control_plane::operation::{OperationEngine, RecordingOperationActuator};
use meow_control_plane::rbac::{AuthStore, Principal, Role};
use meow_control_plane::registry::{InstanceRegistry, Transport};
use meow_control_plane::rollout::{MaintenanceWindow, RecordingActuator, RolloutEngine};
use meow_control_plane::server::{
    build_router, AppState, DEFAULT_AGENT_COMMAND_TIMEOUT_MS, DEFAULT_HEARTBEAT_TTL_MS,
};
use meow_control_plane::{
    AlertLog, AuditLog, DriftDetector, FleetAggregator, Heartbeat, RecordingConfigFetcher,
    RegisterInstance, SecurityStore,
};
use serde_json::{json, Value};
use tower::ServiceExt;

fn test_state() -> AppState {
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
    auth.insert(
        "admin-token",
        Principal {
            id: "u-admin".into(),
            name: "admin".into(),
            role: Role::Admin,
        },
    );
    let registry = Arc::new(InstanceRegistry::new());
    AppState {
        agent: Arc::new(AgentHub::new(Arc::clone(&registry))),
        registry,
        auth: Arc::new(auth),
        audit: Arc::new(AuditLog::new()),
        config: Arc::new(ConfigStore::new()),
        rollout: Arc::new(RolloutEngine::new(
            Arc::new(RecordingActuator::new()),
            MaintenanceWindow::new(0, 0), // always allowed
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
    let body = body.map_or_else(Body::empty, |v| Body::from(v.to_string()));
    let req = builder.body(body).unwrap();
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

fn register_body(id: &str) -> Value {
    serde_json::to_value(RegisterInstance {
        id: id.into(),
        name: format!("{id}-name"),
        tags: Default::default(),
        transport: Transport::Direct,
        endpoint: "https://127.0.0.1:9090".into(),
        controller_version: String::new(),
        config_version: String::new(),
    })
    .unwrap()
}

#[tokio::test]
async fn auth_and_rbac_gates() {
    let state = test_state();
    let router = build_router(state.clone());

    // No token → 401 on every route.
    let (status, _) = call(&router, "GET", "/api/v1/instances", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Unknown token → 401.
    let (status, _) = call(&router, "GET", "/api/v1/instances", Some("nope"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Viewer can read.
    let (status, body) = call(
        &router,
        "GET",
        "/api/v1/instances",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["instances"].as_array().unwrap().len(), 0);

    // Viewer cannot register (operator+) → 403.
    let (status, _) = call(
        &router,
        "POST",
        "/api/v1/instances",
        Some("viewer-token"),
        Some(register_body("i-1")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Viewer cannot query audit (admin) → 403.
    let (status, _) = call(&router, "GET", "/api/v1/audit", Some("viewer-token"), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Operator cannot query audit → 403.
    let (status, _) = call(
        &router,
        "GET",
        "/api/v1/audit",
        Some("operator-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn instance_lifecycle_over_http() {
    let state = test_state();
    let router = build_router(state.clone());

    // Operator registers → 201, state unknown.
    let (status, body) = call(
        &router,
        "POST",
        "/api/v1/instances",
        Some("operator-token"),
        Some(register_body("i-1")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["state"], "unknown");
    assert_eq!(body["transport"], "direct");

    // Status read.
    let (status, body) = call(
        &router,
        "GET",
        "/api/v1/instances/i-1/status",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["id"], "i-1");

    // Eligible excludes unknown instances.
    let (_, body) = call(
        &router,
        "GET",
        "/api/v1/instances/eligible",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(body["instances"].as_array().unwrap().len(), 0);

    // Heartbeat → online.
    let hb = serde_json::to_value(Heartbeat {
        controller_version: "0.30.0".into(),
        config_version: "hash-1".into(),
        ..Default::default()
    })
    .unwrap();
    let (status, body) = call(
        &router,
        "POST",
        "/api/v1/instances/i-1/heartbeat",
        Some("operator-token"),
        Some(hb),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["state"], "online");
    assert_eq!(body["config_version"], "hash-1");

    // Now eligible.
    let (_, body) = call(
        &router,
        "GET",
        "/api/v1/instances/eligible",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(body["instances"].as_array().unwrap().len(), 1);

    // Mark degraded → state degraded.
    let (status, body) = call(
        &router,
        "POST",
        "/api/v1/instances/i-1/degraded",
        Some("operator-token"),
        Some(json!({"reason": "node delay spike"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["state"], "degraded");
    assert_eq!(body["degraded_reason"], "node delay spike");

    // Degraded is not eligible by default.
    let (_, body) = call(
        &router,
        "GET",
        "/api/v1/instances/eligible",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(body["instances"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn admin_only_remove_and_audit() {
    let state = test_state();
    let router = build_router(state.clone());

    // Operator registers an instance with a secret in the payload.
    let mut body = register_body("i-secret");
    body["secret"] = json!("super-secret-value");
    let (status, _) = call(
        &router,
        "POST",
        "/api/v1/instances",
        Some("operator-token"),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Operator cannot remove → 403.
    let (status, _) = call(
        &router,
        "DELETE",
        "/api/v1/instances/i-secret",
        Some("operator-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Admin can remove → 200.
    let (status, _) = call(
        &router,
        "DELETE",
        "/api/v1/instances/i-secret",
        Some("admin-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Admin queries audit: contains register + remove, secret redacted.
    let (status, body) = call(&router, "GET", "/api/v1/audit", Some("admin-token"), None).await;
    assert_eq!(status, StatusCode::OK);
    let events = body["events"].as_array().unwrap();
    assert!(events.len() >= 2, "register + remove audited");
    let serial = serde_json::to_string(events).unwrap();
    assert!(
        !serial.contains("super-secret-value"),
        "secret must be redacted"
    );
    assert!(serial.contains("***REDACTED***"));
    assert!(events.iter().any(|e| e["action"] == "instance.register"));
    assert!(events.iter().any(|e| e["action"] == "instance.remove"));
}

#[tokio::test]
async fn failed_mutation_is_audited() {
    let state = test_state();
    let router = build_router(state.clone());

    // Heartbeat to unknown instance → 404, but still audited as a failed op.
    let (status, _) = call(
        &router,
        "POST",
        "/api/v1/instances/missing/heartbeat",
        Some("operator-token"),
        Some(serde_json::to_value(Heartbeat::default()).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, body) = call(&router, "GET", "/api/v1/audit", Some("admin-token"), None).await;
    let events = body["events"].as_array().unwrap();
    assert!(events
        .iter()
        .any(|e| e["action"] == "instance.heartbeat" && e["result"] == "not_found"));
}
