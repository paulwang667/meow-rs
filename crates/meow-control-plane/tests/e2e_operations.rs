//! End-to-end HTTP tests for CP-03 (bulk operation engine).
//!
//! Drive the axum router in-process. Covers fan-out with per-instance
//! results, group filtering, stop-on-error, bounded concurrency surfaced in
//! the response, RBAC gates, and redacted audit entries for mutations.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use meow_control_plane::agent::AgentHub;
use meow_control_plane::config::ConfigStore;
use meow_control_plane::operation::{OperationEngine, RecordingOperationActuator};
use meow_control_plane::rbac::{AuthStore, Principal, Role};
use meow_control_plane::registry::{InstanceRegistry, InstanceTags, Transport};
use meow_control_plane::rollout::{MaintenanceWindow, RolloutEngine};
use meow_control_plane::server::{
    build_router, AppState, DEFAULT_AGENT_COMMAND_TIMEOUT_MS, DEFAULT_HEARTBEAT_TTL_MS,
};
use meow_control_plane::{
    AlertLog, AuditLog, DriftDetector, FleetAggregator, Heartbeat, RecordingConfigFetcher,
    RegisterInstance, SecurityStore,
};
use serde_json::{json, Value};
use tower::ServiceExt;

struct Fixture {
    router: Router,
    act: Arc<RecordingOperationActuator>,
    audit: Arc<AuditLog>,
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
    // Two instances in ap-east, one in eu-west; all online.
    let spec = [
        ("edge-1", "ap-east"),
        ("edge-2", "ap-east"),
        ("edge-3", "eu-west"),
    ];
    for (id, region) in spec {
        registry.register(
            RegisterInstance {
                id: id.into(),
                name: format!("{id}-name"),
                tags: InstanceTags {
                    region: Some(region.into()),
                    role: None,
                },
                transport: Transport::Direct,
                endpoint: "https://127.0.0.1:9090".into(),
                controller_version: "1.2.3".into(),
                config_version: String::new(),
            },
            1000,
        );
        registry.heartbeat(id, Heartbeat::default(), 1500);
    }

    let act = Arc::new(RecordingOperationActuator::new());
    let audit = Arc::new(AuditLog::new());
    let state = AppState {
        agent: Arc::new(AgentHub::new(Arc::clone(&registry))),
        registry,
        auth: Arc::new(auth),
        audit: Arc::clone(&audit),
        config: Arc::new(ConfigStore::new()),
        rollout: Arc::new(RolloutEngine::new(
            Arc::new(meow_control_plane::RecordingActuator::new()),
            MaintenanceWindow::new(0, 0),
        )),
        operation: Arc::new(OperationEngine::new(Arc::clone(&act))),
        security: Arc::new(SecurityStore::new()),
        alerts: Arc::new(AlertLog::new()),
        drift: Arc::new(DriftDetector::new(Arc::new(RecordingConfigFetcher::new()))),
        fleet: Arc::new(FleetAggregator::new()),
        heartbeat_ttl_ms: DEFAULT_HEARTBEAT_TTL_MS,
        agent_command_timeout_ms: DEFAULT_AGENT_COMMAND_TIMEOUT_MS,
    };
    Fixture {
        router: build_router(state),
        act,
        audit,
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

const OP: &str = "operator-token";
const VIEW: &str = "viewer-token";

#[tokio::test]
async fn bulk_operation_fans_out_with_group_filter_and_results() {
    let f = fixture();

    let (s, _) = call(
        &f.router,
        "POST",
        "/api/v1/operations",
        Some(VIEW),
        Some(json!({"action": "dns_flush"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "viewer cannot trigger operations");

    // Target only ap-east: 2 instances.
    let (s, op) = call(
        &f.router,
        "POST",
        "/api/v1/operations",
        Some(OP),
        Some(json!({
            "action": "dns_flush",
            "group": "ap-east",
            "concurrency": 2
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(op["action"], "dns_flush");
    assert_eq!(op["group"], "ap-east");
    assert_eq!(op["status"], "completed");
    assert_eq!(op["results"].as_array().unwrap().len(), 2);
    assert!(op["peak_concurrency"].as_u64().unwrap() <= 2);
    assert_eq!(f.act.calls("edge-1"), vec!["dns_flush"]);
    assert_eq!(f.act.calls("edge-2"), vec!["dns_flush"]);
    assert!(f.act.calls("edge-3").is_empty(), "eu-west not targeted");

    // Read back by id and via list.
    let id = op["id"].as_str().unwrap();
    let (s, got) = call(
        &f.router,
        "GET",
        &format!("/api/v1/operations/{id}"),
        Some(VIEW),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(got["id"], id);

    let (s, list) = call(&f.router, "GET", "/api/v1/operations", Some(VIEW), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list["count"], 1);
}

#[tokio::test]
async fn stop_on_error_and_bounded_concurrency_over_http() {
    let f = fixture();
    f.act.fail_instance("edge-1", "connection refused");

    let (s, op) = call(
        &f.router,
        "POST",
        "/api/v1/operations",
        Some(OP),
        Some(json!({
            "action": "connection_close",
            "concurrency": 1,
            "stop_on_error": true,
            "payload": {"url": "https://user:tok@sub.example.com/path?token=abc"}
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(op["status"], "stopped_early");
    let results = op["results"].as_array().unwrap();
    assert!(results
        .iter()
        .any(|r| r["ok"] == false && r["message"].as_str().unwrap().contains("refused")));
    assert!(
        results
            .iter()
            .any(|r| r["message"].as_str().unwrap().starts_with("skipped:")),
        "later instances skipped"
    );

    // Audit records the operation with the URL credential redacted.
    let events = f.audit.snapshot();
    let op_event = events
        .iter()
        .find(|e| e.action == "operation.start")
        .unwrap();
    let diff = op_event.diff.as_ref().unwrap().to_string();
    assert!(
        !diff.contains("tok"),
        "URL token must not reach audit: {diff}"
    );
    assert!(
        !diff.contains("user:tok"),
        "userinfo must be stripped: {diff}"
    );
}

#[tokio::test]
async fn all_actions_are_dispatchable() {
    let f = fixture();
    for action in [
        "mode_switch",
        "group_select",
        "dns_flush",
        "fake_ip_flush",
        "provider_refresh",
        "subscription_refresh",
        "connection_close",
        "config_apply",
        "log_level",
    ] {
        let (s, op) = call(
            &f.router,
            "POST",
            "/api/v1/operations",
            Some(OP),
            Some(json!({"action": action, "group": "eu-west"})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "action {action} rejected");
        assert_eq!(op["action"], action);
        assert_eq!(op["status"], "completed");
    }
    assert_eq!(f.act.calls("edge-3").len(), 9);
}
