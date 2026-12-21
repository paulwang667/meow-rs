//! End-to-end HTTP tests for CP-02 (config center).
//!
//! Drive the axum router in-process. Covers the full config-center flow:
//! template save, variable rendering with fail-closed checks, content-hash
//! versions + diff, canary rollout, one-click rollback, RBAC gates, and
//! audit entries for every mutation.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use meow_control_plane::agent::AgentHub;
use meow_control_plane::config::ConfigStore;
use meow_control_plane::operation::{OperationEngine, RecordingOperationActuator};
use meow_control_plane::rbac::{AuthStore, Principal, Role};
use meow_control_plane::registry::{InstanceRegistry, InstanceTags, Transport};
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

struct Fixture {
    router: Router,
    actuator: Arc<RecordingActuator>,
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
    // Register three online instances in the ap-east group.
    for id in ["edge-1", "edge-2", "edge-3"] {
        registry.register(
            RegisterInstance {
                id: id.into(),
                name: format!("{id}-name"),
                tags: InstanceTags {
                    region: Some("ap-east".into()),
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
    let actuator = Arc::new(RecordingActuator::new());
    let audit = Arc::new(AuditLog::new());
    let state = AppState {
        agent: Arc::new(AgentHub::new(Arc::clone(&registry))),
        registry,
        auth: Arc::new(auth),
        audit: Arc::clone(&audit),
        config: Arc::new(ConfigStore::new()),
        rollout: Arc::new(RolloutEngine::new(
            Arc::clone(&actuator),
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
        actuator,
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
async fn template_save_render_and_version_diff_over_http() {
    let f = fixture();

    // Save a template with variables. Viewer cannot save.
    let tpl = json!({
        "name": "residential",
        "body": "port: {{listen_port}}\nregion: {{region}}\nid: {{id}}",
        "variables": ["listen_port"]
    });
    let (s, _) = call(
        &f.router,
        "POST",
        "/api/v1/templates",
        Some(VIEW),
        Some(tpl.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "viewer cannot save templates");

    let (s, saved) = call(&f.router, "POST", "/api/v1/templates", Some(OP), Some(tpl)).await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(saved["id"], "residential");

    // Render for edge-1 with an extra attribute. Unresolved vars fail closed.
    let (s, bad) = call(
        &f.router,
        "POST",
        "/api/v1/templates/residential/render",
        Some(OP),
        Some(json!({"instance_id": "edge-1"})),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "missing listen_port is rejected"
    );
    assert!(bad["error"].as_str().unwrap().contains("unresolved"));

    let render_body = json!({"instance_id": "edge-1", "attributes": {"listen_port": "7890"}});
    let (s, rendered) = call(
        &f.router,
        "POST",
        "/api/v1/templates/residential/render",
        Some(OP),
        Some(render_body),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let hash = rendered["version"]["hash"].as_str().unwrap().to_owned();
    assert_eq!(hash.len(), 64);
    assert!(rendered["version"]["rendered_yaml"]
        .as_str()
        .unwrap()
        .contains("port: 7890"));
    assert!(rendered["version"]["rendered_yaml"]
        .as_str()
        .unwrap()
        .contains("region: ap-east"));
    assert!(
        rendered["diff"].is_null(),
        "no prior version to diff against"
    );

    // Re-render with a different port: a new version appears with a diff.
    let (s, rendered2) = call(
        &f.router,
        "POST",
        "/api/v1/templates/residential/render",
        Some(OP),
        Some(json!({"instance_id": "edge-1", "attributes": {"listen_port": "7891"}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_ne!(rendered2["version"]["hash"].as_str().unwrap(), hash);
    assert_eq!(rendered2["diff"]["removed"], 1);
    assert_eq!(rendered2["diff"]["added"], 1);

    // Version history has two entries.
    let (s, versions) = call(
        &f.router,
        "GET",
        "/api/v1/templates/residential/versions",
        Some(VIEW),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(versions["count"], 2);
}

#[tokio::test]
async fn canary_rollout_and_rollback_over_http() {
    let f = fixture();

    call(
        &f.router,
        "POST",
        "/api/v1/templates",
        Some(OP),
        Some(json!({"name": "t", "body": "mode: direct\nid: {{id}}"})),
    )
    .await;
    let (_, rendered) = call(
        &f.router,
        "POST",
        "/api/v1/templates/t/render",
        Some(OP),
        Some(json!({"instance_id": "edge-1"})),
    )
    .await;
    let hash = rendered["version"]["hash"].as_str().unwrap().to_owned();

    // Start a canary rollout targeting the whole ap-east group.
    let (s, rollout) = call(
        &f.router,
        "POST",
        "/api/v1/rollouts",
        Some(OP),
        Some(json!({
            "template_id": "t", "version_hash": hash,
            "group": "ap-east", "strategy": "canary"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(rollout["status"], "completed");
    assert_eq!(rollout["canary_instance"], "edge-1");
    assert_eq!(rollout["results"].as_array().unwrap().len(), 3);
    assert_eq!(f.actuator.applied_versions("edge-2"), vec![hash.clone()]);

    // Viewer cannot roll back.
    let rid = rollout["id"].as_str().unwrap();
    let (s, _) = call(
        &f.router,
        "POST",
        &format!("/api/v1/rollouts/{rid}/rollback"),
        Some(VIEW),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Operator rolls back; last-known-good is re-applied.
    let (s, rb) = call(
        &f.router,
        "POST",
        &format!("/api/v1/rollouts/{rid}/rollback"),
        Some(OP),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(rb["status"], "rolled_back");

    // Audit captured both mutations.
    let actions: Vec<String> = f.audit.snapshot().into_iter().map(|e| e.action).collect();
    assert!(actions.iter().any(|a| a == "config.template.save"));
    assert!(actions.iter().any(|a| a == "config.rollout.start"));
    assert!(actions.iter().any(|a| a == "config.rollout.rollback"));
}

#[tokio::test]
async fn rollout_rbac_and_no_targets_over_http() {
    let f = fixture();

    // Viewer cannot start a rollout.
    let (s, _) = call(
        &f.router,
        "POST",
        "/api/v1/rollouts",
        Some(VIEW),
        Some(json!({"template_id": "t", "group": "ap-east"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // A group with no eligible instances is a conflict, not a crash.
    call(
        &f.router,
        "POST",
        "/api/v1/templates",
        Some(OP),
        Some(json!({"name": "t", "body": "mode: direct"})),
    )
    .await;
    // Render once so a version exists, then target a group with no instances.
    let (_, rendered) = call(
        &f.router,
        "POST",
        "/api/v1/templates/t/render",
        Some(OP),
        Some(json!({"instance_id": "edge-1"})),
    )
    .await;
    let hash = rendered["version"]["hash"].as_str().unwrap().to_owned();
    let (s, _) = call(
        &f.router,
        "POST",
        "/api/v1/rollouts",
        Some(OP),
        Some(json!({"template_id": "t", "version_hash": hash, "group": "eu-west"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
}
