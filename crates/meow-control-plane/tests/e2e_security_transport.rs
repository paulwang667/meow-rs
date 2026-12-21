//! End-to-end HTTP tests for SEC-04 transport-encryption configuration.
//!
//! Drive the axum router in-process with `oneshot`. Covers the redacted GET
//! view, fail-closed PUT validation, RBAC (viewer reads / admin writes),
//! key-path redaction in both the status view and the audit log, and the
//! mTLS-to-agent-bridge seam.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use meow_control_plane::agent::AgentHub;
use meow_control_plane::config::ConfigStore;
use meow_control_plane::operation::{OperationEngine, RecordingOperationActuator};
use meow_control_plane::rbac::{AuthStore, Principal, Role};
use meow_control_plane::registry::InstanceRegistry;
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
    auth.insert(
        "admin-token",
        Principal {
            id: "u-admin".into(),
            name: "admin".into(),
            role: Role::Admin,
        },
    );
    let registry = Arc::new(InstanceRegistry::new());
    let audit = Arc::new(AuditLog::new());
    let state = AppState {
        agent: Arc::new(AgentHub::new(Arc::clone(&registry))),
        registry,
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
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, value)
}

fn full_config() -> Value {
    json!({
        "https": {
            "enabled": true,
            "cert": "/certs/server.pem",
            "key": "/certs/server.key",
            "min_tls_version": "tls13"
        },
        "agent_mtls": {
            "enabled": true,
            "ca_cert": "/certs/ca.pem",
            "cert": "/certs/agent.pem",
            "key": "/certs/agent.key",
            "server_name": "cp.example.com"
        }
    })
}

#[tokio::test]
async fn get_status_is_redacted_and_viewer_readable() {
    let f = fixture();
    // No token → 401.
    let (status, _) = call(&f.router, "GET", "/api/v1/security/transport", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Viewer can read; default config is disabled and valid.
    let (status, body) = call(
        &f.router,
        "GET",
        "/api/v1/security/transport",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"]["https_enabled"], false);
    assert_eq!(body["status"]["version"], 0);
    assert_eq!(body["status"]["valid"], true);
}

#[tokio::test]
async fn admin_put_accepted_with_redacted_view_and_audit() {
    let f = fixture();
    let (status, body) = call(
        &f.router,
        "PUT",
        "/api/v1/security/transport",
        Some("admin-token"),
        Some(full_config()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["version"], 1);
    assert_eq!(body["valid"], true);
    assert_eq!(body["https_enabled"], true);
    assert_eq!(body["https_key_configured"], true);
    assert_eq!(body["agent_mtls_enabled"], true);
    assert_eq!(body["agent_key_configured"], true);

    // No key path appears anywhere in the response.
    let text = body.to_string();
    assert!(!text.contains("server.key"));
    assert!(!text.contains("agent.key"));

    // The status view is stable across a fresh GET.
    let (_, again) = call(
        &f.router,
        "GET",
        "/api/v1/security/transport",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(again["status"]["version"], 1);

    // Audit entry exists and is redacted.
    let entries = f.audit.snapshot();
    let entry = entries
        .iter()
        .find(|e| e.action == "security.transport.update")
        .expect("audit entry written");
    assert_eq!(entry.actor, "u-admin");
    assert_eq!(entry.result, "ok");
    let diff = entry.diff.as_ref().unwrap().to_string();
    assert!(!diff.contains("server.key"));
    assert!(!diff.contains("agent.key"));
}

#[tokio::test]
async fn put_fail_closed_on_incomplete_config() {
    let f = fixture();
    // HTTPS enabled but no cert/key.
    let bad = json!({
        "https": { "enabled": true, "cert": null, "key": null },
        "agent_mtls": { "enabled": false }
    });
    let (status, body) = call(
        &f.router,
        "PUT",
        "/api/v1/security/transport",
        Some("admin-token"),
        Some(bad),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid transport config");
    assert!(body["issues"].as_array().unwrap().len() >= 2);

    // Stored config unchanged: still version 0, disabled.
    let (_, again) = call(
        &f.router,
        "GET",
        "/api/v1/security/transport",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(again["status"]["version"], 0);
    assert_eq!(again["status"]["https_enabled"], false);

    // The failed attempt is audited with result "invalid" (no diff).
    let entries = f.audit.snapshot();
    let entry = entries
        .iter()
        .find(|e| e.action == "security.transport.update" && e.result == "invalid")
        .expect("failed attempt audited");
    assert!(entry.diff.is_none());
}

#[tokio::test]
async fn put_requires_admin_not_operator() {
    let f = fixture();
    // Operator cannot change transport encryption (403).
    let (status, _) = call(
        &f.router,
        "PUT",
        "/api/v1/security/transport",
        Some("operator-token"),
        Some(full_config()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Viewer cannot either.
    let (status, _) = call(
        &f.router,
        "PUT",
        "/api/v1/security/transport",
        Some("viewer-token"),
        Some(full_config()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Nothing was stored.
    let (_, again) = call(
        &f.router,
        "GET",
        "/api/v1/security/transport",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(again["status"]["version"], 0);
}

#[tokio::test]
async fn update_replaces_config_and_bumps_version() {
    let f = fixture();
    let (_, _) = call(
        &f.router,
        "PUT",
        "/api/v1/security/transport",
        Some("admin-token"),
        Some(full_config()),
    )
    .await;
    // Second update: only HTTPS, no mTLS — a valid replacement.
    let second = json!({
        "https": {
            "enabled": true,
            "cert": "/certs/new.pem",
            "key": "/certs/new.key",
            "min_tls_version": "tls12"
        },
        "agent_mtls": { "enabled": false }
    });
    let (status, body) = call(
        &f.router,
        "PUT",
        "/api/v1/security/transport",
        Some("admin-token"),
        Some(second),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["version"], 2);
    assert_eq!(body["agent_mtls_enabled"], false);
    assert_eq!(body["https_min_tls_version"], "tls12");
}
