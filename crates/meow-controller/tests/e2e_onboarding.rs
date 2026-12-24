//! P3 one-step onboarding acceptance: admin issues a one-time invite, the
//! public join endpoint binds owner agreement, versioned terms and the shared
//! identity subject, returns a scoped per-edge egress-report token, and all
//! state survives a controller restart.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use http_body_util::BodyExt;
use meow_billing::{consumer_account, RiskPolicy};
use meow_control_plane::server::build_router;
use meow_control_plane::tls::TlsVersion;
use meow_controller::billing::BillingRuntime;
use meow_controller::config::{
    BillingGrantConfig, BillingRuntimeConfig, ControllerConfig, HttpsRuntimeConfig,
    KernelEndpointConfig, SecretRef, TokenConfig,
};
use meow_controller::controller;
use serde_json::{json, Value};
use tower::ServiceExt;

const CRED: &str = "cred_12345678";
const EDGE: &str = "abababababababababababababababababababababababababababababababab";
const NEW_EDGE: &str = "bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc";

fn write_secret(dir: &Path, name: &str, value: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("{value}\n")).unwrap();
    path
}

fn file_secret(path: PathBuf) -> SecretRef {
    SecretRef {
        env: None,
        file: Some(path),
    }
}

async fn empty_audit() -> Json<Value> {
    Json(json!({"enabled": true, "events": []}))
}

async fn empty_alerts() -> Json<Value> {
    Json(json!({"enabled": true, "alerts": []}))
}

async fn start_kernel() -> SocketAddr {
    let router = Router::new()
        .route("/api/iroh/audit", get(empty_audit))
        .route("/api/iroh/alerts", get(empty_alerts));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    addr
}

fn config(dir: &Path, kernel: SocketAddr) -> ControllerConfig {
    let token = |id: &str, role: &str| TokenConfig {
        id: id.into(),
        name: id.into(),
        role: role.into(),
        token: file_secret(write_secret(
            dir,
            &format!("{id}.token"),
            &format!("{id}-secret"),
        )),
    };
    ControllerConfig {
        listen: "127.0.0.1:0".into(),
        https: HttpsRuntimeConfig {
            enabled: false,
            min_tls_version: TlsVersion::Tls13,
            ..Default::default()
        },
        agent_mtls: Default::default(),
        tokens: vec![
            token("viewer", "viewer"),
            token("operator", "operator"),
            token("admin", "admin"),
        ],
        kernel_endpoints: vec![KernelEndpointConfig {
            instance_id: "kernel-1".into(),
            base_url: format!("http://{kernel}"),
            secret: Some(file_secret(write_secret(
                dir,
                "kernel.token",
                "kernel-secret",
            ))),
            timeout_ms: Some(2000),
        }],
        heartbeat_ttl_ms: None,
        drift_interval_secs: None,
        health_sweep_interval_secs: None,
        maintenance_window: None,
        billing: Some(BillingRuntimeConfig {
            enabled: true,
            wal_dir: Some(dir.join("wal")),
            queue_capacity: Some(64),
            sweep_interval_secs: Some(60),
            reconcile_interval_secs: None,
            report_interval_secs: None,
            ingest_token: Some(file_secret(write_secret(
                dir,
                "ingest.token",
                "ingest-secret",
            ))),
            ownership_file: None,
            risk: RiskPolicy::default(),
            identities_file: None,
            rates_file: None,
            authenticity_file: None,
            invites_file: None,
            accounts_file: None,
            account: Default::default(),
            consumption: Default::default(),
            experience: Default::default(),
            authenticity: meow_controller::config::AuthenticityConfig {
                require_verification: false,
                ..Default::default()
            },
            edge_owners: vec![],
            grants: vec![BillingGrantConfig {
                account_id: consumer_account(CRED),
                amount: 100_000,
            }],
        }),
    }
}

fn mount(state: &meow_control_plane::server::AppState, billing: &BillingRuntime) -> Router {
    let mut router = build_router(state.clone())
        .merge(billing.router.clone())
        .merge(billing.join_router.clone());
    if let Some(ingest) = &billing.ingest_router {
        router = router.merge(ingest.clone());
    }
    router
}

async fn build_all(
    cfg: ControllerConfig,
) -> (meow_control_plane::server::AppState, BillingRuntime) {
    tokio::task::spawn_blocking(move || {
        let state = controller::build_state(&cfg).unwrap();
        let billing = controller::build_billing(&cfg, &state).unwrap().unwrap();
        (state, billing)
    })
    .await
    .unwrap()
}

async fn call(
    router: &Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value, String) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(t) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let req = builder
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    (
        status,
        serde_json::from_str(&text).unwrap_or(json!({})),
        text,
    )
}

#[tokio::test]
async fn one_step_invite_join_and_per_edge_egress_report() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = start_kernel().await;
    let cfg = config(dir.path(), kernel);
    let (state, billing) = build_all(cfg.clone()).await;
    let router = mount(&state, &billing);

    let invite_req = json!({
        "owner_id": "owner-new",
        "subject_id": "subject-new",
        "credential_hash": "cred_abcdef99",
        "bootstrap": {
            "gateway_id": "a".repeat(64),
            "relay_urls": ["https://relay.example.com"],
            "consent_text": "Share residential bandwidth for in-platform points"
        },
        "ttl_secs": 3600,
        "max_uses": 1
    });
    let (status, _, _) = call(
        &router,
        "POST",
        "/api/v1/billing/invites",
        Some("viewer-secret"),
        Some(invite_req.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, issued, _) = call(
        &router,
        "POST",
        "/api/v1/billing/invites",
        Some("admin-secret"),
        Some(invite_req),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let code = issued["invite_code"].as_str().unwrap().to_owned();
    let code_hash = issued["code_hash"].as_str().unwrap().to_owned();

    let join_body = json!({
        "invite_code": code,
        "endpoint_id": NEW_EDGE,
        "egress_ip": "203.0.113.10",
        "owner_consent": "self-owned",
        "accepts_tos": true
    });
    let mut no_consent = join_body.clone();
    no_consent["accepts_tos"] = json!(false);
    let (status, _, _) = call(
        &router,
        "POST",
        "/api/v1/billing/join",
        None,
        Some(no_consent),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, joined, _) = call(
        &router,
        "POST",
        "/api/v1/billing/join",
        None,
        Some(join_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(joined["owner_id"], "owner-new");
    assert_eq!(joined["subject_id"], "subject-new");
    assert_eq!(joined["agreement_version"], "residential-edge-v1");
    assert_eq!(joined["bootstrap"]["gateway_id"], "a".repeat(64));
    assert_eq!(joined["edge"]["egress_ip"], "203.0.113.0/24");
    let report_token = joined["report_token"].as_str().unwrap().to_owned();
    assert!(report_token.starts_with("rpt-"));

    let (status, owner, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/edges/{NEW_EDGE}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(owner["edge"]["owner_id"], "owner-new");

    let (status, identities, _) = call(
        &router,
        "GET",
        "/api/v1/billing/risk/identities",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let links = identities["links"].as_array().unwrap();
    for (kind, value) in [
        ("owner", "owner-new"),
        ("edge", NEW_EDGE),
        ("credential", "cred_abcdef99"),
    ] {
        assert!(links
            .iter()
            .any(|l| l["kind"] == kind && l["value"] == value && l["subject_id"] == "subject-new"));
    }

    let (status, compliance, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/compliance/edges/{NEW_EDGE}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(compliance["terms"]["version"], "residential-use-v1");

    // Per-edge token is scoped to this edge's egress report only.
    let egress_path = format!("/api/v1/billing/ingest/edges/{NEW_EDGE}/egress");
    let (status, reported, _) = call(
        &router,
        "POST",
        &egress_path,
        Some(&report_token),
        Some(json!({"egress_ip": "203.0.113.11"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reported["edge"]["egress_ip"], "203.0.113.0/24");
    let (status, _, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/reserve",
        Some(&report_token),
        Some(json!({"trace_id": "t-1", "credential_hash": CRED, "hold": 10})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &router,
        "POST",
        &egress_path,
        Some("ingest-secret"),
        Some(json!({"egress_ip": "203.0.113.12"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Idempotent re-join rotates the report token; single-use invite stays exhausted.
    let (status, rejoined, _) = call(
        &router,
        "POST",
        "/api/v1/billing/join",
        None,
        Some(join_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rejoined["already_joined"], true);
    let rotated = rejoined["report_token"].as_str().unwrap().to_owned();
    assert_ne!(rotated, report_token);
    let (status, _, _) = call(
        &router,
        "POST",
        &egress_path,
        Some(&report_token),
        Some(json!({"egress_ip": "203.0.113.13"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &router,
        "POST",
        &egress_path,
        Some(&rotated),
        Some(json!({"egress_ip": "203.0.113.13"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, exhausted, _) = call(
        &router,
        "POST",
        "/api/v1/billing/join",
        None,
        Some(json!({
            "invite_code": code,
            "endpoint_id": EDGE,
            "owner_consent": "self-owned",
            "accepts_tos": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(exhausted["error"], "invite_exhausted");

    // Revoke a fresh invite and verify restart persistence.
    let (status, second, _) = call(
        &router,
        "POST",
        "/api/v1/billing/invites",
        Some("admin-secret"),
        Some(json!({
            "owner_id": "owner-revoked",
            "subject_id": "subject-revoked",
            "bootstrap": { "gateway_id": "a".repeat(64) },
            "max_uses": 3
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let second_code = second["invite_code"].as_str().unwrap().to_owned();
    let second_hash = second["code_hash"].as_str().unwrap().to_owned();
    let (status, _, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/invites/{second_hash}/revoke"),
        Some("admin-secret"),
        Some(json!({"reason": "user cancelled"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    drop((state, billing, router));
    let (state, billing) = build_all(cfg).await;
    let router = mount(&state, &billing);

    let (status, listed, list_text) = call(
        &router,
        "GET",
        "/api/v1/billing/invites",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["invites"].as_array().unwrap().len(), 2);
    let invites = listed["invites"].as_array().unwrap();
    let first = invites
        .iter()
        .find(|i| i["code_hash"] == code_hash)
        .unwrap();
    let second = invites
        .iter()
        .find(|i| i["code_hash"] == second_hash)
        .unwrap();
    assert_eq!(first["uses"], 1);
    assert_eq!(second["revoked_reason"], "user cancelled");
    assert!(!list_text.contains(&second_code));

    let (status, revoked, _) = call(
        &router,
        "POST",
        "/api/v1/billing/join",
        None,
        Some(json!({
            "invite_code": second_code,
            "endpoint_id": EDGE,
            "owner_consent": "self-owned",
            "accepts_tos": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(revoked["error"], "invite_revoked");

    let (status, owner, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/edges/{NEW_EDGE}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(owner["edge"]["owner_id"], "owner-new");
    drop((state, billing, router));
}
