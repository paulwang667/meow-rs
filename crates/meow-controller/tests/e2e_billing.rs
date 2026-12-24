//! End-to-end tests for P1 billing wiring in the production controller:
//! real AuthStore/AuditLog RBAC, real WAL ledger, real kernel audit HTTP,
//! and the channel-backed sink injected into the linked meow-iroh data plane.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use http_body_util::BodyExt;
use meow_billing::RiskPolicy;
use meow_control_plane::server::build_router;
use meow_control_plane::tls::TlsVersion;
use meow_controller::billing::{attach, BillingRuntime};
use meow_controller::config::{
    BillingGrantConfig, BillingRuntimeConfig, ControllerConfig, EdgeOwnerConfig,
    HttpsRuntimeConfig, KernelEndpointConfig, SecretRef, TokenConfig,
};
use meow_controller::controller;
use serde_json::{json, Value};
use tokio::sync::watch;
use tower::ServiceExt;

const CRED: &str = "cred_12345678";
const EDGE: &str = "abababababababababababababababababababababababababababababababab";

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

#[derive(Clone)]
struct KernelState {
    auth: Arc<Mutex<Vec<Option<String>>>>,
}

async fn audit_handler() -> Json<Value> {
    Json(json!({
        "enabled": true,
        "events": [
            {"trace_id": "t1", "outcome": "established", "bytes_out": 3000, "bytes_in": 2000},
            {"trace_id": "t2", "outcome": "failed", "bytes_out": 90000, "bytes_in": 0},
            {"trace_id": "t3", "outcome": "established", "bytes_out": 50, "bytes_in": 50}
        ]
    }))
}

async fn alerts_handler() -> Json<Value> {
    Json(json!({
        "enabled": true,
        "alerts": [
            {"kind": {"kind": "billing_backpressure", "trace_id": "x1"}},
            {"kind": {"kind": "billing_unavailable", "trace_id": "x2"}},
            {"kind": {"kind": "billing_backpressure", "trace_id": "x3"}},
            {"kind": {"kind": "edge_offline"}}
        ]
    }))
}

async fn kernel_auth(
    State(state): State<KernelState>,
    req: Request<Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    state.auth.lock().unwrap().push(
        req.headers()
            .get(header::AUTHORIZATION)
            .map(|v| v.to_str().unwrap().to_owned()),
    );
    next.run(req).await
}

async fn start_kernel(state: KernelState) -> SocketAddr {
    let router = Router::new()
        .route("/api/iroh/audit", get(audit_handler))
        .route("/api/iroh/alerts", get(alerts_handler))
        .layer(axum::middleware::from_fn_with_state(state, kernel_auth));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    addr
}

fn config(
    dir: &Path,
    kernel: SocketAddr,
    billing: Option<BillingRuntimeConfig>,
) -> ControllerConfig {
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
        billing,
    }
}

fn enabled_billing(dir: &Path) -> BillingRuntimeConfig {
    BillingRuntimeConfig {
        enabled: true,
        wal_dir: Some(dir.join("wal")),
        queue_capacity: Some(64),
        sweep_interval_secs: Some(1),
        reconcile_interval_secs: None,
        report_interval_secs: None,
        ingest_token: None,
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
        edge_owners: vec![EdgeOwnerConfig {
            edge_id: EDGE.into(),
            owner_id: "owner-a".into(),
        }],
        grants: vec![BillingGrantConfig {
            account_id: meow_billing::consumer_account(CRED),
            amount: 1000,
        }],
    }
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

fn mount(state: &meow_control_plane::server::AppState, billing: &BillingRuntime) -> Router {
    let mut router = build_router(state.clone()).merge(billing.router.clone());
    if let Some(ingest) = &billing.ingest_router {
        router = router.merge(ingest.clone());
    }
    router
}

/// `HttpActuator` / `HttpConfigFetcher` / `HttpAuditFetcher` own
/// `reqwest::blocking` clients: their temporary runtimes must be created AND
/// dropped on a blocking thread, never on a tokio worker (see controller.rs).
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

async fn dispose(
    state: meow_control_plane::server::AppState,
    billing: BillingRuntime,
    router: Router,
) {
    tokio::task::spawn_blocking(move || drop((state, billing, router)))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn billing_api_uses_real_rbac_audit_wal_and_kernel_facts() {
    let dir = tempfile::tempdir().unwrap();
    let kernel_state = KernelState {
        auth: Arc::new(Mutex::new(Vec::new())),
    };
    let addr = start_kernel(kernel_state.clone()).await;
    let cfg = config(dir.path(), addr, Some(enabled_billing(dir.path())));
    let (state, billing) = build_all(cfg).await;
    let router = mount(&state, &billing);
    let account = meow_billing::consumer_account(CRED);

    // No token → 401; viewer reads the real WAL-backed balance.
    assert_eq!(
        call(
            &router,
            "GET",
            &format!("/api/v1/billing/accounts/{account}"),
            None,
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, body, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/accounts/{account}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["balance"], 1000);

    // Viewer cannot reconcile; operator can, and the diff comes from the real
    // kernel audit endpoint (only established, >=4096 bytes: t1).
    assert_eq!(
        call(
            &router,
            "GET",
            "/api/v1/billing/reconcile",
            Some("viewer-secret"),
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/reconcile",
        Some("operator-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["expected"], 1);
    assert_eq!(body["missing"], json!(["t1"]));

    // The kernel secret was injected out-of-band on both fetches.
    {
        let seen = kernel_state.auth.lock().unwrap();
        assert!(seen.iter().flatten().any(|v| v == "Bearer kernel-secret"));
        assert!(seen.len() >= 2);
    }

    // Admin reversal writes a redacted append-only audit entry.
    let (status, _body, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/accounts/{account}/adjust"),
        Some("admin-secret"),
        Some(json!({"amount": -100, "reason": "manual correction", "secret": "must-be-redacted"})),
    )
    .await;
    // axum rejects unknown JSON fields before the handler runs.
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "deny_unknown_fields"
    );
    let (status, body2, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/accounts/{account}/adjust"),
        Some("admin-secret"),
        Some(json!({"amount": -100, "reason": "manual correction"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body2["balance"], 900);
    let audit = state.audit.snapshot();
    assert!(audit
        .iter()
        .any(|e| e.action == "billing.adjust" && e.result == "ok"));
    assert!(audit
        .iter()
        .any(|e| e.action == "billing.reconcile" && e.result == "forbidden"));

    // Prometheus exposition carries ledger counters and degradation gauges.
    let (status, _, text) = call(
        &router,
        "GET",
        "/api/v1/billing/metrics/prometheus",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(text.contains("meow_billing_dropped_events 2"));
    assert!(text.contains("meow_billing_sink_errors 1"));
    assert!(text.contains("meow_billing_open_reservations "));

    // WAL is durable: reopening restores the post-adjustment balance.
    let reopened = meow_billing::Ledger::open(&enabled_billing(dir.path()).wal_path()).unwrap();
    let (_, snap) = reopened.account(&account).unwrap();
    assert_eq!(snap.balance, 900);
    dispose(state, billing, router).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn billing_disabled_mounts_no_routes() {
    let dir = tempfile::tempdir().unwrap();
    let kernel_state = KernelState {
        auth: Arc::new(Mutex::new(Vec::new())),
    };
    let addr = start_kernel(kernel_state).await;
    let cfg = config(dir.path(), addr, None);
    let (state, billing_none) = tokio::task::spawn_blocking(move || {
        let state = controller::build_state(&cfg).unwrap();
        let billing = controller::build_billing(&cfg, &state).unwrap();
        (state, billing)
    })
    .await
    .unwrap();
    assert!(billing_none.is_none());
    let router = build_router(state.clone());
    assert_eq!(
        call(
            &router,
            "GET",
            "/api/v1/billing/reconcile",
            Some("admin-secret"),
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    tokio::task::spawn_blocking(move || drop((state, router)))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_injects_channel_sink_and_settles_a_tunnel() {
    let dir = tempfile::tempdir().unwrap();
    let kernel_state = KernelState {
        auth: Arc::new(Mutex::new(Vec::new())),
    };
    let addr = start_kernel(kernel_state).await;
    let cfg = config(dir.path(), addr, Some(enabled_billing(dir.path())));
    let (state, billing) = build_all(cfg).await;
    let (_stop_tx, stop_rx) = watch::channel(false);
    attach(&billing, stop_rx);

    let sink = meow_iroh::billing_sink().expect("channel-backed sink installed");
    sink.reserve("trace-e2e", CRED, 160).unwrap();
    let event = meow_common::BillingEvent {
        trace_id: "trace-e2e".into(),
        start_ts_ms: 1,
        end_ts_ms: 2,
        credential_hash: CRED.into(),
        edge_id: EDGE.into(),
        outcome: "established".into(),
        bytes_out: 5 * meow_billing::MIB as u64,
        bytes_in: 5 * meow_billing::MIB as u64,
        billable_bytes: 10 * meow_billing::MIB as u64,
    };
    sink.finalize(event).unwrap();
    let ledger = Arc::clone(&billing.ledger);
    let settled = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            // A reservation already creates an event_id entry; wait for the
            // actual settlement (Capture) instead.
            let settled = ledger.event("trace-e2e").is_some_and(|entries| {
                entries
                    .iter()
                    .any(|e| e.kind == meow_billing::EntryKind::Capture)
            });
            if settled {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(settled.is_ok(), "settlement never reached the WAL ledger");
    let (_, snap) = ledger
        .account(&meow_billing::consumer_account(CRED))
        .unwrap();
    assert_eq!((snap.balance, snap.hold), (900, 0));
    let (_, provider) = ledger
        .account(&meow_billing::provider_account("owner-a"))
        .unwrap();
    assert_eq!(provider.balance, 70);
    meow_iroh::set_billing_sink(None);
    tokio::task::spawn_blocking(move || drop((state, billing, ledger)))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ingest_route_uses_dedicated_token_and_settles_into_controller_wal() {
    let dir = tempfile::tempdir().unwrap();
    let kernel_state = KernelState {
        auth: Arc::new(Mutex::new(Vec::new())),
    };
    let addr = start_kernel(kernel_state).await;
    let mut billing_cfg = enabled_billing(dir.path());
    billing_cfg.ingest_token = Some(file_secret(write_secret(
        dir.path(),
        "ingest.token",
        "ingest-secret",
    )));
    let cfg = config(dir.path(), addr, Some(billing_cfg));
    let (state, billing) = build_all(cfg).await;
    let router = mount(&state, &billing);
    let account = meow_billing::consumer_account(CRED);

    // Ingest rejects missing tokens and SEC-03 RBAC tokens alike.
    for token in [None, Some("viewer-secret"), Some("admin-secret")] {
        assert_eq!(
            call(
                &router,
                "POST",
                "/api/v1/billing/ingest/reserve",
                token,
                Some(json!({"trace_id": "t-ctl", "credential_hash": CRED, "hold": 160})),
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
    }
    // The ingest token cannot call the RBAC billing surface.
    assert_eq!(
        call(
            &router,
            "GET",
            &format!("/api/v1/billing/accounts/{account}"),
            Some("ingest-secret"),
            None,
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/reserve",
        Some("ingest-secret"),
        Some(json!({"trace_id": "t-ctl", "credential_hash": CRED, "hold": 160})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["reserved"], true);

    let event = json!({
        "trace_id": "t-ctl",
        "start_ts_ms": 1,
        "end_ts_ms": 2,
        "credential_hash": CRED,
        "edge_id": EDGE,
        "outcome": "established",
        "bytes_out": meow_billing::MIB as u64,
        "bytes_in": meow_billing::MIB as u64,
        "billable_bytes": 2 * meow_billing::MIB as u64,
    });
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/finalize",
        Some("ingest-secret"),
        Some(event.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["settled"], true);

    // Read back through the viewer RBAC surface: 1000 - 20 = 980, provider 14.
    let (status, body, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/accounts/{account}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["balance"], 980);
    assert_eq!(body["hold"], 0);
    let (status, body, _) = call(
        &router,
        "GET",
        &format!(
            "/api/v1/billing/accounts/{}",
            meow_billing::provider_account("owner-a")
        ),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["balance"], 14);

    // Replaying the same finalize over ingest is idempotent.
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/finalize",
        Some("ingest-secret"),
        Some(event),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["settled"], false);

    dispose(state, billing, router).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ingest_route_requires_configured_token_and_rejects_empty_secret() {
    let dir = tempfile::tempdir().unwrap();
    let kernel_state = KernelState {
        auth: Arc::new(Mutex::new(Vec::new())),
    };
    let addr = start_kernel(kernel_state).await;
    let cfg = config(dir.path(), addr, Some(enabled_billing(dir.path())));
    let (state, billing) = build_all(cfg).await;
    assert!(billing.ingest_router.is_none());
    let router = mount(&state, &billing);
    // Ingest is fail-closed: not mounted without `billing.ingest_token`
    // (an authenticated viewer falls through to 404; unauthenticated calls
    // are stopped by the control-plane auth gate with 401).
    for (token, expected) in [
        (Some("viewer-secret"), StatusCode::NOT_FOUND),
        (Some("ingest-secret"), StatusCode::UNAUTHORIZED),
    ] {
        assert_eq!(
            call(
                &router,
                "POST",
                "/api/v1/billing/ingest/reserve",
                token,
                Some(json!({"trace_id": "t-ctl", "credential_hash": CRED, "hold": 160})),
            )
            .await
            .0,
            expected
        );
    }
    dispose(state, billing, router).await;

    let dir2 = tempfile::tempdir().unwrap();
    let bad = BillingRuntimeConfig {
        enabled: true,
        wal_dir: Some(dir2.path().join("wal")),
        queue_capacity: Some(16),
        sweep_interval_secs: Some(1),
        reconcile_interval_secs: None,
        report_interval_secs: None,
        ingest_token: Some(file_secret(write_secret(dir2.path(), "empty.token", ""))),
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
        edge_owners: Vec::new(),
        grants: Vec::new(),
    };
    let err = bad.validate().unwrap_err();
    assert!(err.contains("billing.ingest_token"), "unexpected: {err}");
}
