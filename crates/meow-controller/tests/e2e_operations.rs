//! P2-6 acceptance: periodic reconciliation raises alerts and audit records for
//! audit-vs-ledger drift, daily reports recompute deterministically from the
//! ledger, maturity and ingest metrics are scrapeable, and the daily report
//! task records one audit entry per UTC day.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use http_body_util::BodyExt;
use meow_billing::{
    consumer_account, provider_account, utc_date, utc_day, BillingEvent, RiskPolicy, MIB,
};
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
const OWNER: &str = "owner-a";

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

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

async fn audit_handler() -> Json<Value> {
    Json(json!({
        "enabled": true,
        "events": [
            {"trace_id": "t-missing", "outcome": "established", "bytes_out": 3000, "bytes_in": 2000}
        ]
    }))
}

async fn alerts_handler() -> Json<Value> {
    Json(json!({"enabled": true, "alerts": []}))
}

async fn start_kernel() -> SocketAddr {
    let router = Router::new()
        .route("/api/iroh/audit", get(audit_handler))
        .route("/api/iroh/alerts", get(alerts_handler));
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
    let ingest = file_secret(write_secret(dir, "ingest.token", "ingest-secret"));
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
            sweep_interval_secs: Some(1),
            reconcile_interval_secs: Some(1),
            report_interval_secs: Some(1),
            ingest_token: Some(ingest),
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
                owner_id: OWNER.into(),
            }],
            grants: vec![BillingGrantConfig {
                account_id: consumer_account(CRED),
                amount: 100_000,
            }],
        }),
    }
}

fn mount(state: &meow_control_plane::server::AppState, billing: &BillingRuntime) -> Router {
    let mut router = build_router(state.clone()).merge(billing.router.clone());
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

async fn dispose(
    state: meow_control_plane::server::AppState,
    billing: BillingRuntime,
    router: Router,
) {
    tokio::task::spawn_blocking(move || drop((state, billing, router)))
        .await
        .unwrap();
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

async fn wait_for<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        if check().await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn periodic_reconcile_reports_and_operations_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = start_kernel().await;
    let cfg = config(dir.path(), kernel);
    let (state, billing) = build_all(cfg).await;
    let router = mount(&state, &billing);
    let (stop_tx, stop_rx) = watch::channel(false);
    attach(&billing, stop_rx);

    let yesterday = utc_date(utc_day(now_ms()).saturating_sub(1));
    wait_for(
        "reconcile alert, drift audit and daily report audit",
        || async {
            let (status, alerts, _) = call(
                &router,
                "GET",
                "/api/v1/alerts",
                Some("viewer-secret"),
                None,
            )
            .await;
            if status != StatusCode::OK {
                return false;
            }
            let has_alert = alerts["alerts"].as_array().is_some_and(|list| {
                list.iter().any(|a| {
                    a["kind"] == "billing_reconcile_drift"
                        && a["severity"] == "warning"
                        && a["missing"].as_u64() == Some(1)
                })
            });
            if !has_alert {
                return false;
            }
            let (status, audit, _) =
                call(&router, "GET", "/api/v1/audit", Some("admin-secret"), None).await;
            if status != StatusCode::OK {
                return false;
            }
            let events = audit["events"].as_array().unwrap();
            let has_drift_audit = events.iter().any(|e| {
                e["action"] == "billing.reconcile"
                    && e["actor"] == "billing-reconciler"
                    && e["result"] == "drift"
                    && e["diff"]["missing"] == 1
            });
            let has_report_audit = events.iter().any(|e| {
                e["action"] == "billing.report.daily"
                    && e["actor"] == "billing-reporter"
                    && e["target"] == yesterday.as_str()
                    && e["result"] == "ok"
            });
            has_drift_audit && has_report_audit
        },
    )
    .await;

    // Settle one event directly through the ledger and query its daily report.
    let ts = now_ms();
    billing.ledger.reserve("t-ops", CRED, 160, ts).unwrap();
    let event = BillingEvent {
        trace_id: "t-ops".into(),
        start_ts_ms: ts,
        end_ts_ms: ts + 10,
        credential_hash: CRED.into(),
        edge_id: EDGE.into(),
        outcome: meow_common::BILLABLE_OUTCOME.into(),
        bytes_out: MIB as u64,
        bytes_in: MIB as u64,
        billable_bytes: 2 * MIB as u64,
    };
    let settlement = billing
        .ledger
        .finalize(&event)
        .unwrap()
        .expect("billable settlement");
    assert_eq!(
        (settlement.debit, settlement.credit, settlement.fee),
        (20, 14, 6)
    );
    let day = utc_day(ts + 10);
    let date = utc_date(day);

    let (status, report, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/reports/daily?day={date}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(report["date"], date.as_str());
    assert_eq!(report["settled_events"], 1);
    assert_eq!(report["total_debits"], 20);
    assert_eq!(report["total_credits"], 14);
    assert_eq!(report["platform_fees"], 6);
    assert_eq!(report["balanced"], true);
    assert_eq!(
        report["top_providers"][0]["account_id"],
        provider_account(OWNER)
    );
    assert_eq!(report["top_providers"][0]["points"], 14);
    assert_eq!(
        report["top_consumers"][0]["account_id"],
        consumer_account(CRED)
    );
    assert_eq!(report["top_consumers"][0]["points"], 20);

    // The endpoint recomputes the identical report from ledger entries.
    let (_, again, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/reports/daily?day={date}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(report, again);
    assert_eq!(
        report,
        serde_json::to_value(billing.ledger.daily_report(day)).unwrap()
    );
    let (status, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/reports/daily?day=2026-02-30",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_report_date");

    // Pending -> mature lifecycle and ingest failure counters are scrapeable.
    let (_, _, text) = call(
        &router,
        "GET",
        "/api/v1/billing/metrics/prometheus",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert!(text.contains("meow_billing_pending_points 14"));
    assert!(text.contains("meow_billing_pending_lots 1"));
    assert!(text.contains("meow_billing_matured_points 0"));
    assert!(text.contains("meow_billing_matured_lots 0"));
    assert!(text.contains("meow_billing_risk_rejections 0"));

    let matured = billing
        .ledger
        .mature_pending(ts + 10 + 86_400_000 + 1)
        .unwrap();
    assert_eq!((matured.lots, matured.points), (1, 14));

    // Unauthorized ingest increments auth-failure/failure gauges; a valid
    // ingest call increments the request gauge.
    let (status, _, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/reserve",
        Some("wrong-secret"),
        Some(json!({"trace_id": "t-ingest", "credential_hash": CRED, "hold": 160})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/reserve",
        Some("ingest-secret"),
        Some(json!({"trace_id": "t-ingest", "credential_hash": CRED, "hold": 160})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, _, text) = call(
        &router,
        "GET",
        "/api/v1/billing/metrics/prometheus",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert!(text.contains("meow_billing_pending_points 0"));
    assert!(text.contains("meow_billing_pending_lots 0"));
    assert!(text.contains("meow_billing_matured_points 14"));
    assert!(text.contains("meow_billing_matured_lots 1"));
    assert!(text.contains("meow_billing_ingest_requests 2"));
    assert!(text.contains("meow_billing_ingest_failures 1"));
    assert!(text.contains("meow_billing_ingest_auth_failures 1"));
    // The daily report for the settlement day is unaffected by later activity.
    let (_, after, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/reports/daily?day={date}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(report, after);

    let _ = stop_tx.send(true);
    meow_iroh::set_billing_sink(None);
    dispose(state, billing, router).await;
}

#[test]
fn zero_operation_intervals_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let mut cfg = config(dir.path(), addr);
    cfg.billing.as_mut().unwrap().reconcile_interval_secs = Some(0);
    let err = cfg.validate().unwrap_err();
    assert!(
        err.contains("billing.reconcile_interval_secs"),
        "unexpected: {err}"
    );
    cfg.billing.as_mut().unwrap().reconcile_interval_secs = Some(1);
    cfg.billing.as_mut().unwrap().report_interval_secs = Some(0);
    let err = cfg.validate().unwrap_err();
    assert!(
        err.contains("billing.report_interval_secs"),
        "unexpected: {err}"
    );
}
