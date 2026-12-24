//! P2-4 acceptance: admin rate-card CRUD with RBAC/audit/effective-time
//! locks, tier/region/quality pricing inputs, persisted rate table across a
//! controller restart and differentiated settlement through the real WAL
//! ledger.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use meow_billing::{consumer_account, BillingEvent, MIB};
use meow_control_plane::server::build_router;
use meow_control_plane::tls::TlsVersion;
use meow_controller::billing::BillingRuntime;
use meow_controller::config::{
    BillingGrantConfig, BillingRuntimeConfig, ControllerConfig, EdgeOwnerConfig,
    HttpsRuntimeConfig, SecretRef, TokenConfig,
};
use meow_controller::controller;
use serde_json::{json, Value};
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

fn write_secret(dir: &Path, name: &str, value: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("{value}\n")).unwrap();
    path
}

fn file_secret(path: std::path::PathBuf) -> SecretRef {
    SecretRef {
        env: None,
        file: Some(path),
    }
}

fn config(dir: &Path, edge_owners: Vec<EdgeOwnerConfig>) -> ControllerConfig {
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
        kernel_endpoints: Vec::new(),
        heartbeat_ttl_ms: None,
        drift_interval_secs: None,
        health_sweep_interval_secs: None,
        maintenance_window: None,
        billing: Some(BillingRuntimeConfig {
            enabled: true,
            wal_dir: Some(dir.join("wal")),
            queue_capacity: Some(64),
            sweep_interval_secs: Some(1),
            reconcile_interval_secs: None,
            report_interval_secs: None,
            ingest_token: None,
            ownership_file: None,
            risk: meow_billing::RiskPolicy::default(),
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
            edge_owners,
            grants: vec![BillingGrantConfig {
                account_id: consumer_account(CRED),
                amount: 1000,
            }],
        }),
    }
}

fn mount(state: &meow_control_plane::server::AppState, billing: &BillingRuntime) -> Router {
    build_router(state.clone()).merge(billing.router.clone())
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

fn downlink_event(trace_id: &str, start_ts_ms: u64) -> BillingEvent {
    BillingEvent {
        trace_id: trace_id.into(),
        start_ts_ms,
        end_ts_ms: start_ts_ms + 10,
        credential_hash: CRED.into(),
        edge_id: EDGE.into(),
        outcome: meow_common::BILLABLE_OUTCOME.into(),
        bytes_out: 4 * MIB as u64,
        bytes_in: 6 * MIB as u64,
        billable_bytes: 10 * MIB as u64,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rate_table_crud_is_persisted_and_prices_new_settlements() {
    let dir = tempfile::tempdir().unwrap();
    let seeded = vec![EdgeOwnerConfig {
        edge_id: EDGE.into(),
        owner_id: OWNER.into(),
    }];
    let cfg = config(dir.path(), seeded.clone());
    let (state, billing) = build_all(cfg).await;
    let router = mount(&state, &billing);

    // Baseline p1-flat card is visible to viewers.
    let (status, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/rates",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["current"]["version"], 1);
    assert_eq!(body["current"]["rate_id"], "p1-flat");
    assert_eq!(body["cards"].as_array().unwrap().len(), 1);

    let future = now_ms() + 3_600_000;
    let future_card = json!({
        "rate_id": "p2-scheduled",
        "effective_from_ts_ms": future,
        "consumer_points_per_mib": 20,
        "provider_points_per_mib": 15,
        "billable_basis": "downlink",
        "consumer_tiers": {"vip": 20000},
        "region_modifiers": {"jp": 15000},
    });
    for token in ["viewer-secret", "operator-secret"] {
        let (status, _, _) = call(
            &router,
            "POST",
            "/api/v1/billing/rates",
            Some(token),
            Some(future_card.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "token {token}");
    }
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/rates",
        Some("admin-secret"),
        Some(future_card.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["card"]["version"], 2);
    assert_eq!(body["card"]["created_by"], "admin");

    // Scheduled cards can be updated and deleted; a taken downlink basis and
    // coefficients round-trip through the API.
    let mut edited = future_card.clone();
    edited["rate_id"] = json!("p2-scheduled-v2");
    edited["consumer_points_per_mib"] = json!(21);
    edited["effective_from_ts_ms"] = json!(future + 1_000);
    let (status, body, _) = call(
        &router,
        "PUT",
        "/api/v1/billing/rates/2",
        Some("admin-secret"),
        Some(edited),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["card"]["consumer_points_per_mib"], 21);
    assert_eq!(body["card"]["billable_basis"], "downlink");
    let (status, body, _) = call(
        &router,
        "DELETE",
        "/api/v1/billing/rates/2",
        Some("admin-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["deleted"], 2);

    // Pricing inputs: tiers/regions admin, quality operator.
    let (status, _, _) = call(
        &router,
        "PUT",
        &format!("/api/v1/billing/pricing/tiers/{CRED}"),
        Some("viewer-secret"),
        Some(json!({"tier": "vip"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = call(
        &router,
        "PUT",
        &format!("/api/v1/billing/pricing/tiers/{CRED}"),
        Some("admin-secret"),
        Some(json!({"tier": "vip"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(
        &router,
        "PUT",
        &format!("/api/v1/billing/pricing/regions/{EDGE}"),
        Some("admin-secret"),
        Some(json!({"region": "jp"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(
        &router,
        "PUT",
        &format!("/api/v1/billing/pricing/quality/{EDGE}"),
        Some("operator-secret"),
        Some(json!({"quality": {
            "success_bps": 10_000,
            "latency_ms": 100,
            "relay_ratio_bps": 0,
            "disconnect_bps": 0,
        }})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Create an immediately effective card (v3) with downlink basis.
    let effective = now_ms();
    let live_card = json!({
        "rate_id": "p2-live",
        "effective_from_ts_ms": effective,
        "consumer_points_per_mib": 20,
        "provider_points_per_mib": 15,
        "billable_basis": "downlink",
        "consumer_tiers": {"vip": 20000},
        "region_modifiers": {"jp": 15000},
    });
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/rates",
        Some("admin-secret"),
        Some(live_card.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["card"]["version"], 3);
    // Effective cards are immutable.
    for (method, payload) in [("PUT", Some(live_card)), ("DELETE", None)] {
        let (status, body, _) = call(
            &router,
            method,
            "/api/v1/billing/rates/3",
            Some("admin-secret"),
            payload,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["error"], "rate_card_locked");
    }

    // First settlement under v3: 6 MiB downlink x 20 ppm x 1.5 tier = 240
    // debit; 6 MiB x 15 ppm = 90 x 1.5 region = 135 credit; fee 105.
    let start = effective + 10_000;
    billing.ledger.reserve("t-p1", CRED, 100, start).unwrap();
    let first = billing
        .ledger
        .finalize(&downlink_event("t-p1", start))
        .unwrap()
        .expect("billable");
    assert_eq!(first.rate_version, 3);
    assert_eq!(first.rate_id, "p2-live");
    assert_eq!(first.rated_bytes, 6 * MIB as u64);
    assert_eq!(first.consumer_coeff_bps, 20_000);
    assert_eq!(first.provider_coeff_bps, 15_000);
    assert_eq!((first.debit, first.credit, first.fee), (240, 135, 105));
    assert_eq!(first.debit, first.credit + first.fee);

    // Audit trail records every pricing mutation and denial.
    let (status, body, _) = call(&router, "GET", "/api/v1/audit", Some("admin-secret"), None).await;
    assert_eq!(status, StatusCode::OK);
    let events = body["events"].as_array().unwrap();
    for action in [
        "billing.rate.create",
        "billing.rate.update",
        "billing.rate.delete",
        "billing.pricing.tier.set",
        "billing.pricing.region.set",
        "billing.pricing.quality.set",
    ] {
        assert!(
            events
                .iter()
                .any(|e| e["action"] == action && e["result"] == "ok"),
            "missing audit for {action}"
        );
    }
    assert!(events
        .iter()
        .any(|e| e["action"] == "billing.rate.create" && e["result"] == "forbidden"));
    assert!(events
        .iter()
        .any(|e| e["action"] == "billing.pricing.quality.set" && e["actor"] == "operator"));
    assert!(events
        .iter()
        .any(|e| e["action"] == "billing.rate.delete" && e["result"] == "rate_card_locked"));

    dispose(state, billing, router).await;

    // Restart: rate versions, inputs and 0600 permissions survive; new
    // settlements keep using v3.
    let cfg2 = config(dir.path(), seeded);
    let (state, billing) = build_all(cfg2).await;
    let router = mount(&state, &billing);
    let (status, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/rates",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["current"]["version"], 3);
    assert_eq!(body["current"]["rate_id"], "p2-live");
    assert_eq!(body["current"]["billable_basis"], "downlink");
    assert_eq!(body["cards"].as_array().unwrap().len(), 2);
    assert_eq!(body["consumer_tiers"][CRED], "vip");
    assert_eq!(body["edge_regions"][EDGE], "jp");
    assert_eq!(body["quality"][EDGE]["success_bps"], 10_000);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(dir.path().join("wal/rates.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Replayed earlier entries are unchanged and new settlements still price
    // with the persisted v3 card and inputs.
    let (status, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/events/t-p1",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let entries = body["entries"].as_array().unwrap();
    let capture = entries
        .iter()
        .find(|e| e["kind"] == "capture")
        .expect("capture entry");
    assert_eq!(capture["amount"], -240);
    assert_eq!(capture["rate_version"], 3);
    assert_eq!(capture["rated_bytes"], 6 * MIB as u64);

    let start2 = effective + 100_000;
    billing.ledger.reserve("t-p2", CRED, 100, start2).unwrap();
    let second = billing
        .ledger
        .finalize(&downlink_event("t-p2", start2))
        .unwrap()
        .expect("billable");
    assert_eq!(second.rate_version, 3);
    assert_eq!((second.debit, second.credit, second.fee), (240, 135, 105));
    dispose(state, billing, router).await;
}
