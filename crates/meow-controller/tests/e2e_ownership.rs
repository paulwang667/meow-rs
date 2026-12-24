//! P2-2 acceptance: authoritative edge ownership lives in the controller
//! registry, survives restarts, attributes provider credit at event time and
//! drives both the audited API and the gateway authorization feed.

use std::path::Path;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use meow_billing::{consumer_account, provider_account, BillingEvent, RiskPolicy, MIB};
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

fn config(
    dir: &Path,
    edge_owners: Vec<EdgeOwnerConfig>,
    ingest_token: Option<SecretRef>,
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
            ingest_token,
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
            edge_owners,
            grants: vec![BillingGrantConfig {
                account_id: consumer_account(CRED),
                amount: 1000,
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

fn billable_event(trace_id: &str, start_ts_ms: u64, end_ts_ms: u64) -> BillingEvent {
    BillingEvent {
        trace_id: trace_id.into(),
        start_ts_ms,
        end_ts_ms,
        credential_hash: CRED.into(),
        edge_id: EDGE.into(),
        outcome: meow_common::BILLABLE_OUTCOME.into(),
        bytes_out: MIB as u64 / 2,
        bytes_in: MIB as u64 / 2,
        billable_bytes: MIB as u64,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ownership_is_authoritative_audited_and_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let ingest_secret = write_secret(dir.path(), "ingest.token", "ingest-secret");
    let seeded = vec![EdgeOwnerConfig {
        edge_id: EDGE.into(),
        owner_id: "owner-a".into(),
    }];
    let cfg = config(
        dir.path(),
        seeded.clone(),
        Some(file_secret(ingest_secret.clone())),
    );
    let (state, billing) = build_all(cfg).await;
    let router = mount(&state, &billing);

    // Static edge_owners is seeded once into the registry with a versioned
    // agreement and an explicit config actor.
    let (status, body, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/edges/{EDGE}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["edge"]["owner_id"], "owner-a");
    assert_eq!(body["edge"]["agreement_version"], "residential-edge-v1");
    assert_eq!(body["edge"]["accepted_by"], "config:billing.edge_owners");
    assert_eq!(body["edge"]["active"], true);

    // An event that started before any change is credited to owner-a.
    billing
        .ledger
        .reserve_default("t-before", CRED, 100)
        .unwrap();
    let settlement = billing
        .ledger
        .finalize(&billable_event("t-before", 0, 100))
        .unwrap()
        .expect("billable");
    assert_eq!(settlement.provider_account, provider_account("owner-a"));

    // Operator reassigns the edge; the change is audited with actor/time and
    // immediately reflected in the dispatchable ingest feed.
    let (status, body, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/edges/{EDGE}/owner"),
        Some("operator-secret"),
        Some(json!({
            "owner_id": "owner-b",
            "agreement_version": "residential-edge-v1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["edge"]["owner_id"], "owner-b");
    let change_ts = body["edge"]["accepted_ts_ms"].as_u64().unwrap();
    let (status, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/ingest/edges/authorized",
        Some("ingest-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["edges"].as_array().unwrap().len(), 1);
    assert_eq!(body["edges"][0]["owner_id"], "owner-b");

    // New events (started after the change) credit owner-b; owner-a's earlier
    // settled entry is untouched.
    billing
        .ledger
        .reserve_default("t-after", CRED, 1_000)
        .unwrap();
    let settlement = billing
        .ledger
        .finalize(&billable_event("t-after", change_ts + 1, change_ts + 2))
        .unwrap()
        .expect("billable");
    assert_eq!(settlement.provider_account, provider_account("owner-b"));
    assert_eq!(
        billing
            .ledger
            .account(&provider_account("owner-a"))
            .unwrap()
            .1
            .balance,
        7
    );
    assert_eq!(
        billing
            .ledger
            .account(&provider_account("owner-b"))
            .unwrap()
            .1
            .balance,
        7
    );

    // Admin revokes the agreement with a reason; the edge disappears from
    // the ingest authorization feed immediately.
    let (status, body, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/edges/{EDGE}/revoke"),
        Some("admin-secret"),
        Some(json!({"reason": "owner withdrew consent"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["edge"]["active"], false);
    assert_eq!(body["edge"]["revoked_by"], "admin");
    let revoke_ts = body["edge"]["revoked_ts_ms"].as_u64().unwrap();
    let (status, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/ingest/edges/authorized",
        Some("ingest-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["edges"].as_array().unwrap().is_empty());

    // Audit trail carries actor, timestamps and reasons for both mutations.
    let (status, body, _) = call(&router, "GET", "/api/v1/audit", Some("admin-secret"), None).await;
    assert_eq!(status, StatusCode::OK);
    let events = body["events"].as_array().unwrap();
    assert!(events
        .iter()
        .any(|e| e["action"] == "billing.edge.owner.bind"
            && e["actor"] == "operator"
            && e["target"] == EDGE));
    assert!(events
        .iter()
        .any(|e| e["action"] == "billing.edge.owner.revoke"
            && e["actor"] == "admin"
            && e["target"] == EDGE));

    // Corrupt/missing config seed cannot resurrect a revoked persisted edge:
    // restart with no `edge_owners` at all.
    dispose(state, billing, router).await;
    let cfg2 = config(dir.path(), Vec::new(), Some(file_secret(ingest_secret)));
    let (state, billing) = build_all(cfg2).await;
    let router = mount(&state, &billing);
    let (status, body, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/edges/{EDGE}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["edge"]["owner_id"], "owner-b");
    assert_eq!(body["edge"]["active"], false);
    let history = body["history"].as_array().unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(history[0]["action"], "bind");
    assert_eq!(history[1]["action"], "change");
    assert_eq!(history[1]["actor"], "operator");
    assert_eq!(history[1]["previous_owner_id"], "owner-a");
    assert_eq!(history[2]["action"], "revoke");
    assert_eq!(history[2]["reason"], "owner withdrew consent");
    // WAL-backed balances survived the restart.
    assert_eq!(
        billing
            .ledger
            .account(&provider_account("owner-a"))
            .unwrap()
            .1
            .balance,
        7
    );
    assert_eq!(
        billing
            .ledger
            .account(&provider_account("owner-b"))
            .unwrap()
            .1
            .balance,
        7
    );

    // Ownership file is private (0600) on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(dir.path().join("wal/ownership.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Revoked edges no longer earn provider points even if a stale gateway
    // still settles an event started after revocation.
    billing
        .ledger
        .reserve_default("t-late", CRED, 20_000)
        .unwrap();
    assert!(billing
        .ledger
        .finalize(&billable_event("t-late", revoke_ts + 1, revoke_ts + 2))
        .unwrap()
        .is_none());
    assert_eq!(
        billing
            .ledger
            .account(&provider_account("owner-b"))
            .unwrap()
            .1
            .balance,
        7
    );

    dispose(state, billing, router).await;
}
