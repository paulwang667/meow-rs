//! P2-3 acceptance: identity graph API/audit/persistence, same-subject block,
//! concurrent-limit 429 over ingest and pending-to-mature provider credit
//! through the real controller assembly.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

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

fn risk_policy() -> RiskPolicy {
    RiskPolicy {
        max_concurrent_tunnels: 1,
        trust_freeze_ms: 1_000,
        ..RiskPolicy::default()
    }
}

fn config(
    dir: &Path,
    edge_owners: Vec<EdgeOwnerConfig>,
    ingest_token: Option<SecretRef>,
    risk: RiskPolicy,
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
            risk,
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
async fn identity_graph_blocks_same_subject_audits_persists_and_matures_credit() {
    let dir = tempfile::tempdir().unwrap();
    let ingest_secret = write_secret(dir.path(), "ingest.token", "ingest-secret");
    let seeded = vec![EdgeOwnerConfig {
        edge_id: EDGE.into(),
        owner_id: OWNER.into(),
    }];
    let cfg = config(
        dir.path(),
        seeded.clone(),
        Some(file_secret(ingest_secret.clone())),
        risk_policy(),
    );
    let (state, billing) = build_all(cfg).await;
    let router = mount(&state, &billing);

    // Effective risk policy is exposed (viewer).
    let (status, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/risk/policy",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["policy"]["max_concurrent_tunnels"], 1);
    assert_eq!(body["policy"]["trust_freeze_ms"], 1_000);

    // Viewer cannot link; operator links owner + credential to one subject.
    let link = |subject: &str, kind: &str, value: &str| json!({"subject_id": subject, "kind": kind, "value": value});
    assert_eq!(
        call(
            &router,
            "POST",
            "/api/v1/billing/risk/identities",
            Some("viewer-secret"),
            Some(link("subject-a", "owner", OWNER)),
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    for (kind, value) in [("owner", OWNER), ("credential", CRED)] {
        let (status, body, _) = call(
            &router,
            "POST",
            "/api/v1/billing/risk/identities",
            Some("operator-secret"),
            Some(link("subject-a", kind, value)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "link {kind}: {body}");
        assert_eq!(body["link"]["subject_id"], "subject-a");
    }
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/risk/identities",
        Some("operator-secret"),
        Some(link("subject-b", "credential", CRED)),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "identity_conflict");

    // Same-subject settlement is released without provider points.
    let now = now_ms();
    billing.ledger.reserve("t-same", CRED, 100, now).unwrap();
    assert!(billing
        .ledger
        .finalize(&billable_event("t-same", now, now + 10))
        .unwrap()
        .is_none());
    assert!(billing.ledger.account(&provider_account(OWNER)).is_none());
    assert_eq!(
        billing
            .ledger
            .account(&consumer_account(CRED))
            .unwrap()
            .1
            .available,
        1000
    );
    assert_eq!(billing.ledger.counters().risk_rejected, 1);
    let (_, _, metrics) = call(
        &router,
        "GET",
        "/api/v1/billing/metrics/prometheus",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert!(metrics.contains("meow_billing_risk_rejections 1"));

    // Concurrent tunnel limit is enforced through the ingest API (429).
    let reserve_path = "/api/v1/billing/ingest/reserve";
    let (status, _, _) = call(
        &router,
        "POST",
        reserve_path,
        Some("ingest-secret"),
        Some(json!({"trace_id": "t-ing-1", "credential_hash": CRED, "hold": 160})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body, _) = call(
        &router,
        "POST",
        reserve_path,
        Some("ingest-secret"),
        Some(json!({"trace_id": "t-ing-2", "credential_hash": CRED, "hold": 160})),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], "risk_rejected");
    let (status, _, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/release",
        Some("ingest-secret"),
        Some(json!({"trace_id": "t-ing-1"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Audit trail records the identity mutations with actors and results.
    let (status, body, _) = call(&router, "GET", "/api/v1/audit", Some("admin-secret"), None).await;
    assert_eq!(status, StatusCode::OK);
    let events = body["events"].as_array().unwrap();
    assert!(events
        .iter()
        .any(|e| e["action"] == "billing.risk.identity.link"
            && e["actor"] == "operator"
            && e["result"] == "ok"));
    assert!(events
        .iter()
        .any(|e| e["action"] == "billing.risk.identity.link"
            && e["actor"] == "operator"
            && e["result"] == "identity_conflict"));

    // Identity graph survives restart (no static config needed to seed it).
    dispose(state, billing, router).await;
    let cfg2 = config(
        dir.path(),
        Vec::new(),
        Some(file_secret(ingest_secret)),
        risk_policy(),
    );
    let (state, billing) = build_all(cfg2).await;
    let router = mount(&state, &billing);
    let (status, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/risk/identities",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let links = body["links"].as_array().unwrap();
    assert_eq!(links.len(), 2);
    assert!(links
        .iter()
        .any(|l| l["kind"] == "credential" && l["value"] == CRED));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(dir.path().join("wal/identities.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Admin unlinks the credential; next settlement credits the provider,
    // initially pending under the trust freeze, then mature.
    let (status, _, _) = call(
        &router,
        "POST",
        "/api/v1/billing/risk/identities/unlink",
        Some("admin-secret"),
        Some(link("subject-a", "credential", CRED)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body, _) = call(&router, "GET", "/api/v1/audit", Some("admin-secret"), None).await;
    assert!(body["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["action"] == "billing.risk.identity.unlink" && e["actor"] == "admin"));

    let now = now_ms();
    billing.ledger.reserve("t-ok", CRED, 100, now).unwrap();
    let settlement = billing
        .ledger
        .finalize(&billable_event("t-ok", now, now + 10))
        .unwrap()
        .expect("unlinked credential settles");
    assert_eq!(settlement.provider_account, provider_account(OWNER));
    let (_, pending) = billing.ledger.account(&provider_account(OWNER)).unwrap();
    assert_eq!(
        (pending.balance, pending.pending, pending.available),
        (7, 7, 0)
    );
    billing.ledger.mature_pending(now + 2_000).unwrap();
    let (_, mature) = billing.ledger.account(&provider_account(OWNER)).unwrap();
    assert_eq!(
        (mature.balance, mature.pending, mature.available),
        (7, 0, 7)
    );

    dispose(state, billing, router).await;
}
