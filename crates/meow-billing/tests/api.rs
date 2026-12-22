//! P1 billing API acceptance tests: RBAC, admin reversal audit, report-only
//! reconciliation, Prometheus exposition and read endpoints (spec §8/§10).

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use meow_billing::api::{
    billing_ingest_router, billing_router, AuditSnapshot, AuditSource, BillingApiState,
    BillingAudit, BillingAuditRecord, BillingAuth, BillingIngestAuth, BillingIngestState,
    BillingPrincipal, BillingRole, BillingRuntimeMetrics, StaticAuditSource,
};
use meow_billing::{consumer_account, AccountStatus, Ledger, MemoryLedger, MIB};
use serde_json::{json, Value};
use tower::ServiceExt;

const CRED: &str = "cred_12345678";
const EDGE: &str = "abababababababababababababababababababababababababababababababab";
const OWNER: &str = "owner-a";

struct TestAuth;

impl BillingAuth for TestAuth {
    fn authenticate(&self, token: &str) -> Option<BillingPrincipal> {
        let (id, role) = match token {
            "viewer-token" => ("viewer-1", BillingRole::Viewer),
            "operator-token" => ("operator-1", BillingRole::Operator),
            "admin-token" => ("admin-1", BillingRole::Admin),
            _ => return None,
        };
        Some(BillingPrincipal {
            id: id.into(),
            role,
        })
    }
}

#[derive(Default)]
struct TestAudit(Mutex<Vec<BillingAuditRecord>>);

impl BillingAudit for TestAudit {
    fn append(&self, record: BillingAuditRecord) {
        self.0.lock().unwrap().push(record);
    }
}

struct FailingAuditSource;

impl AuditSource for FailingAuditSource {
    fn snapshot(&self) -> Result<AuditSnapshot, String> {
        Err("kernel unreachable".into())
    }
}

struct Fixture {
    router: axum::Router,
    audit: Arc<TestAudit>,
    ledger: Arc<Ledger>,
}

fn fixture(source: Arc<dyn AuditSource>) -> Fixture {
    let ledger = Arc::new(Ledger::with_store(Box::new(MemoryLedger::default())).unwrap());
    ledger.link_edge(EDGE, OWNER);
    ledger
        .adjust(&consumer_account(CRED), 1000, "initial grant", 1)
        .unwrap();
    ledger.reserve_default("trace-settled", CRED, 10).unwrap();
    ledger
        .finalize(&meow_billing::BillingEvent {
            trace_id: "trace-settled".into(),
            start_ts_ms: 100,
            end_ts_ms: 200,
            credential_hash: CRED.into(),
            edge_id: EDGE.into(),
            outcome: "established".into(),
            bytes_out: 5 * MIB as u64,
            bytes_in: 5 * MIB as u64,
            billable_bytes: 10 * MIB as u64,
        })
        .unwrap()
        .expect("billable settlement");
    let audit = Arc::new(TestAudit::default());
    let state = BillingApiState {
        ledger: Arc::clone(&ledger),
        auth: Arc::new(TestAuth),
        audit: Arc::clone(&audit) as Arc<dyn BillingAudit>,
        audit_source: source,
    };
    Fixture {
        router: billing_router(state),
        audit,
        ledger,
    }
}

async fn call(
    router: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value, String) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let (content_type, payload) = match body {
        Some(v) => ("application/json", v.to_string()),
        None => ("application/json", String::new()),
    };
    let req = builder
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(payload))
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
async fn rbac_is_enforced_on_every_billing_route() {
    let f = fixture(Arc::new(StaticAuditSource::default()));
    // No / unknown token: 401.
    assert_eq!(
        call(
            &f.router,
            "GET",
            "/api/v1/billing/accounts/anything",
            None,
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &f.router,
            "GET",
            "/api/v1/billing/accounts/anything",
            Some("bogus"),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    // Viewer reads.
    let (status, body, _) = call(
        &f.router,
        "GET",
        &format!("/api/v1/billing/accounts/{}", consumer_account(CRED)),
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["balance"], 900);
    assert_eq!(body["hold"], 0);
    assert_eq!(body["owner_type"], "consumer");
    // Initial grant + reservation + capture + release on the consumer side.
    assert_eq!(body["recent_entries"].as_array().unwrap().len(), 4);
    // Viewer cannot reconcile or adjust; denials are audited.
    assert_eq!(
        call(
            &f.router,
            "GET",
            "/api/v1/billing/reconcile",
            Some("viewer-token"),
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &f.router,
            "POST",
            "/api/v1/billing/accounts/platform/adjust",
            Some("viewer-token"),
            Some(json!({"amount": 1, "reason": "test"})),
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    {
        let log = f.audit.0.lock().unwrap();
        assert!(log
            .iter()
            .any(|r| r.action == "billing.reconcile" && r.result == "forbidden"));
        assert!(log
            .iter()
            .any(|r| r.action == "billing.adjust" && r.result == "forbidden"));
    }
    // Operator can reconcile but not adjust.
    assert_eq!(
        call(
            &f.router,
            "GET",
            "/api/v1/billing/reconcile",
            Some("operator-token"),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &f.router,
            "POST",
            "/api/v1/billing/accounts/platform/adjust",
            Some("operator-token"),
            Some(json!({"amount": 1, "reason": "test"})),
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn admin_adjust_requires_reason_and_writes_append_only_audit() {
    let f = fixture(Arc::new(StaticAuditSource::default()));
    let path = format!("/api/v1/billing/accounts/{}/adjust", consumer_account(CRED));
    let (status, _, _) = call(
        &f.router,
        "POST",
        &path,
        Some("admin-token"),
        Some(json!({"amount": 50, "reason": "   "})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body, _) = call(
        &f.router,
        "POST",
        &path,
        Some("admin-token"),
        Some(json!({"amount": 50, "reason": "reconcile correction"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["balance"], 950);
    let (status, _, _) = call(
        &f.router,
        "POST",
        &path,
        Some("admin-token"),
        Some(json!({"amount": -100_000, "reason": "overdraft"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    {
        let log = f.audit.0.lock().unwrap();
        assert_eq!(log.len(), 3);
        assert_eq!(log[0].result, "invalid_request");
        assert_eq!(log[1].result, "ok");
        assert_eq!(log[1].actor, "admin-1");
        assert_eq!(log[1].diff.as_ref().unwrap()["amount"], 50);
        assert_eq!(log[2].result, "insufficient points");
    }
    // The reversal is visible as an immutable entry.
    let entries = f.ledger.entries(&consumer_account(CRED), None, None);
    assert!(entries
        .iter()
        .any(|e| e.kind == meow_billing::EntryKind::Reversal
            && e.reason.as_deref() == Some("reconcile correction")));
}

#[tokio::test]
async fn reconcile_reports_missing_extra_and_byte_mismatch_without_autofix() {
    let snapshot = AuditSnapshot {
        traces: vec![
            ("trace-settled".into(), 10 * MIB as u64),
            ("trace-settled".into(), 10 * MIB as u64), // duplicate is harmless
            ("trace-missing".into(), 4096),
            ("trace-settled-mismatch".into(), 999),
        ],
        metrics: BillingRuntimeMetrics::default(),
    };
    // Make the mismatching trace an actually settled event with different bytes.
    let f = fixture(Arc::new(StaticAuditSource(snapshot)));
    f.ledger
        .reserve_default("trace-settled-mismatch", CRED, 10)
        .unwrap();
    f.ledger
        .finalize(&meow_billing::BillingEvent {
            trace_id: "trace-settled-mismatch".into(),
            start_ts_ms: 1,
            end_ts_ms: 2,
            credential_hash: CRED.into(),
            edge_id: EDGE.into(),
            outcome: "established".into(),
            bytes_out: MIB as u64,
            bytes_in: MIB as u64,
            billable_bytes: 2 * MIB as u64,
        })
        .unwrap();
    let (status, body, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/reconcile",
        Some("operator-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["missing"], json!(["trace-missing"]));
    let mismatch = body["bytes_mismatch"].as_array().unwrap();
    assert_eq!(mismatch.len(), 1);
    assert_eq!(mismatch[0]["trace_id"], "trace-settled-mismatch");
    assert_eq!(mismatch[0]["audit_bytes"], 999);
    assert_eq!(mismatch[0]["ledger_bytes"], 2 * MIB as u64);
    // Report-only: no automatic top-up for the missing trace.
    assert!(f.ledger.event("trace-missing").is_none());
    // Audit source failure surfaces as 502 instead of a fabricated diff.
    let bad = fixture(Arc::new(FailingAuditSource));
    assert_eq!(
        call(
            &bad.router,
            "GET",
            "/api/v1/billing/reconcile",
            Some("operator-token"),
            None
        )
        .await
        .0,
        StatusCode::BAD_GATEWAY
    );
}

#[tokio::test]
async fn read_endpoints_and_prometheus_are_viewer_accessible() {
    let snapshot = AuditSnapshot {
        traces: Vec::new(),
        metrics: BillingRuntimeMetrics {
            dropped_events: 3,
            sink_errors: 2,
        },
    };
    let f = fixture(Arc::new(StaticAuditSource(snapshot)));
    let (status, body, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/events/trace-settled",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["entries"].as_array().unwrap().len(), 5);
    assert_eq!(
        call(
            &f.router,
            "GET",
            "/api/v1/billing/events/nope",
            Some("viewer-token"),
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let (status, body, _) = call(
        &f.router,
        "GET",
        &format!(
            "/api/v1/billing/accounts/{}/entries?limit=2",
            consumer_account(CRED)
        ),
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["total"], 4);
    assert_eq!(body["entries"].as_array().unwrap().len(), 2);
    let (status, _, text) = call(
        &f.router,
        "GET",
        "/api/v1/billing/metrics/prometheus",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(text.contains("meow_billing_total_debits 100"));
    assert!(text.contains("meow_billing_total_credits 70"));
    assert!(text.contains("meow_billing_platform_fees 30"));
    assert!(text.contains("meow_billing_dropped_events 3"));
    assert!(text.contains("meow_billing_sink_errors 2"));
    assert!(text.contains("rate_id=\"p1-flat\""));
}

struct TestIngestAuth;

impl BillingIngestAuth for TestIngestAuth {
    fn authenticate(&self, token: &str) -> bool {
        token == "ingest-token"
    }
}

#[tokio::test]
async fn ingest_requires_dedicated_token_and_is_idempotent() {
    let ledger = Arc::new(Ledger::with_store(Box::new(MemoryLedger::default())).unwrap());
    ledger.link_edge(EDGE, OWNER);
    ledger
        .adjust(&consumer_account(CRED), 1000, "initial grant", 1)
        .unwrap();
    let router = billing_ingest_router(BillingIngestState {
        ledger: Arc::clone(&ledger),
        auth: Arc::new(TestIngestAuth),
    });

    // RBAC tokens and missing tokens are rejected: ingest has its own credential.
    for token in [None, Some("viewer-token"), Some("wrong-token")] {
        let (status, body, _) = call(
            &router,
            "POST",
            "/api/v1/billing/ingest/reserve",
            token,
            Some(json!({"trace_id": "t-auth", "credential_hash": CRED, "hold": 160})),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "unauthorized");
    }

    // Plaintext credentials are never accepted as hashes (I7).
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/reserve",
        Some("ingest-token"),
        Some(json!({"trace_id": "t-bad", "credential_hash": "tenant-secret", "hold": 160})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_credential_hash");

    // reserve → finalize: a 2 MiB tunnel settles 20 debit = 14 credit + 6 fee.
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/reserve",
        Some("ingest-token"),
        Some(json!({"trace_id": "t-1", "credential_hash": CRED, "hold": 160})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["reserved"], true);
    assert_eq!(ledger.account(&consumer_account(CRED)).unwrap().1.hold, 160);

    let event = json!({
        "trace_id": "t-1",
        "start_ts_ms": 100,
        "end_ts_ms": 200,
        "credential_hash": CRED,
        "edge_id": EDGE,
        "outcome": "established",
        "bytes_out": MIB as u64,
        "bytes_in": MIB as u64,
        "billable_bytes": 2 * MIB as u64,
    });
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/finalize",
        Some("ingest-token"),
        Some(event.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["accepted"], true);
    assert_eq!(body["settled"], true);

    let (_, consumer) = ledger.account(&consumer_account(CRED)).unwrap();
    assert_eq!(
        (consumer.balance, consumer.hold, consumer.available),
        (980, 0, 980)
    );
    let (_, provider) = ledger
        .account(&meow_billing::provider_account(OWNER))
        .unwrap();
    assert_eq!(provider.balance, 14);
    let entries_before = ledger.entries(&consumer_account(CRED), None, None).len();

    // At-least-once retry is a no-op: 200, settled=false, no new entries.
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/finalize",
        Some("ingest-token"),
        Some(event),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["accepted"], true);
    assert_eq!(body["settled"], false);
    let (_, consumer) = ledger.account(&consumer_account(CRED)).unwrap();
    assert_eq!(consumer.balance, 980);
    assert_eq!(
        ledger.entries(&consumer_account(CRED), None, None).len(),
        entries_before
    );

    // release is idempotent as well.
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/release",
        Some("ingest-token"),
        Some(json!({"trace_id": "t-unknown"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["released"], false);
    let (status, _, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/reserve",
        Some("ingest-token"),
        Some(json!({"trace_id": "t-rel", "credential_hash": CRED, "hold": 50})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/release",
        Some("ingest-token"),
        Some(json!({"trace_id": "t-rel"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["released"], true);
    assert_eq!(ledger.account(&consumer_account(CRED)).unwrap().1.hold, 0);

    // Insufficient points and suspended accounts map to stable error codes.
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/reserve",
        Some("ingest-token"),
        Some(json!({"trace_id": "t-poor", "credential_hash": CRED, "hold": 5000})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "insufficient_points");

    ledger.set_account_status("consumer:cred_deadbeef", AccountStatus::Suspended);
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/reserve",
        Some("ingest-token"),
        Some(json!({"trace_id": "t-susp", "credential_hash": "cred_deadbeef", "hold": 10})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "account_suspended");
}
