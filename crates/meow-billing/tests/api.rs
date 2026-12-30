//! P1 billing API acceptance tests: RBAC, admin reversal audit, report-only
//! reconciliation, Prometheus exposition and read endpoints (spec §8/§10).

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use meow_billing::api::{
    billing_ingest_router, billing_join_router, billing_router, AuditSnapshot, AuditSource,
    BillingApiState, BillingAudit, BillingAuditRecord, BillingAuth, BillingEdgeAuthenticity,
    BillingEdgeOwnership, BillingIngestAuth, BillingIngestState, BillingPricingControl,
    BillingPrincipal, BillingRiskControl, BillingRole, BillingRuntimeMetrics, EdgeOwnerError,
    EdgeOwnershipChange, EdgeOwnershipView, PricingControlError, RiskControlError,
    StaticAuditSource, DEFAULT_TRANSFER_POLICY,
};
use meow_billing::{
    consumer_account, provider_account, AccountStatus, AuthenticityPolicy, EdgeAuthenticityStore,
    IdentityError, IdentityGraph, IdentityLink, InviteStore, Ledger, MemoryAccountStore,
    MemoryInviteStore, MemoryLedger, NetworkDirectory, NetworkEntry, NetworkKind, NewRateCard,
    PricingSnapshot, ProviderQuality, RateCard, RateTable, RiskPolicy, MAX_CONSUMER_CREDENTIALS,
    MIB,
};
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

#[derive(Default)]
struct TestOwnership {
    edges: Mutex<Vec<EdgeOwnershipView>>,
    history: Mutex<Vec<EdgeOwnershipChange>>,
}

impl TestOwnership {
    fn bind_internal(
        &self,
        edge_id: &str,
        owner_id: &str,
        agreement_version: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<EdgeOwnershipView, EdgeOwnerError> {
        if edge_id.len() != 64 || !edge_id.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(EdgeOwnerError::Invalid(
                "edge_id must be 64 lowercase hex characters",
            ));
        }
        if owner_id.is_empty() || owner_id.chars().any(char::is_whitespace) {
            return Err(EdgeOwnerError::Invalid(
                "owner_id must be 1..=128 characters without whitespace",
            ));
        }
        if agreement_version != "residential-edge-v1" {
            return Err(EdgeOwnerError::Invalid("unsupported agreement_version"));
        }
        let mut edges = self.edges.lock().unwrap();
        if let Some(existing) = edges.iter().find(|e| e.edge_id == edge_id) {
            if existing.active
                && existing.owner_id == owner_id
                && existing.agreement_version == agreement_version
            {
                return Ok(existing.clone());
            }
        }
        let view = EdgeOwnershipView {
            edge_id: edge_id.into(),
            owner_id: owner_id.into(),
            agreement_version: agreement_version.into(),
            accepted_ts_ms: ts_ms,
            accepted_by: actor.into(),
            active: true,
            revoked_ts_ms: None,
            revoked_by: None,
            revoke_reason: None,
        };
        edges.retain(|e| e.edge_id != edge_id);
        edges.push(view.clone());
        let mut history = self.history.lock().unwrap();
        let seq = history.len() as u64;
        history.push(EdgeOwnershipChange {
            seq,
            ts_ms,
            actor: actor.into(),
            edge_id: edge_id.into(),
            action: "bind".into(),
            owner_id: owner_id.into(),
            previous_owner_id: None,
            agreement_version: Some(agreement_version.into()),
            reason: None,
        });
        Ok(view)
    }
}

impl BillingEdgeOwnership for TestOwnership {
    fn bind(
        &self,
        edge_id: &str,
        owner_id: &str,
        agreement_version: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<EdgeOwnershipView, EdgeOwnerError> {
        self.bind_internal(edge_id, owner_id, agreement_version, actor, ts_ms)
    }

    fn revoke(
        &self,
        edge_id: &str,
        actor: &str,
        reason: &str,
        ts_ms: u64,
    ) -> Result<EdgeOwnershipView, EdgeOwnerError> {
        if reason.trim().is_empty() {
            return Err(EdgeOwnerError::Invalid(
                "reason must be 1..=512 printable characters",
            ));
        }
        let mut edges = self.edges.lock().unwrap();
        let Some(idx) = edges.iter().position(|e| e.edge_id == edge_id) else {
            return Err(EdgeOwnerError::NotFound);
        };
        if !edges[idx].active {
            return Ok(edges[idx].clone());
        }
        edges[idx].active = false;
        edges[idx].revoked_ts_ms = Some(ts_ms);
        edges[idx].revoked_by = Some(actor.into());
        edges[idx].revoke_reason = Some(reason.into());
        let view = edges[idx].clone();
        drop(edges);
        let mut history = self.history.lock().unwrap();
        let seq = history.len() as u64;
        history.push(EdgeOwnershipChange {
            seq,
            ts_ms,
            actor: actor.into(),
            edge_id: edge_id.into(),
            action: "revoke".into(),
            owner_id: view.owner_id.clone(),
            previous_owner_id: None,
            agreement_version: Some(view.agreement_version.clone()),
            reason: Some(reason.into()),
        });
        Ok(view)
    }

    fn get(&self, edge_id: &str) -> Option<EdgeOwnershipView> {
        self.edges
            .lock()
            .unwrap()
            .iter()
            .find(|e| e.edge_id == edge_id)
            .cloned()
    }

    fn list(&self) -> Vec<EdgeOwnershipView> {
        self.edges.lock().unwrap().clone()
    }

    fn history(&self, edge_id: &str) -> Vec<EdgeOwnershipChange> {
        self.history
            .lock()
            .unwrap()
            .iter()
            .filter(|h| h.edge_id == edge_id)
            .cloned()
            .collect()
    }

    fn authorized(&self) -> Vec<EdgeOwnershipView> {
        self.edges
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.active)
            .cloned()
            .collect()
    }
}

#[derive(Default)]
struct TestRiskControl {
    graph: IdentityGraph,
}

fn risk_error(err: &IdentityError) -> RiskControlError {
    match err {
        IdentityError::Invalid(msg) => RiskControlError::Invalid(msg),
        IdentityError::Conflict => RiskControlError::Conflict,
        IdentityError::NotFound => RiskControlError::NotFound,
    }
}

impl BillingRiskControl for TestRiskControl {
    fn link(
        &self,
        subject_id: &str,
        kind: &str,
        value: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<IdentityLink, RiskControlError> {
        self.graph
            .link(subject_id, kind, value, actor, ts_ms)
            .map_err(|e| risk_error(&e))
    }

    fn unlink(
        &self,
        subject_id: &str,
        kind: &str,
        value: &str,
    ) -> Result<IdentityLink, RiskControlError> {
        self.graph
            .unlink(subject_id, kind, value)
            .map_err(|e| risk_error(&e))
    }

    fn list(&self) -> Vec<IdentityLink> {
        self.graph.list()
    }
}

struct TestPricingControl {
    rates: Arc<RateTable>,
}

impl TestPricingControl {
    fn new(rates: Arc<RateTable>) -> Self {
        Self { rates }
    }
}

impl BillingPricingControl for TestPricingControl {
    fn snapshot(&self) -> PricingSnapshot {
        self.rates.snapshot()
    }

    fn get(&self, version: u32) -> Option<RateCard> {
        self.rates.card(version)
    }

    fn create(
        &self,
        request: &NewRateCard,
        actor: &str,
        ts_ms: u64,
    ) -> Result<RateCard, PricingControlError> {
        self.rates
            .create(request, actor, ts_ms)
            .map_err(PricingControlError::from)
    }

    fn update(
        &self,
        version: u32,
        request: &NewRateCard,
        ts_ms: u64,
    ) -> Result<RateCard, PricingControlError> {
        self.rates
            .update(version, request, ts_ms)
            .map_err(PricingControlError::from)
    }

    fn delete(&self, version: u32, ts_ms: u64) -> Result<RateCard, PricingControlError> {
        self.rates
            .delete(version, ts_ms)
            .map_err(PricingControlError::from)
    }

    fn set_tier(
        &self,
        credential_hash: &str,
        tier: Option<&str>,
    ) -> Result<(), PricingControlError> {
        self.rates
            .set_tier(credential_hash, tier)
            .map_err(PricingControlError::from)
    }

    fn set_region(&self, edge_id: &str, region: Option<&str>) -> Result<(), PricingControlError> {
        self.rates
            .set_region(edge_id, region)
            .map_err(PricingControlError::from)
    }

    fn set_quality(
        &self,
        edge_id: &str,
        quality: Option<ProviderQuality>,
    ) -> Result<(), PricingControlError> {
        self.rates
            .set_quality(edge_id, quality)
            .map_err(PricingControlError::from)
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
    risk: Arc<TestRiskControl>,
    ownership: Arc<TestOwnership>,
    authenticity: Arc<EdgeAuthenticityStore>,
    invites: Arc<MemoryInviteStore>,
}

fn fixture(source: Arc<dyn AuditSource>) -> Fixture {
    let ownership = Arc::new(TestOwnership::default());
    let authenticity = Arc::new(EdgeAuthenticityStore::permissive(Arc::new(
        NetworkDirectory::default(),
    )));
    fixture_with(source, ownership, authenticity)
}

fn fixture_with(
    source: Arc<dyn AuditSource>,
    ownership: Arc<TestOwnership>,
    authenticity: Arc<EdgeAuthenticityStore>,
) -> Fixture {
    let rates = Arc::new(RateTable::new());
    let ledger = Arc::new(
        Ledger::with_store_and_risk_and_rates(
            Box::new(MemoryLedger::default()),
            RiskPolicy::default(),
            Arc::new(IdentityGraph::new()),
            Arc::clone(&rates),
        )
        .unwrap(),
    );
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
    let risk = Arc::new(TestRiskControl::default());
    let pricing = Arc::new(TestPricingControl::new(rates));
    let invites = Arc::new(MemoryInviteStore::new());
    let state = BillingApiState {
        ledger: Arc::clone(&ledger),
        auth: Arc::new(TestAuth),
        audit: Arc::clone(&audit) as Arc<dyn BillingAudit>,
        audit_source: source,
        ownership: Arc::clone(&ownership) as Arc<dyn BillingEdgeOwnership>,
        risk: Arc::clone(&risk) as Arc<dyn BillingRiskControl>,
        pricing: Arc::clone(&pricing) as Arc<dyn BillingPricingControl>,
        authenticity: Arc::clone(&authenticity) as Arc<dyn BillingEdgeAuthenticity>,
        invites: Arc::clone(&invites) as Arc<dyn InviteStore>,
        accounts: Arc::new(MemoryAccountStore::new()),
        account_secret: [0x11; 32],
        transfer_policy: DEFAULT_TRANSFER_POLICY,
        max_consumer_credentials: MAX_CONSUMER_CREDENTIALS,
        consumption_enabled: true,
        experience: Default::default(),
        portal: Arc::new(parking_lot::RwLock::new(Default::default())),
        portal_file: None,
    };
    Fixture {
        router: billing_router(state.clone()).merge(billing_join_router(state)),
        invites,
        audit,
        ledger,
        risk,
        ownership,
        authenticity,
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
    assert!(text.contains("meow_billing_rate_version 1"));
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
        ownership: Arc::new(TestOwnership::default()),
        authenticity: Arc::new(EdgeAuthenticityStore::permissive(Arc::new(
            NetworkDirectory::default(),
        ))),
        audit: Arc::new(TestAudit::default()),
        accounts: Arc::new(MemoryAccountStore::new()),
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

#[tokio::test]
async fn edge_ownership_api_enforces_roles_audits_and_records_history() {
    let fixture = fixture(Arc::new(StaticAuditSource::default()));

    // Viewer can list and inspect, but cannot bind.
    let (status, body, _) = call(
        &fixture.router,
        "GET",
        "/api/v1/billing/edges",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["edges"].as_array().unwrap().len(), 0);
    let (status, _, _) = call(
        &fixture.router,
        "POST",
        &format!("/api/v1/billing/edges/{EDGE}/owner"),
        Some("viewer-token"),
        Some(json!({"owner_id": "owner-a", "agreement_version": "residential-edge-v1"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Operator binds a versioned agreement; audit carries the actor.
    let (status, body, _) = call(
        &fixture.router,
        "POST",
        &format!("/api/v1/billing/edges/{EDGE}/owner"),
        Some("operator-token"),
        Some(json!({"owner_id": "owner-a", "agreement_version": "residential-edge-v1"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["edge"]["owner_id"], "owner-a");
    assert_eq!(body["edge"]["agreement_version"], "residential-edge-v1");
    assert_eq!(body["edge"]["accepted_by"], "operator-1");
    assert_eq!(body["edge"]["active"], true);
    {
        let audit = fixture.audit.0.lock().unwrap();
        let bind_record = audit
            .iter()
            .find(|r| r.action == "billing.edge.owner.bind")
            .expect("bind audit record");
        assert_eq!(bind_record.actor, "operator-1");
        assert_eq!(bind_record.result, "ok");
        assert_eq!(bind_record.diff.as_ref().unwrap()["owner_id"], "owner-a");
    }

    // Unsupported agreement version is rejected and audited as an error.
    let (status, body, _) = call(
        &fixture.router,
        "POST",
        &format!("/api/v1/billing/edges/{EDGE}/owner"),
        Some("operator-token"),
        Some(json!({"owner_id": "owner-b", "agreement_version": "v0"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "unsupported agreement_version");

    // Operator cannot revoke; admin can, with actor/reason persisted.
    let (status, _, _) = call(
        &fixture.router,
        "POST",
        &format!("/api/v1/billing/edges/{EDGE}/revoke"),
        Some("operator-token"),
        Some(json!({"reason": "owner request"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body, _) = call(
        &fixture.router,
        "POST",
        &format!("/api/v1/billing/edges/{EDGE}/revoke"),
        Some("admin-token"),
        Some(json!({"reason": "owner request"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["edge"]["active"], false);
    assert_eq!(body["edge"]["revoked_by"], "admin-1");
    assert_eq!(body["edge"]["revoke_reason"], "owner request");

    let (status, body, _) = call(
        &fixture.router,
        "GET",
        &format!("/api/v1/billing/edges/{EDGE}"),
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let history = body["history"].as_array().unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0]["action"], "bind");
    assert_eq!(history[0]["actor"], "operator-1");
    assert_eq!(history[1]["action"], "revoke");
    assert_eq!(history[1]["actor"], "admin-1");
    assert_eq!(history[1]["reason"], "owner request");

    // Unknown edge and empty revocation reason fail with stable codes.
    let (status, body, _) = call(
        &fixture.router,
        "GET",
        &format!("/api/v1/billing/edges/{}", "cd".repeat(32)),
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "edge_not_found");
    let (status, _, _) = call(
        &fixture.router,
        "POST",
        &format!("/api/v1/billing/edges/{EDGE}/revoke"),
        Some("admin-token"),
        Some(json!({"reason": " "})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Revocation is audited too.
    let audit = fixture.audit.0.lock().unwrap();
    assert!(audit.iter().any(|r| r.action == "billing.edge.owner.bind"
        && r.result == "ok"
        && r.actor == "operator-1"));
    assert!(audit
        .iter()
        .any(|r| r.action == "billing.edge.owner.revoke" && r.result == "ok"));
    assert!(audit
        .iter()
        .any(|r| r.action == "billing.edge.owner.bind"
            && r.result == "unsupported agreement_version"));
}

#[tokio::test]
async fn ingest_authorized_edges_returns_only_active_agreements() {
    let ownership = Arc::new(TestOwnership::default());
    ownership
        .bind_internal(EDGE, "owner-a", "residential-edge-v1", "op-1", 10)
        .unwrap();
    let revoked_edge = "cd".repeat(32);
    ownership
        .bind_internal(&revoked_edge, "owner-b", "residential-edge-v1", "op-1", 10)
        .unwrap();
    ownership
        .revoke(&revoked_edge, "op-2", "owner request", 20)
        .unwrap();

    let ledger = Arc::new(Ledger::with_store(Box::new(MemoryLedger::default())).unwrap());
    let router = billing_ingest_router(BillingIngestState {
        ledger,
        auth: Arc::new(TestIngestAuth),
        ownership,
        authenticity: Arc::new(EdgeAuthenticityStore::permissive(Arc::new(
            NetworkDirectory::default(),
        ))),
        audit: Arc::new(TestAudit::default()),
        accounts: Arc::new(MemoryAccountStore::new()),
    });

    for token in [None, Some("viewer-token"), Some("wrong")] {
        let (status, _, _) = call(
            &router,
            "GET",
            "/api/v1/billing/ingest/edges/authorized",
            token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/ingest/edges/authorized",
        Some("ingest-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let edges = body["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["edge_id"], EDGE);
    assert_eq!(edges[0]["owner_id"], "owner-a");
}

#[tokio::test]
async fn risk_api_enforces_roles_audits_and_exposes_policy() {
    let f = fixture(Arc::new(StaticAuditSource::default()));

    // Viewer reads identities and policy, but cannot link.
    let (status, body, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/risk/identities",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["links"].as_array().unwrap().len(), 0);
    let (status, body, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/risk/policy",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["policy"]["trust_freeze_ms"], 86_400_000);
    assert_eq!(body["policy"]["per_edge_daily_credit_cap"], 1_000_000);

    let link = json!({
        "subject_id": "subject-a",
        "kind": "credential",
        "value": CRED,
    });
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/risk/identities",
        Some("viewer-token"),
        Some(link.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Operator links identifiers; conflicts and invalid kinds are stable codes.
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/risk/identities",
        Some("operator-token"),
        Some(link.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["link"]["subject_id"], "subject-a");
    assert_eq!(body["link"]["added_by"], "operator-1");
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/risk/identities",
        Some("operator-token"),
        Some(json!({
            "subject_id": "subject-b",
            "kind": "credential",
            "value": CRED,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "identity_conflict");
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/risk/identities",
        Some("operator-token"),
        Some(json!({
            "subject_id": "subject-a",
            "kind": "passport",
            "value": "x",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "unsupported identity kind");

    // Link another kind and confirm the graph sees the same subject.
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/risk/identities",
        Some("operator-token"),
        Some(json!({
            "subject_id": "subject-a",
            "kind": "egress_ip",
            "value": "203.0.113.7",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Owner linked to the same subject completes the same-subject graph.
    assert!(!f.risk.graph.same_subject(CRED, OWNER, EDGE));
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/risk/identities",
        Some("operator-token"),
        Some(json!({
            "subject_id": "subject-a",
            "kind": "owner",
            "value": OWNER,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(f.risk.graph.same_subject(CRED, OWNER, EDGE));
    assert!(!f.risk.graph.same_subject("cred_99999999", OWNER, EDGE));

    // Unlink is admin-only; missing links are 404.
    let unlink = json!({
        "subject_id": "subject-a",
        "kind": "egress_ip",
        "value": "203.0.113.7",
    });
    assert_eq!(
        call(
            &f.router,
            "POST",
            "/api/v1/billing/risk/identities/unlink",
            Some("operator-token"),
            Some(unlink.clone()),
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/risk/identities/unlink",
        Some("admin-token"),
        Some(unlink.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["link"]["value"], "203.0.113.7");
    assert_eq!(
        call(
            &f.router,
            "POST",
            "/api/v1/billing/risk/identities/unlink",
            Some("admin-token"),
            Some(unlink),
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );

    {
        let log = f.audit.0.lock().unwrap();
        assert!(log.iter().any(|r| r.action == "billing.risk.identity.link"
            && r.result == "ok"
            && r.actor == "operator-1"));
        assert!(log
            .iter()
            .any(|r| r.action == "billing.risk.identity.link" && r.result == "forbidden"));
        assert!(log
            .iter()
            .any(|r| r.action == "billing.risk.identity.link" && r.result == "identity_conflict"));
        assert!(log
            .iter()
            .any(|r| r.action == "billing.risk.identity.unlink"
                && r.result == "ok"
                && r.actor == "admin-1"));
        assert!(log.iter().any(
            |r| r.action == "billing.risk.identity.unlink" && r.result == "identity_not_found"
        ));
    }
}

#[tokio::test]
async fn ingest_risk_rejections_are_429_and_pending_credit_is_visible() {
    let policy = RiskPolicy {
        trust_freeze_ms: 1_000,
        max_concurrent_tunnels: 1,
        per_account_daily_reserve_cap: 1_000,
        ..RiskPolicy::default()
    };
    let rates = Arc::new(RateTable::new());
    let ledger = Arc::new(
        Ledger::with_store_and_risk_and_rates(
            Box::new(MemoryLedger::default()),
            policy,
            Arc::new(IdentityGraph::new()),
            Arc::clone(&rates),
        )
        .unwrap(),
    );
    ledger.link_edge(EDGE, OWNER);
    ledger
        .adjust(&consumer_account(CRED), 1000, "grant", 1)
        .unwrap();
    let risk = Arc::new(TestRiskControl::default());
    let pricing = Arc::new(TestPricingControl::new(rates));
    let audit = Arc::new(TestAudit::default());
    let authenticity = Arc::new(EdgeAuthenticityStore::permissive(Arc::new(
        NetworkDirectory::default(),
    )));
    let api_state = BillingApiState {
        ledger: Arc::clone(&ledger),
        auth: Arc::new(TestAuth),
        audit: Arc::clone(&audit) as Arc<dyn BillingAudit>,
        audit_source: Arc::new(StaticAuditSource::default()),
        ownership: Arc::new(TestOwnership::default()),
        risk: Arc::clone(&risk) as Arc<dyn BillingRiskControl>,
        pricing: Arc::clone(&pricing) as Arc<dyn BillingPricingControl>,
        authenticity: Arc::clone(&authenticity) as Arc<dyn BillingEdgeAuthenticity>,
        invites: Arc::new(MemoryInviteStore::new()),
        accounts: Arc::new(MemoryAccountStore::new()),
        account_secret: [0x11; 32],
        transfer_policy: DEFAULT_TRANSFER_POLICY,
        max_consumer_credentials: MAX_CONSUMER_CREDENTIALS,
        consumption_enabled: true,
        experience: Default::default(),
        portal: Arc::new(parking_lot::RwLock::new(Default::default())),
        portal_file: None,
    };
    let ingest = billing_ingest_router(BillingIngestState {
        ledger: Arc::clone(&ledger),
        auth: Arc::new(TestIngestAuth),
        ownership: Arc::new(TestOwnership::default()),
        authenticity: Arc::clone(&authenticity) as Arc<dyn BillingEdgeAuthenticity>,
        audit: Arc::new(TestAudit::default()),
        accounts: Arc::new(MemoryAccountStore::new()),
    });
    let router = billing_router(api_state).merge(ingest);

    let reserve_path = "/api/v1/billing/ingest/reserve";
    let (status, _, _) = call(
        &router,
        "POST",
        reserve_path,
        Some("ingest-token"),
        Some(json!({"trace_id": "t1", "credential_hash": CRED, "hold": 160})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body, _) = call(
        &router,
        "POST",
        reserve_path,
        Some("ingest-token"),
        Some(json!({"trace_id": "t2", "credential_hash": CRED, "hold": 160})),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], "risk_rejected");

    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/finalize",
        Some("ingest-token"),
        Some(json!({
            "trace_id": "t1",
            "start_ts_ms": 100,
            "end_ts_ms": 200,
            "credential_hash": CRED,
            "edge_id": EDGE,
            "outcome": "established",
            "bytes_out": 5 * MIB as u64,
            "bytes_in": 5 * MIB as u64,
            "billable_bytes": 10 * MIB as u64,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["settled"], true);

    // Provider credit is visible as pending and not yet spendable.
    let provider_path = format!("/api/v1/billing/accounts/{}", provider_account(OWNER));
    let (status, body, _) = call(&router, "GET", &provider_path, Some("viewer-token"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["balance"], 70);
    assert_eq!(body["pending"], 70);
    assert_eq!(body["available"], 0);
    assert_eq!(body["recent_entries"][0]["state"], "pending");

    ledger.mature_pending(1_200).unwrap();
    let (_, body, _) = call(&router, "GET", &provider_path, Some("viewer-token"), None).await;
    assert_eq!(body["pending"], 0);
    assert_eq!(body["available"], 70);
    assert_eq!(body["recent_entries"][0]["kind"], "mature");
}

#[tokio::test]
async fn rate_crud_rbac_audit_and_effective_versions() {
    let f = fixture(Arc::new(StaticAuditSource::default()));
    // Viewer can read the rate table (baseline v1).
    let (status, body, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/rates",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["current"]["version"], 1);
    assert_eq!(body["current"]["rate_id"], "p1-flat");
    assert_eq!(body["current"]["billable_basis"], "total");
    assert_eq!(body["cards"].as_array().unwrap().len(), 1);
    let (status, body, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/rates/1",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["card"]["consumer_points_per_mib"], 10);
    let (status, body, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/rates/99",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "rate_not_found");

    let new_card = json!({
        "rate_id": "p2-promo",
        "effective_from_ts_ms": 4_102_444_800_000u64,
        "consumer_points_per_mib": 20,
        "provider_points_per_mib": 15,
        "billable_basis": "downlink",
        "consumer_tiers": {"vip": 15000},
        "region_modifiers": {"jp": 12000},
        "time_windows": [{"start_hour": 22, "end_hour": 6, "coeff_bps": 11000}],
    });
    // Only admin may create rate cards; denials are audited.
    for token in ["viewer-token", "operator-token"] {
        let (status, _, _) = call(
            &f.router,
            "POST",
            "/api/v1/billing/rates",
            Some(token),
            Some(new_card.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "token {token}");
    }
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/rates",
        Some("admin-token"),
        Some(new_card.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["card"]["version"], 2);
    assert_eq!(body["card"]["created_by"], "admin-1");
    assert_eq!(body["card"]["billable_basis"], "downlink");

    // A future card can be edited while it is still not effective.
    let mut edited = new_card.clone();
    edited["rate_id"] = json!("p2-promo-v2");
    edited["consumer_points_per_mib"] = json!(21);
    edited["effective_from_ts_ms"] = json!(4_102_444_800_000u64 + 1_000);
    let (status, body, _) = call(
        &f.router,
        "PUT",
        "/api/v1/billing/rates/2",
        Some("admin-token"),
        Some(edited.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["card"]["consumer_points_per_mib"], 21);
    assert_eq!(body["card"]["version"], 2);
    // Moving a scheduled card into the past is rejected as invalid.
    let mut past = edited.clone();
    past["effective_from_ts_ms"] = json!(5);
    let (status, body, _) = call(
        &f.router,
        "PUT",
        "/api/v1/billing/rates/2",
        Some("admin-token"),
        Some(past),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_pricing_request");
    // Validation failure -> 400.
    let mut bad = new_card.clone();
    bad["consumer_points_per_mib"] = json!(0);
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/rates",
        Some("admin-token"),
        Some(bad),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_pricing_request");

    // Pricing inputs: tiers and regions require admin; quality requires operator+.
    let (status, _, _) = call(
        &f.router,
        "PUT",
        &format!("/api/v1/billing/pricing/tiers/{CRED}"),
        Some("operator-token"),
        Some(json!({"tier": "vip"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body, _) = call(
        &f.router,
        "PUT",
        &format!("/api/v1/billing/pricing/tiers/{CRED}"),
        Some("admin-token"),
        Some(json!({"tier": "vip"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tier"], "vip");
    let (status, _, _) = call(
        &f.router,
        "PUT",
        &format!("/api/v1/billing/pricing/regions/{EDGE}"),
        Some("admin-token"),
        Some(json!({"region": "jp"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let quality = json!({
        "success_bps": 10_000,
        "latency_ms": 100,
        "relay_ratio_bps": 0,
        "disconnect_bps": 0,
    });
    let (status, _, _) = call(
        &f.router,
        "PUT",
        &format!("/api/v1/billing/pricing/quality/{EDGE}"),
        Some("viewer-token"),
        Some(json!({"quality": quality})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body, _) = call(
        &f.router,
        "PUT",
        &format!("/api/v1/billing/pricing/quality/{EDGE}"),
        Some("operator-token"),
        Some(json!({"quality": quality})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["quality"]["success_bps"], 10_000);

    // Delete the future card, then add one that is immediately effective.
    let (status, body, _) = call(
        &f.router,
        "DELETE",
        "/api/v1/billing/rates/2",
        Some("admin-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["deleted"], 2);
    let active_card = json!({
        "rate_id": "p2-live",
        "effective_from_ts_ms": 1,
        "consumer_points_per_mib": 12,
        "provider_points_per_mib": 9,
        "billable_basis": "total",
        "consumer_tiers": {"vip": 16000},
        "region_modifiers": {"jp": 13000},
    });
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/rates",
        Some("admin-token"),
        Some(active_card.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["card"]["version"], 3);
    // A card whose effective time is not after the last version conflicts.
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/rates",
        Some("admin-token"),
        Some(active_card.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "rate_conflict");
    // Active cards are immutable: update and delete both fail with 409.
    let (status, body, _) = call(
        &f.router,
        "PUT",
        "/api/v1/billing/rates/3",
        Some("admin-token"),
        Some(active_card.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "rate_card_locked");
    let (status, body, _) = call(
        &f.router,
        "DELETE",
        "/api/v1/billing/rates/3",
        Some("admin-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "rate_card_locked");

    // The shared rate table prices new settlements with v3 plus the recorded
    // tier (vip 16000), region (jp 13000) and quality (10000) inputs.
    f.ledger.reserve("trace-priced", CRED, 100, 2_000).unwrap();
    let settlement = f
        .ledger
        .finalize(&meow_billing::BillingEvent {
            trace_id: "trace-priced".into(),
            start_ts_ms: 2_000,
            end_ts_ms: 2_001,
            credential_hash: CRED.into(),
            edge_id: EDGE.into(),
            outcome: "established".into(),
            bytes_out: 5 * MIB as u64,
            bytes_in: 5 * MIB as u64,
            billable_bytes: 10 * MIB as u64,
        })
        .unwrap()
        .expect("billable");
    assert_eq!(settlement.rate_version, 3);
    assert_eq!(settlement.rate_id, "p2-live");
    assert_eq!(settlement.consumer_coeff_bps, 16_000);
    assert_eq!(settlement.provider_coeff_bps, 13_000);
    // debit = floor(120 * 1.6) = 192; credit = floor(90 * 1.3) = 117.
    assert_eq!(
        (settlement.debit, settlement.credit, settlement.fee),
        (192, 117, 75)
    );
    assert_eq!(settlement.debit, settlement.credit + settlement.fee);

    let (status, body, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/rates",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["current"]["version"], 3);
    assert_eq!(body["current"]["rate_id"], "p2-live");
    assert_eq!(body["consumer_tiers"][CRED], "vip");
    assert_eq!(body["edge_regions"][EDGE], "jp");
    assert_eq!(body["quality"][EDGE]["success_bps"], 10_000);
    let (_, _, metrics) = call(
        &f.router,
        "GET",
        "/api/v1/billing/metrics/prometheus",
        Some("viewer-token"),
        None,
    )
    .await;
    assert!(metrics.contains("meow_billing_rate_version 3"));
    assert!(metrics.contains("rate_id=\"p2-live\""));

    let log = f.audit.0.lock().unwrap();
    assert!(log
        .iter()
        .any(|r| r.action == "billing.rate.create" && r.result == "ok" && r.actor == "admin-1"));
    assert!(log
        .iter()
        .any(|r| r.action == "billing.rate.create" && r.result == "forbidden"));
    assert!(log
        .iter()
        .any(|r| r.action == "billing.rate.update" && r.result == "ok"));
    assert!(log
        .iter()
        .any(|r| r.action == "billing.rate.create" && r.result == "rate_conflict"));
    assert!(log
        .iter()
        .any(|r| r.action == "billing.rate.delete" && r.result == "ok"));
    assert!(log
        .iter()
        .any(|r| r.action == "billing.rate.delete" && r.result == "rate_card_locked"));
    assert!(log
        .iter()
        .any(|r| r.action == "billing.pricing.tier.set" && r.result == "ok"));
    assert!(log
        .iter()
        .any(|r| r.action == "billing.pricing.region.set" && r.result == "ok"));
    assert!(log.iter().any(|r| r.action == "billing.pricing.quality.set"
        && r.result == "ok"
        && r.actor == "operator-1"));
}

fn network_directory() -> NetworkDirectory {
    NetworkDirectory::from_entries(vec![
        NetworkEntry {
            prefix: "203.0.113.0/24".into(),
            asn: Some(64500),
            kind: NetworkKind::Residential,
        },
        NetworkEntry {
            prefix: "198.51.100.0/24".into(),
            asn: Some(64501),
            kind: NetworkKind::Datacenter,
        },
        NetworkEntry {
            prefix: "192.0.2.0/24".into(),
            asn: Some(64502),
            kind: NetworkKind::ProxyVpn,
        },
    ])
    .unwrap()
}

#[tokio::test]
async fn compliance_controls_report_review_terms_and_audit() {
    let ownership = Arc::new(TestOwnership::default());
    ownership
        .bind_internal(EDGE, "owner-a", "residential-edge-v1", "op-1", 10)
        .unwrap();
    let other = "cd".repeat(32);
    ownership
        .bind_internal(&other, "owner-b", "residential-edge-v1", "op-1", 10)
        .unwrap();
    let authenticity = Arc::new(
        EdgeAuthenticityStore::new(Arc::new(network_directory()), AuthenticityPolicy::default())
            .unwrap(),
    );
    let f = fixture_with(
        Arc::new(StaticAuditSource::default()),
        Arc::clone(&ownership),
        Arc::clone(&authenticity),
    );
    let ingest = billing_ingest_router(BillingIngestState {
        ledger: Arc::clone(&f.ledger),
        auth: Arc::new(TestIngestAuth),
        ownership: Arc::clone(&f.ownership) as Arc<dyn BillingEdgeOwnership>,
        authenticity: Arc::clone(&f.authenticity) as Arc<dyn BillingEdgeAuthenticity>,
        audit: Arc::clone(&f.audit) as Arc<dyn BillingAudit>,
        accounts: Arc::new(MemoryAccountStore::new()),
    });
    let router = f.router.clone().merge(ingest);

    // Strict default: owned but unverified edges are not dispatchable.
    let (status, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/ingest/edges/authorized",
        Some("ingest-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["require_verification"], true);
    assert_eq!(body["terms_version"], "residential-use-v1");
    assert!(body["edges"].as_array().unwrap().is_empty());
    assert_eq!(body["blocked_domains"], json!([]));

    // Reports require the dedicated ingest token.
    let report_path = format!("/api/v1/billing/ingest/edges/{EDGE}/egress");
    let (status, _, _) = call(
        &router,
        "POST",
        &report_path,
        Some("viewer-token"),
        Some(json!({"egress_ip": "198.51.100.7"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &router,
        "POST",
        &report_path,
        Some("ingest-token"),
        Some(json!({"egress_ip": "not-an-ip"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Datacenter allocation is classified and rejected; responses are masked.
    let (status, body, text) = call(
        &router,
        "POST",
        &report_path,
        Some("ingest-token"),
        Some(json!({"egress_ip": "198.51.100.7"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["edge"]["status"], "ineligible");
    assert_eq!(
        body["edge"]["reasons"],
        json!(["terms_not_accepted", "datacenter_asn"])
    );
    assert_eq!(body["edge"]["egress_ip"], "198.51.100.0/24");
    assert_eq!(body["edge"]["asn"], 64501);
    assert_eq!(body["edge"]["network_kind"], "datacenter");
    assert!(!text.contains("198.51.100.7"), "raw IP leaked: {text}");

    // Acceptable-use terms: operator accepts, viewer cannot; datacenter stays rejected.
    let terms_path = format!("/api/v1/billing/compliance/edges/{EDGE}/terms");
    let (status, _, _) = call(
        &router,
        "POST",
        &terms_path,
        Some("viewer-token"),
        Some(json!({"version": "residential-use-v1"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body, _) = call(
        &router,
        "POST",
        &terms_path,
        Some("operator-token"),
        Some(json!({"version": "residential-use-v1"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["terms"]["version"], "residential-use-v1");
    let (_, body, _) = call(
        &router,
        "POST",
        &report_path,
        Some("ingest-token"),
        Some(json!({"egress_ip": "198.51.100.7"})),
    )
    .await;
    assert_eq!(body["edge"]["status"], "ineligible");
    assert_eq!(body["edge"]["reasons"], json!(["datacenter_asn"]));

    // A residential address with terms accepted becomes eligible and dispatchable.
    let (status, body, _) = call(
        &router,
        "POST",
        &report_path,
        Some("ingest-token"),
        Some(json!({"egress_ip": "203.0.113.7"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["edge"]["status"], "eligible");
    assert_eq!(body["edge"]["reasons"], json!([]));
    let (_, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/ingest/edges/authorized",
        Some("ingest-token"),
        None,
    )
    .await;
    let edges = body["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["edge_id"], EDGE);

    // A second edge using the same egress IP is a duplicate exit: both rejected.
    let other_report = format!("/api/v1/billing/ingest/edges/{other}/egress");
    let (_, body, _) = call(
        &router,
        "POST",
        &other_report,
        Some("ingest-token"),
        Some(json!({"egress_ip": "203.0.113.7"})),
    )
    .await;
    assert_eq!(body["edge"]["status"], "ineligible");
    assert_eq!(
        body["edge"]["reasons"],
        json!(["terms_not_accepted", "duplicate_egress"])
    );
    let (_, body, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/compliance/edges/{EDGE}"),
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(body["edge"]["status"], "ineligible");
    assert_eq!(body["edge"]["reasons"], json!(["duplicate_egress"]));
    let (_, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/ingest/edges/authorized",
        Some("ingest-token"),
        None,
    )
    .await;
    assert!(body["edges"].as_array().unwrap().is_empty());

    // Manual review is admin-only and restores only the reviewed edge.
    let review_path = format!("/api/v1/billing/compliance/edges/{EDGE}/review");
    let (status, _, _) = call(
        &router,
        "POST",
        &review_path,
        Some("operator-token"),
        Some(json!({"decision": "eligible", "reason": "ISP confirmed residential line"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body, _) = call(
        &router,
        "POST",
        &review_path,
        Some("admin-token"),
        Some(json!({"decision": "eligible", "reason": "ISP confirmed residential line"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["edge"]["status"], "eligible");
    assert_eq!(body["edge"]["manual_override"]["status"], "eligible");
    assert_eq!(body["edge"]["manual_override"]["actor"], "admin-1");
    let (_, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/ingest/edges/authorized",
        Some("ingest-token"),
        None,
    )
    .await;
    let edges = body["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["edge_id"], EDGE);
    let (status, _, _) = call(
        &router,
        "POST",
        &review_path,
        Some("admin-token"),
        Some(json!({"decision": "maybe", "reason": "bad"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let unknown_review = format!(
        "/api/v1/billing/compliance/edges/{}/review",
        "ee".repeat(32)
    );
    let (status, body, _) = call(
        &router,
        "POST",
        &unknown_review,
        Some("admin-token"),
        Some(json!({"decision": "eligible", "reason": "unknown"})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "compliance_not_found");

    // History lists the decision trail with masked addresses only.
    let (_, body, text) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/compliance/edges/{EDGE}"),
        Some("viewer-token"),
        None,
    )
    .await;
    let actions: Vec<&str> = body["history"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["action"].as_str())
        .collect();
    assert!(actions.contains(&"report"));
    assert!(actions.contains(&"review"));
    assert!(actions.contains(&"terms_accept"));
    assert!(
        !text.contains("203.0.113.7"),
        "raw IP leaked in history: {text}"
    );
    assert!(!text.contains("198.51.100.7"));
    let (status, _, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/compliance/edges/{}", "ff".repeat(32)),
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Moving the other edge to its own exit IP clears the duplicate conflict.
    let (_, body, _) = call(
        &router,
        "POST",
        &other_report,
        Some("ingest-token"),
        Some(json!({"egress_ip": "203.0.113.8"})),
    )
    .await;
    assert_eq!(body["edge"]["reasons"], json!(["terms_not_accepted"]));
    let (_, body, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/compliance/edges/{EDGE}"),
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(body["edge"]["status"], "eligible");

    // Policy updates normalize domains, require admin and propagate to gateways.
    let policy_path = "/api/v1/billing/compliance/policy";
    let (status, _, _) = call(
        &router,
        "PUT",
        policy_path,
        Some("operator-token"),
        Some(json!({
            "require_verification": true,
            "terms_version": "residential-use-v2",
            "blocked_domains": ["Example.COM."]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body, _) = call(
        &router,
        "PUT",
        policy_path,
        Some("admin-token"),
        Some(json!({
            "require_verification": true,
            "terms_version": "residential-use-v2",
            "blocked_domains": ["Example.COM.", "bank.example"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["policy"]["terms_version"], "residential-use-v2");
    assert_eq!(
        body["policy"]["blocked_domains"],
        json!(["bank.example", "example.com"])
    );
    let (_, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/ingest/edges/authorized",
        Some("ingest-token"),
        None,
    )
    .await;
    assert_eq!(
        body["blocked_domains"],
        json!(["bank.example", "example.com"])
    );
    assert_eq!(body["terms_version"], "residential-use-v2");
    assert!(body["edges"].as_array().unwrap().is_empty());
    let (_, body, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/compliance/edges/{EDGE}"),
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(body["edge"]["status"], "ineligible");
    assert_eq!(body["edge"]["reasons"], json!(["terms_not_accepted"]));
    assert!(body["edge"].get("manual_override").is_none());

    // Accepting the new terms version restores eligibility; revoking is audit-logged.
    let (status, _, _) = call(
        &router,
        "POST",
        &terms_path,
        Some("operator-token"),
        Some(json!({"version": "residential-use-v2"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/ingest/edges/authorized",
        Some("ingest-token"),
        None,
    )
    .await;
    assert_eq!(body["edges"].as_array().unwrap().len(), 1);
    let (status, _, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/compliance/edges/{EDGE}/terms/revoke"),
        Some("operator-token"),
        Some(json!({"reason": "not allowed"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/compliance/edges/{EDGE}/terms/revoke"),
        Some("admin-token"),
        Some(json!({"reason": "consent withdrawn"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["revoked"], "residential-use-v2");
    let (_, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/ingest/edges/authorized",
        Some("ingest-token"),
        None,
    )
    .await;
    assert!(body["edges"].as_array().unwrap().is_empty());

    // Audit trail covers every action and never contains a raw egress IP.
    {
        let audit = f.audit.0.lock().unwrap();
        for action in [
            "billing.compliance.egress.report",
            "billing.compliance.terms.accept",
            "billing.compliance.terms.revoke",
            "billing.compliance.eligibility.review",
            "billing.compliance.policy.set",
        ] {
            assert!(
                audit.iter().any(|r| r.action == action),
                "missing audit action {action}"
            );
        }
        assert!(audit.iter().any(|r| {
            r.action == "billing.compliance.eligibility.review"
                && r.result == "ok"
                && r.diff
                    .as_ref()
                    .is_some_and(|d| d["reason"] == "ISP confirmed residential line")
        }));
        let rendered = audit
            .iter()
            .map(|r| {
                format!(
                    "{} {} {} {}",
                    r.action,
                    r.result,
                    r.target,
                    r.diff.as_ref().map_or_else(String::new, Value::to_string)
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !rendered.contains("203.0.113.7"),
            "raw IP leaked into audit"
        );
        assert!(
            !rendered.contains("198.51.100.7"),
            "raw IP leaked into audit"
        );
    }

    // The metrics endpoint counts compliance releases (none yet, metric exists).
    let (_, _, text) = call(
        &router,
        "GET",
        "/api/v1/billing/metrics/prometheus",
        Some("viewer-token"),
        None,
    )
    .await;
    assert!(text.contains("meow_billing_compliance_rejections 0"));
}

#[tokio::test]
async fn daily_report_endpoint_reproduces_ledger_totals_and_rejects_bad_dates() {
    let f = fixture(Arc::new(StaticAuditSource::default()));

    let (status, body, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/reports/daily?day=1970-01-01",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["day"], 0);
    assert_eq!(body["date"], "1970-01-01");
    assert_eq!(body["settled_events"], 1);
    assert_eq!(body["total_debits"], 100);
    assert_eq!(body["total_credits"], 70);
    assert_eq!(body["platform_fees"], 30);
    assert_eq!(body["balanced"], true);
    assert_eq!(body["matured_lots"], 0);
    assert_eq!(body["matured_points"], 0);
    assert_eq!(
        body["top_providers"][0]["account_id"],
        provider_account(OWNER)
    );
    assert_eq!(body["top_providers"][0]["points"], 70);
    assert_eq!(body["top_providers"][0]["events"], 1);
    assert_eq!(
        body["top_consumers"][0]["account_id"],
        consumer_account(CRED)
    );
    assert_eq!(body["top_consumers"][0]["points"], 100);
    assert_eq!(body["top_consumers"][0]["events"], 1);

    // The same day always recomputes to the exact same report.
    let (_, again, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/reports/daily?day=1970-01-01",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(body, again);

    // An empty day is still a valid, balanced report.
    let (status, empty, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/reports/daily?day=1970-01-02",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(empty["settled_events"], 0);
    assert_eq!(empty["balanced"], true);
    assert!(empty["top_providers"].as_array().unwrap().is_empty());

    let (status, body, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/reports/daily?day=1970-02-30",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_report_date");
    let (status, _, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/reports/daily?day=1970-01-01",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn prometheus_exposes_maturity_and_ingest_failure_metrics() {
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
    let matured = ledger.mature_pending(86_400_200).unwrap();
    assert_eq!((matured.lots, matured.points), (1, 70));

    let ingest = billing_ingest_router(BillingIngestState {
        ledger: Arc::clone(&ledger),
        auth: Arc::new(TestIngestAuth),
        ownership: Arc::new(TestOwnership::default()),
        authenticity: Arc::new(EdgeAuthenticityStore::permissive(Arc::new(
            NetworkDirectory::default(),
        ))),
        audit: Arc::new(TestAudit::default()),
        accounts: Arc::new(MemoryAccountStore::new()),
    });
    for token in [None, Some("wrong-token")] {
        let (status, _, _) = call(
            &ingest,
            "POST",
            "/api/v1/billing/ingest/reserve",
            token,
            Some(json!({"trace_id": "t-ingest", "credential_hash": CRED, "hold": 160})),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _, _) = call(
        &ingest,
        "POST",
        "/api/v1/billing/ingest/reserve",
        Some("ingest-token"),
        Some(json!({"trace_id": "t-ingest", "credential_hash": CRED, "hold": 160})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let rates = Arc::new(RateTable::new());
    let state = BillingApiState {
        ledger: Arc::clone(&ledger),
        auth: Arc::new(TestAuth),
        audit: Arc::new(TestAudit::default()) as Arc<dyn BillingAudit>,
        audit_source: Arc::new(StaticAuditSource::default()),
        ownership: Arc::new(TestOwnership::default()) as Arc<dyn BillingEdgeOwnership>,
        risk: Arc::new(TestRiskControl::default()) as Arc<dyn BillingRiskControl>,
        pricing: Arc::new(TestPricingControl::new(rates)) as Arc<dyn BillingPricingControl>,
        authenticity: Arc::new(EdgeAuthenticityStore::permissive(Arc::new(
            NetworkDirectory::default(),
        ))) as Arc<dyn BillingEdgeAuthenticity>,
        invites: Arc::new(MemoryInviteStore::new()),
        accounts: Arc::new(MemoryAccountStore::new()),
        account_secret: [0x11; 32],
        transfer_policy: DEFAULT_TRANSFER_POLICY,
        max_consumer_credentials: MAX_CONSUMER_CREDENTIALS,
        consumption_enabled: true,
        experience: Default::default(),
        portal: Arc::new(parking_lot::RwLock::new(Default::default())),
        portal_file: None,
    };
    let api = billing_router(state);
    let (status, _, text) = call(
        &api,
        "GET",
        "/api/v1/billing/metrics/prometheus",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(text.contains("meow_billing_pending_points 0"));
    assert!(text.contains("meow_billing_pending_lots 0"));
    assert!(text.contains("meow_billing_matured_points 70"));
    assert!(text.contains("meow_billing_matured_lots 1"));
    assert!(text.contains("meow_billing_risk_rejections 0"));
    assert!(text.contains("meow_billing_ingest_requests 3"));
    assert!(text.contains("meow_billing_ingest_failures 2"));
    assert!(text.contains("meow_billing_ingest_auth_failures 2"));
    let (_, _, report_text) = call(
        &api,
        "GET",
        "/api/v1/billing/accounts/not-a-report",
        Some("viewer-token"),
        None,
    )
    .await;
    assert!(!report_text.contains("meow_billing_ingest_requests"));
}

#[tokio::test]
async fn onboarding_invite_issue_join_and_revoke_flow() {
    let f = fixture(Arc::new(StaticAuditSource::default()));
    let edge = "c".repeat(64);
    let new_invite = json!({
        "owner_id": "owner-new",
        "subject_id": "subject-new",
        "credential_hash": "cred_abcdef99",
        "bootstrap": {
            "gateway_id": "d".repeat(64),
            "relay_urls": ["https://relay.example.com"],
            "consent_text": "Share residential bandwidth for in-platform points"
        },
        "ttl_secs": 3600,
        "max_uses": 1
    });
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/invites",
        None,
        Some(new_invite.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/invites",
        Some("viewer-token"),
        Some(new_invite.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, issued, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/invites",
        Some("admin-token"),
        Some(new_invite),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let code = issued["invite_code"].as_str().unwrap().to_owned();
    let code_hash = issued["code_hash"].as_str().unwrap().to_owned();
    assert!(code.starts_with("inv-") && code.len() == 40);
    assert_eq!(code_hash.len(), 64);

    let (status, listed, listed_text) = call(
        &f.router,
        "GET",
        "/api/v1/billing/invites",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["invites"].as_array().unwrap().len(), 1);
    assert!(!listed_text.contains(&code));

    let join_body = json!({
        "invite_code": code,
        "endpoint_id": edge,
        "egress_ip": "203.0.113.10",
        "owner_consent": "self-owned",
        "accepts_tos": true
    });
    let (status, joined, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/join",
        None,
        Some(join_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(joined["edge_id"], edge);
    assert_eq!(joined["owner_id"], "owner-new");
    assert_eq!(joined["subject_id"], "subject-new");
    assert_eq!(joined["agreement_version"], "residential-edge-v1");
    assert_eq!(joined["terms_version"], "residential-use-v1");
    assert_eq!(joined["bootstrap"]["gateway_id"], "d".repeat(64));
    assert_eq!(joined["edge"]["egress_ip"], "203.0.113.0/24");
    assert_eq!(joined["already_joined"], false);

    {
        let audit = f.audit.0.lock().unwrap();
        let join_record = audit
            .iter()
            .find(|r| r.action == "billing.edge.join")
            .unwrap()
            .clone();
        assert_eq!(join_record.result, "ok");
        let audit_text = format!("{join_record:?}");
        assert!(!audit_text.contains(&code));
        assert!(!audit_text.contains("203.0.113.10"));
    }
    assert_eq!(f.invites.list().len(), 1);

    let (status, owner, _) = call(
        &f.router,
        "GET",
        &format!("/api/v1/billing/edges/{edge}"),
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(owner["edge"]["owner_id"], "owner-new");

    let (status, identities, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/risk/identities",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let links = identities["links"].as_array().unwrap();
    for (kind, value) in [
        ("owner", "owner-new"),
        ("edge", edge.as_str()),
        ("credential", "cred_abcdef99"),
    ] {
        assert!(links
            .iter()
            .any(|l| l["kind"] == kind && l["value"] == value && l["subject_id"] == "subject-new"));
    }

    let (status, compliance, _) = call(
        &f.router,
        "GET",
        &format!("/api/v1/billing/compliance/edges/{edge}"),
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(compliance["terms"]["version"], "residential-use-v1");

    let (status, repeated, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/join",
        None,
        Some(join_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(repeated["already_joined"], true);

    let (status, exhausted, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/join",
        None,
        Some(json!({
            "invite_code": code,
            "endpoint_id": "e".repeat(64),
            "owner_consent": "self-owned",
            "accepts_tos": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(exhausted["error"], "invite_exhausted");

    let (status, revoke, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/invites",
        Some("admin-token"),
        Some(json!({
            "owner_id": "owner-revoke",
            "subject_id": "subject-revoke",
            "bootstrap": { "gateway_id": "f".repeat(64) },
            "max_uses": 3
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(f.invites.list().len(), 2);
    let revoke_code = revoke["invite_code"].as_str().unwrap().to_owned();
    let (status, _, _) = call(
        &f.router,
        "POST",
        &format!("/api/v1/billing/invites/{code_hash}/revoke"),
        Some("viewer-token"),
        Some(json!({"reason": "test"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = call(
        &f.router,
        "POST",
        &format!(
            "/api/v1/billing/invites/{}/revoke",
            revoke["code_hash"].as_str().unwrap()
        ),
        Some("admin-token"),
        Some(json!({"reason": "user cancelled"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, revoked, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/join",
        None,
        Some(json!({
            "invite_code": revoke_code,
            "endpoint_id": "1".repeat(64),
            "owner_consent": "self-owned",
            "accepts_tos": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(revoked["error"], "invite_revoked");

    let (status, bad, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/join",
        None,
        Some(json!({
            "invite_code": "inv-not-a-valid-code",
            "endpoint_id": edge,
            "owner_consent": "self-owned",
            "accepts_tos": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(bad["error"], "invalid_invite_request");
}

#[tokio::test]
async fn wallet_summary_and_self_revoke_are_scoped_to_owner() {
    let f = fixture(Arc::new(StaticAuditSource::default()));
    let edge = "a".repeat(64);
    let other_edge = "b".repeat(64);
    let (status, issued, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/invites",
        Some("admin-token"),
        Some(json!({
            "owner_id": "owner-wallet",
            "subject_id": "subject-wallet",
            "bootstrap": { "gateway_id": "c".repeat(64) },
            "max_uses": 2
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let code = issued["invite_code"].as_str().unwrap();
    let (status, joined, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/join",
        None,
        Some(json!({
            "invite_code": code,
            "endpoint_id": edge,
            "owner_consent": "self-owned",
            "accepts_tos": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let wallet_token = joined["wallet_token"].as_str().unwrap().to_owned();
    assert!(wallet_token.starts_with("wlt-") && wallet_token.len() == 40);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    f.ledger.link_edge(&edge, "owner-wallet");
    f.ledger.reserve_default("trace-wallet", CRED, 10).unwrap();
    f.ledger
        .finalize(&meow_billing::BillingEvent {
            trace_id: "trace-wallet".into(),
            start_ts_ms: now - 1000,
            end_ts_ms: now,
            credential_hash: CRED.into(),
            edge_id: edge.clone(),
            outcome: "established".into(),
            bytes_out: 5 * MIB as u64,
            bytes_in: 5 * MIB as u64,
            billable_bytes: 10 * MIB as u64,
        })
        .unwrap()
        .expect("billable settlement");

    let (status, _, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/wallet/summary",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/wallet/summary",
        Some("viewer-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, summary, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/wallet/summary",
        Some(&wallet_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(summary["owner_id"], "owner-wallet");
    assert_eq!(summary["subject_id"], "subject-wallet");
    assert_eq!(summary["account_id"], "provider:owner-wallet");
    assert!(summary["total_earned"].as_i64().unwrap() > 0);
    assert_eq!(summary["today_contributed"], summary["total_earned"]);
    assert_eq!(summary["balance"], summary["total_earned"]);
    assert_eq!(summary["pending"], summary["total_earned"]);
    assert_eq!(summary["available"], 0);

    // Self-service revoke cannot touch another owner's edge.
    f.ownership
        .bind_internal(
            &other_edge,
            "owner-other",
            "residential-edge-v1",
            "admin",
            1,
        )
        .unwrap();
    let (status, forbidden, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/wallet/revoke",
        Some(&wallet_token),
        Some(json!({"edge_id": other_edge})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(forbidden["error"], "edge belongs to another owner");

    let (status, revoked, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/wallet/revoke",
        Some(&wallet_token),
        Some(json!({"edge_id": edge, "reason": "user opted out"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(revoked["edge"]["active"], false);

    // Revoking the invite also invalidates its wallet token.
    let (status, _, _) = call(
        &f.router,
        "POST",
        &format!(
            "/api/v1/billing/invites/{}/revoke",
            issued["code_hash"].as_str().unwrap()
        ),
        Some("admin-token"),
        Some(json!({"reason": "cancelled"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/wallet/summary",
        Some(&wallet_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn wallet_edges_and_entries_are_owner_scoped_and_redacted() {
    let f = fixture(Arc::new(StaticAuditSource::default()));
    let edge = "c".repeat(64);
    let other_edge = "d".repeat(64);
    let (status, issued, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/invites",
        Some("admin-token"),
        Some(json!({
            "owner_id": "owner-portal",
            "subject_id": "subject-portal",
            "bootstrap": { "gateway_id": "e".repeat(64) },
            "max_uses": 2
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let code = issued["invite_code"].as_str().unwrap();
    let (status, joined, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/join",
        None,
        Some(json!({
            "invite_code": code,
            "endpoint_id": edge,
            "egress_ip": "203.0.113.10",
            "owner_consent": "self-owned",
            "accepts_tos": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let wallet_token = joined["wallet_token"].as_str().unwrap().to_owned();
    f.ownership
        .bind_internal(
            &other_edge,
            "owner-other",
            "residential-edge-v1",
            "admin",
            1,
        )
        .unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    f.ledger.link_edge(&edge, "owner-portal");
    f.ledger.reserve_default("trace-portal", CRED, 10).unwrap();
    f.ledger
        .finalize(&meow_billing::BillingEvent {
            trace_id: "trace-portal".into(),
            start_ts_ms: now - 1000,
            end_ts_ms: now,
            credential_hash: CRED.into(),
            edge_id: edge.clone(),
            outcome: "established".into(),
            bytes_out: 5 * MIB as u64,
            bytes_in: 5 * MIB as u64,
            billable_bytes: 10 * MIB as u64,
        })
        .unwrap()
        .expect("billable settlement");

    // Both new endpoints require a wallet token; operator or viewer RBAC
    // tokens must not gain access to wallet-scoped data.
    for path in [
        "/api/v1/billing/wallet/edges",
        "/api/v1/billing/wallet/entries",
    ] {
        for token in [None, Some("viewer-token"), Some("admin-token")] {
            let (status, _, _) = call(&f.router, "GET", path, token, None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path} with {token:?}");
        }
    }

    let (status, edges, raw_edges) = call(
        &f.router,
        "GET",
        "/api/v1/billing/wallet/edges",
        Some(&wallet_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(edges["owner_id"], "owner-portal");
    let list = edges["edges"].as_array().unwrap();
    assert_eq!(list.len(), 1, "only the owner's own edge is listed");
    let only = &list[0];
    assert_eq!(only["edge_id"], edge.as_str());
    assert_eq!(only["active"], true);
    assert_eq!(only["agreement_version"], "residential-edge-v1");
    // Eligibility is masked and contains no raw egress IP.
    assert_eq!(only["eligibility"]["egress_ip"], "203.0.113.0/24");
    assert!(only["eligibility"]["status"].is_string());
    // Operator-only fields never reach the wallet scope.
    for hidden in [
        "accepted_by",
        "revoked_by",
        "revoke_reason",
        "manual_override",
        other_edge.as_str(),
        "203.0.113.10",
    ] {
        assert!(!raw_edges.contains(hidden), "leaked {hidden}");
    }

    let (status, entries, raw_entries) = call(
        &f.router,
        "GET",
        "/api/v1/billing/wallet/entries?limit=1",
        Some(&wallet_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(entries["account_id"], "provider:owner-portal");
    assert_eq!(entries["limit"], 1);
    assert!(entries["total"].as_u64().unwrap() >= 1);
    let rows = entries["entries"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0]["kind"].is_string() && rows[0]["amount"].is_i64());
    assert_eq!(rows[0]["edge_id"], edge.as_str());
    for hidden in ["credential_hash", "trace_id", "rate_id", "trace-portal"] {
        assert!(!raw_entries.contains(hidden), "leaked {hidden}");
    }
    // Out-of-range limits are clamped to the wallet maximum.
    let (status, clamped, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/wallet/entries?limit=1000",
        Some(&wallet_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(clamped["limit"], 200);

    // Self-revoked edges stay visible as inactive with revoked_ts_ms.
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/wallet/revoke",
        Some(&wallet_token),
        Some(json!({"edge_id": edge, "reason": "portal test"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, edges, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/wallet/edges",
        Some(&wallet_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let only = &edges["edges"][0];
    assert_eq!(only["active"], false);
    assert!(only["revoked_ts_ms"].as_u64().is_some());
}

#[tokio::test]
async fn join_terms_are_public_and_report_the_current_versions() {
    let f = fixture(Arc::new(StaticAuditSource::default()));
    let (status, terms, raw) =
        call(&f.router, "GET", "/api/v1/billing/join/terms", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(terms["agreement_version"], "residential-edge-v1");
    assert_eq!(terms["terms_version"], "residential-use-v1");
    assert!(!raw.contains("token"));

    // The reported terms version follows the live compliance policy, so the
    // consent screen cannot show a stale compile-time label.
    let (status, _, _) = call(
        &f.router,
        "PUT",
        "/api/v1/billing/compliance/policy",
        Some("admin-token"),
        Some(json!({
            "require_verification": false,
            "terms_version": "residential-use-v2",
            "blocked_domains": []
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, terms, _) = call(&f.router, "GET", "/api/v1/billing/join/terms", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(terms["terms_version"], "residential-use-v2");
}
