//! Phase A acceptance tests for the unified account system
//! (`docs/specs/account-system-design.md`): join-created accounts, `dev-`
//! credentials, one-time `pair-` codes, `acc-` sessions, legacy `wlt-` claim,
//! device-scoped revoke and contact/appeal/close self-service. Ordinary users
//! never see an OTP, a password or a registration form.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use meow_billing::api::{
    account_router, billing_ingest_router, billing_join_router, billing_router, BillingApiState,
    BillingAudit, BillingAuditRecord, BillingAuth, BillingEdgeAuthenticity, BillingEdgeOwnership,
    BillingIngestAuth, BillingIngestState, BillingPricingControl, BillingPrincipal,
    BillingRiskControl, BillingRole, EdgeOwnerError, EdgeOwnershipChange, EdgeOwnershipView,
    PricingControlError, RiskControlError, StaticAuditSource, DEFAULT_TRANSFER_POLICY,
};
use meow_billing::{
    default_reserve_points, hash_contact, hash_invite_code, utc_date, AccountState, AccountStore,
    AuthenticityError, AuthenticityPolicy, BillingEvent, DeviceCredential, EdgeAuthenticityStore,
    EdgeEligibilityView, EligibilityEvent, EligibilityStatus, EntryKind, IdentityGraph,
    IdentityLink, Invite, InviteBootstrap, InviteStore, Ledger, MemoryAccountStore,
    MemoryInviteStore, MemoryLedger, NetworkDirectory, NewRateCard, PairingCode, PricingSnapshot,
    ProviderQuality, RateCard, RateTable, RiskPolicy, TransferPolicy,
    CURRENT_PLATFORM_TERMS_VERSION, MAX_CONSUMER_CREDENTIALS,
};
use meow_common::consumer_auth::{self, hash_inbound_proxy_pass, verify_consumer_auth};
use serde_json::{json, Value};
use tower::ServiceExt;

const EDGE1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const EDGE2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const EDGE3: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const GATEWAY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECRET: [u8; 32] = [0x5a; 32];

struct TestAuth;

impl BillingAuth for TestAuth {
    fn authenticate(&self, token: &str) -> Option<BillingPrincipal> {
        let role = match token {
            "viewer-token" => BillingRole::Viewer,
            "admin-token" => BillingRole::Admin,
            _ => return None,
        };
        Some(BillingPrincipal {
            id: "operator-1".into(),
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
struct TestOwnership(Mutex<Vec<EdgeOwnershipView>>);

impl TestOwnership {
    fn bind(&self, edge_id: &str, owner_id: &str) {
        self.0.lock().unwrap().push(EdgeOwnershipView {
            edge_id: edge_id.into(),
            owner_id: owner_id.into(),
            agreement_version: "residential-edge-v1".into(),
            accepted_ts_ms: 1,
            accepted_by: "test".into(),
            active: true,
            revoked_ts_ms: None,
            revoked_by: None,
            revoke_reason: None,
        });
    }
}

impl BillingEdgeOwnership for TestOwnership {
    fn bind(
        &self,
        edge_id: &str,
        owner_id: &str,
        _agreement_version: &str,
        _actor: &str,
        _ts_ms: u64,
    ) -> Result<EdgeOwnershipView, EdgeOwnerError> {
        self.bind(edge_id, owner_id);
        Ok(self.0.lock().unwrap().last().unwrap().clone())
    }

    fn revoke(
        &self,
        edge_id: &str,
        actor: &str,
        reason: &str,
        ts_ms: u64,
    ) -> Result<EdgeOwnershipView, EdgeOwnerError> {
        let mut edges = self.0.lock().unwrap();
        let edge = edges
            .iter_mut()
            .find(|e| e.edge_id == edge_id && e.active)
            .ok_or(EdgeOwnerError::NotFound)?;
        edge.active = false;
        edge.revoked_ts_ms = Some(ts_ms);
        edge.revoked_by = Some(actor.into());
        edge.revoke_reason = Some(reason.into());
        Ok(edge.clone())
    }

    fn get(&self, edge_id: &str) -> Option<EdgeOwnershipView> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .find(|e| e.edge_id == edge_id)
            .cloned()
    }

    fn list(&self) -> Vec<EdgeOwnershipView> {
        self.0.lock().unwrap().clone()
    }

    fn history(&self, _edge_id: &str) -> Vec<EdgeOwnershipChange> {
        vec![]
    }

    fn authorized(&self) -> Vec<EdgeOwnershipView> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.active)
            .cloned()
            .collect()
    }
}

struct TestIngestAuth;

impl BillingIngestAuth for TestIngestAuth {
    fn authenticate(&self, token: &str) -> bool {
        token == "ingest-token"
    }
}

#[derive(Default)]
struct TestRiskControl {
    scans: AtomicU64,
    graph: Arc<IdentityGraph>,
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
            .map_err(|e| match e {
                meow_billing::IdentityError::Invalid(msg) => RiskControlError::Invalid(msg),
                meow_billing::IdentityError::Conflict => RiskControlError::Conflict,
                meow_billing::IdentityError::NotFound => RiskControlError::NotFound,
            })
    }

    fn unlink(
        &self,
        subject_id: &str,
        kind: &str,
        value: &str,
    ) -> Result<IdentityLink, RiskControlError> {
        self.graph
            .unlink(subject_id, kind, value)
            .map_err(|e| match e {
                meow_billing::IdentityError::Invalid(msg) => RiskControlError::Invalid(msg),
                meow_billing::IdentityError::Conflict => RiskControlError::Conflict,
                meow_billing::IdentityError::NotFound => RiskControlError::NotFound,
            })
    }

    fn list(&self) -> Vec<IdentityLink> {
        self.scans.fetch_add(1, Ordering::Relaxed);
        self.graph.list()
    }
}

struct TestPricing;

impl BillingPricingControl for TestPricing {
    fn snapshot(&self) -> PricingSnapshot {
        PricingSnapshot::default()
    }
    fn get(&self, _version: u32) -> Option<RateCard> {
        None
    }
    fn create(
        &self,
        _request: &NewRateCard,
        _actor: &str,
        _ts_ms: u64,
    ) -> Result<RateCard, PricingControlError> {
        Err(PricingControlError::Invalid("read-only fixture".into()))
    }
    fn update(
        &self,
        _version: u32,
        _request: &NewRateCard,
        _ts_ms: u64,
    ) -> Result<RateCard, PricingControlError> {
        Err(PricingControlError::Invalid("read-only fixture".into()))
    }
    fn delete(&self, _version: u32, _ts_ms: u64) -> Result<RateCard, PricingControlError> {
        Err(PricingControlError::Invalid("read-only fixture".into()))
    }
    fn set_tier(
        &self,
        _credential_hash: &str,
        _tier: Option<&str>,
    ) -> Result<(), PricingControlError> {
        Ok(())
    }
    fn set_region(&self, _edge_id: &str, _region: Option<&str>) -> Result<(), PricingControlError> {
        Ok(())
    }
    fn set_quality(
        &self,
        _edge_id: &str,
        _quality: Option<ProviderQuality>,
    ) -> Result<(), PricingControlError> {
        Ok(())
    }
}

struct TestAuthenticity {
    inner: EdgeAuthenticityStore,
}

impl TestAuthenticity {
    fn new() -> Self {
        Self {
            inner: EdgeAuthenticityStore::permissive(Arc::new(NetworkDirectory::default())),
        }
    }
}

impl BillingEdgeAuthenticity for TestAuthenticity {
    fn unique_geo_ip(&self, edge_id: &str, ip: std::net::IpAddr) -> bool {
        self.inner.unique_geo_ip(edge_id, ip)
    }

    fn policy(&self) -> AuthenticityPolicy {
        self.inner.policy()
    }
    fn record(&self, edge_id: &str) -> Option<EdgeEligibilityView> {
        self.inner.record(edge_id)
    }
    fn records(&self) -> Vec<EdgeEligibilityView> {
        self.inner.records()
    }
    fn terms(&self, edge_id: &str) -> Option<meow_billing::TermsAcceptance> {
        self.inner.terms(edge_id)
    }
    fn history(&self, edge_id: Option<&str>) -> Vec<EligibilityEvent> {
        self.inner.history(edge_id)
    }
    fn is_eligible(&self, edge_id: &str) -> bool {
        self.inner.is_eligible(edge_id)
    }
    fn report(
        &self,
        edge_id: &str,
        egress_ip: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<EdgeEligibilityView, meow_billing::api::AuthenticityControlError> {
        self.inner
            .report(edge_id, egress_ip, actor, ts_ms)
            .map_err(|e| match e {
                AuthenticityError::Invalid(msg) => {
                    meow_billing::api::AuthenticityControlError::Invalid(msg)
                }
                AuthenticityError::NotFound => {
                    meow_billing::api::AuthenticityControlError::NotFound
                }
            })
    }
    fn review(
        &self,
        edge_id: &str,
        decision: EligibilityStatus,
        reason: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<EdgeEligibilityView, meow_billing::api::AuthenticityControlError> {
        self.inner
            .review(edge_id, decision, reason, actor, ts_ms)
            .map_err(|e| match e {
                AuthenticityError::Invalid(msg) => {
                    meow_billing::api::AuthenticityControlError::Invalid(msg)
                }
                AuthenticityError::NotFound => {
                    meow_billing::api::AuthenticityControlError::NotFound
                }
            })
    }
    fn accept_terms(
        &self,
        edge_id: &str,
        version: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<meow_billing::TermsAcceptance, meow_billing::api::AuthenticityControlError> {
        self.inner
            .accept_terms(edge_id, version, actor, ts_ms)
            .map_err(|e| match e {
                AuthenticityError::Invalid(msg) => {
                    meow_billing::api::AuthenticityControlError::Invalid(msg)
                }
                AuthenticityError::NotFound => {
                    meow_billing::api::AuthenticityControlError::NotFound
                }
            })
    }
    fn revoke_terms(
        &self,
        edge_id: &str,
        reason: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<meow_billing::TermsAcceptance, meow_billing::api::AuthenticityControlError> {
        self.inner
            .revoke_terms(edge_id, actor, reason, ts_ms)
            .map_err(|e| match e {
                AuthenticityError::Invalid(msg) => {
                    meow_billing::api::AuthenticityControlError::Invalid(msg)
                }
                AuthenticityError::NotFound => {
                    meow_billing::api::AuthenticityControlError::NotFound
                }
            })
    }
    fn set_policy(
        &self,
        policy: &AuthenticityPolicy,
        actor: &str,
        ts_ms: u64,
    ) -> Result<AuthenticityPolicy, meow_billing::api::AuthenticityControlError> {
        self.inner
            .set_policy(policy.clone(), actor, ts_ms)
            .map_err(|e| match e {
                AuthenticityError::Invalid(msg) => {
                    meow_billing::api::AuthenticityControlError::Invalid(msg)
                }
                AuthenticityError::NotFound => {
                    meow_billing::api::AuthenticityControlError::NotFound
                }
            })
    }
}

struct Fixture {
    router: Router,
    state: BillingApiState,
    accounts: Arc<MemoryAccountStore>,
    invites: Arc<MemoryInviteStore>,
    ownership: Arc<TestOwnership>,
    audit: Arc<TestAudit>,
    ledger: Arc<Ledger>,
    risk: Arc<TestRiskControl>,
}

fn fixture() -> Fixture {
    fixture_with_experience(|_| {})
}

fn fixture_with_experience(
    patch: impl FnOnce(&mut meow_billing::api::AccountExperienceConfig),
) -> Fixture {
    fixture_with_secret(SECRET, patch)
}

fn fixture_with_secret(
    account_secret: [u8; 32],
    patch: impl FnOnce(&mut meow_billing::api::AccountExperienceConfig),
) -> Fixture {
    let accounts = Arc::new(MemoryAccountStore::new());
    let invites = Arc::new(MemoryInviteStore::new());
    let ownership = Arc::new(TestOwnership::default());
    let audit = Arc::new(TestAudit::default());
    let authenticity = Arc::new(TestAuthenticity::new());
    // Share one identity graph between the risk bridge and the ledger so
    // self-service credential bindings actually drive `same_subject` checks.
    let identity_graph = Arc::new(IdentityGraph::new());
    let risk = Arc::new(TestRiskControl {
        scans: AtomicU64::new(0),
        graph: Arc::clone(&identity_graph),
    });
    let ledger = Arc::new(
        Ledger::with_store_and_risk_and_rates(
            Box::new(MemoryLedger::default()),
            RiskPolicy::default(),
            identity_graph,
            Arc::new(RateTable::new()),
        )
        .unwrap(),
    );
    let mut experience = meow_billing::api::AccountExperienceConfig::default();
    patch(&mut experience);
    let state = BillingApiState {
        ledger: Arc::clone(&ledger),
        auth: Arc::new(TestAuth),
        audit: Arc::clone(&audit) as Arc<dyn BillingAudit>,
        audit_source: Arc::new(StaticAuditSource::default()),
        ownership: Arc::clone(&ownership) as Arc<dyn BillingEdgeOwnership>,
        risk: Arc::clone(&risk) as Arc<dyn BillingRiskControl>,
        pricing: Arc::new(TestPricing) as Arc<dyn BillingPricingControl>,
        authenticity: Arc::clone(&authenticity) as Arc<dyn BillingEdgeAuthenticity>,
        invites: Arc::clone(&invites) as Arc<dyn InviteStore>,
        accounts: Arc::clone(&accounts) as Arc<dyn AccountStore>,
        account_secret,
        transfer_policy: DEFAULT_TRANSFER_POLICY,
        max_consumer_credentials: MAX_CONSUMER_CREDENTIALS,
        consumption_enabled: true,
        portal: Arc::new(parking_lot::RwLock::new(
            meow_billing::PortalConfig::from_experience(
                experience.portal_endpoint.clone(),
                experience.portal_port,
            ),
        )),
        portal_file: None,
        experience,
    };
    let ingest_state = BillingIngestState {
        ledger: Arc::clone(&ledger),
        auth: Arc::new(TestIngestAuth),
        ownership: Arc::clone(&ownership) as Arc<dyn BillingEdgeOwnership>,
        authenticity: Arc::clone(&authenticity) as Arc<dyn BillingEdgeAuthenticity>,
        audit: Arc::clone(&audit) as Arc<dyn BillingAudit>,
        accounts: Arc::clone(&accounts) as Arc<dyn AccountStore>,
    };
    Fixture {
        router: billing_router(state.clone())
            .merge(billing_join_router(state.clone()))
            .merge(account_router(state.clone()))
            .merge(billing_ingest_router(ingest_state)),
        state,
        accounts,
        invites,
        ownership,
        audit,
        ledger,
        risk,
    }
}

async fn call(
    router: &Router,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value, String) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    builder = builder.header(header::CONTENT_TYPE, "application/json");
    let req = builder
        .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let _text = String::from_utf8_lossy(&bytes).into_owned();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value, set_cookie)
}

fn next_invite_code() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    format!("inv-{:036x}", SEQ.fetch_add(1, Ordering::Relaxed))
}

fn fresh_invite(code: &str, owner_id: &str, subject_id: &str) -> Invite {
    Invite {
        own_device: false,
        android_binding: false,
        code_hash: hash_invite_code(code),
        owner_id: owner_id.into(),
        subject_id: subject_id.into(),
        credential_hash: None,
        account_id: None,
        edge_id: None,
        bootstrap: InviteBootstrap {
            gateway_id: GATEWAY.into(),
            relay_urls: vec![],
            tos_url: None,
            consent_text: None,
        },
        agreement_version: "residential-edge-v1".into(),
        created_ts_ms: 1,
        expires_ts_ms: u64::MAX,
        max_uses: 10,
        uses: 0,
        revoked_ts_ms: None,
        revoked_reason: None,
        joined_edges: vec![],
        report_tokens: vec![],
        wallet_token_hash: None,
    }
}

fn legacy_invite(owner_id: &str, subject_id: &str, wallet_token: &str) -> Invite {
    let mut invite = fresh_invite(
        "inv-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        owner_id,
        subject_id,
    );
    invite.uses = 1;
    invite.joined_edges = vec![EDGE1.into(), EDGE2.into()];
    invite.wallet_token_hash = Some(hash_invite_code(wallet_token));
    invite
}

async fn join_fresh(f: &Fixture, endpoint_id: &str, owner_id: &str) -> Value {
    let invite_code = next_invite_code();
    f.invites
        .insert(fresh_invite(
            &invite_code,
            owner_id,
            &format!("subj:{owner_id}"),
        ))
        .unwrap();
    let (status, joined, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/join",
        None,
        None,
        Some(json!({
            "invite_code": invite_code,
            "endpoint_id": endpoint_id,
            "egress_ip": "203.0.113.10",
            "owner_consent": "self-owned",
            "accepts_tos": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "join failed: {joined}");
    joined
}

async fn mint_pair_code(f: &Fixture, bearer: &str) -> String {
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/pairing-codes",
        Some(bearer),
        None,
        Some(json!({ "label": "browser" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "pairing code failed: {body}");
    assert!(body["qr_rows"]
        .as_array()
        .is_some_and(|rows| rows.len() >= 21));
    body["pairing_code"].as_str().unwrap().to_owned()
}

async fn pair(f: &Fixture, code: &str) -> (String, String) {
    let (status, body, set_cookie) = call(
        &f.router,
        "POST",
        "/api/v1/account/pair",
        None,
        None,
        Some(json!({ "pairing_code": code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "pair failed: {body}");
    let access = body["access_token"].as_str().unwrap().to_owned();
    let refresh = set_cookie
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("meow_rfr=")
        .to_owned();
    (access, format!("meow_rfr={refresh}"))
}

#[tokio::test]
async fn join_device_credential_and_one_time_pairing_code_session() {
    let f = fixture();
    let (status, terms, _) =
        call(&f.router, "GET", "/api/v1/account/terms", None, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(terms["terms_version"], CURRENT_PLATFORM_TERMS_VERSION);

    let joined = join_fresh(&f, EDGE1, "owner-a").await;
    let device_token = joined["device_token"].as_str().unwrap().to_owned();
    let account_id = joined["account_id"].as_str().unwrap().to_owned();
    assert!(device_token.starts_with("dev-"));
    assert!(!account_id.is_empty());
    assert_eq!(joined["owner_id"], "owner-a");
    assert_eq!(joined["subject_id"], "subj:owner-a");
    assert!(f.accounts.snapshot().find_by_owner("owner-a").is_some());

    // The device credential works on wallet endpoints with its owner's scope.
    let (status, summary, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/wallet/summary",
        Some(&device_token),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(summary["owner_id"], "owner-a");

    // Operator RBAC tokens are never accepted on public account endpoints.
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/pairing-codes",
        Some("admin-token"),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/me",
        Some("admin-token"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let code = mint_pair_code(&f, &device_token).await;
    assert!(code.starts_with("pair-"));
    let (access, cookie) = pair(&f, &code).await;
    assert!(access.starts_with("acc-"));
    assert!(cookie.starts_with("meow_rfr=rfr-"));

    // Single use: replaying the same code is rejected.
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/pair",
        None,
        None,
        Some(json!({ "pairing_code": code })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_pairing_code");

    // An expired (but unused) code is also rejected.
    let expired = "pair-expired";
    f.accounts
        .update(&mut |state: &mut AccountState| {
            state.pairing_codes.push(PairingCode {
                code_hash: hash_invite_code(expired),
                account_id: account_id.clone(),
                owner_id: "owner-a".into(),
                subject_id: "subj:owner-a".into(),
                created_ts_ms: 1,
                expires_ts_ms: 2,
                used_ts_ms: None,
                issued_by_device_id: None,
            });
            Ok(())
        })
        .unwrap();
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/pair",
        None,
        None,
        Some(json!({ "pairing_code": expired })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, me, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/me",
        Some(&access),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["account_id"], account_id);
    assert_eq!(me["owner_id"], "owner-a");
    assert_eq!(me["must_accept_terms"], false);

    // Session rotation and logout.
    let (status, refreshed, new_cookie) = call(
        &f.router,
        "POST",
        "/api/v1/account/refresh",
        None,
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let access2 = refreshed["access_token"].as_str().unwrap().to_owned();
    assert_ne!(access, access2);
    assert_ne!(cookie, new_cookie.split(';').next().unwrap());
    assert!(new_cookie.contains("HttpOnly") && new_cookie.contains("Secure"));
    let (status, _, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/me",
        Some(&access),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/logout",
        None,
        Some(new_cookie.split(';').next().unwrap()),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/me",
        Some(&access2),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // At most MAX_ACTIVE_PAIRING_CODES unused codes can be outstanding.
    for _ in 0..5 {
        assert!(mint_pair_code(&f, &device_token).await.starts_with("pair-"));
    }
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/pairing-codes",
        Some(&device_token),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn legacy_wallet_pair_claim_and_device_scoped_revoke() {
    let f = fixture();
    let legacy_wlt = "wlt-111111111111111111111111111111111111";
    f.invites
        .insert(legacy_invite("owner-legacy", "subj-legacy", legacy_wlt))
        .unwrap();
    f.ownership.bind(EDGE1, "owner-legacy");
    f.ownership.bind(EDGE2, "owner-legacy");

    // Legacy wallet token still works and can mint a pairing code.
    let (status, summary, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/wallet/summary",
        Some(legacy_wlt),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(summary["owner_id"], "owner-legacy");
    let code = mint_pair_code(&f, legacy_wlt).await;
    let (access, _) = pair(&f, &code).await;

    let (status, claimed, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/claim",
        Some(&access),
        None,
        Some(json!({ "wallet_token": legacy_wlt })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(claimed["owner_id"], "owner-legacy");
    assert_eq!(claimed["subject_id"], "subj-legacy");
    let (status, me, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/me",
        Some(&access),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["claimed"], true);

    // A different account cannot claim the same legacy owner.
    let joined = join_fresh(&f, EDGE3, "owner-other").await;
    let dev_other = joined["device_token"].as_str().unwrap();
    let other_code = mint_pair_code(&f, dev_other).await;
    let (other_access, _) = pair(&f, &other_code).await;
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/claim",
        Some(&other_access),
        None,
        Some(json!({ "wallet_token": legacy_wlt })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // dev- credential may only revoke its own edge; acc- may revoke any owned edge.
    let account_id = me["account_id"].as_str().unwrap().to_owned();
    let dev_token = "dev-222222222222222222222222222222222222";
    f.accounts
        .update(&mut |state: &mut AccountState| {
            state.devices.push(DeviceCredential {
                device_id: "dev-1".into(),
                account_id: account_id.clone(),
                owner_id: "owner-legacy".into(),
                edge_id: Some(EDGE1.into()),
                label: "laptop".into(),
                token_hash: hash_invite_code(dev_token),
                created_ts_ms: 1,
                last_seen_ts_ms: 1,
                revoked_ts_ms: None,
            });
            Ok(())
        })
        .unwrap();
    let (status, _, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/wallet/entries",
        Some(dev_token),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/wallet/revoke",
        Some(dev_token),
        None,
        Some(json!({ "edge_id": EDGE2 })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "device cannot revoke another edge");
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/wallet/revoke",
        Some(dev_token),
        None,
        Some(json!({ "edge_id": EDGE1 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/wallet/revoke",
        Some(&access),
        None,
        Some(json!({ "edge_id": EDGE2 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // RBAC tokens stay rejected on wallet endpoints.
    for path in [
        "/api/v1/billing/wallet/summary",
        "/api/v1/billing/wallet/edges",
        "/api/v1/billing/wallet/entries",
    ] {
        let (status, _, _) = call(&f.router, "GET", path, Some("admin-token"), None, None).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "RBAC token accepted on {path}"
        );
    }
    assert!(f
        .audit
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|r| r.action == "billing.account.claim"));
    assert!(!format!("{:?}", *f.audit.0.lock().unwrap()).contains(legacy_wlt));
}

#[tokio::test]
async fn contacts_are_optional_hints_appeals_and_account_close() {
    let f = fixture();
    let joined = join_fresh(&f, EDGE1, "owner-a").await;
    let code = mint_pair_code(&f, joined["device_token"].as_str().unwrap()).await;
    let (access, _) = pair(&f, &code).await;

    // No OTP / code: contacts are stored as optional, unverified notice hints.
    let (status, added, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/contacts",
        Some(&access),
        None,
        Some(json!({ "channel": "email", "contact": "first@example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "contact add failed: {added}");
    assert_eq!(added["contact"]["masked"], "f***@example.com");
    assert_eq!(added["contact"]["verified"], false);
    let first_id = added["contact"]["contact_id"].as_str().unwrap().to_owned();

    // The same contact may not attach to a second account (no auto-merge).
    let joined_b = join_fresh(&f, EDGE2, "owner-b").await;
    let code_b = mint_pair_code(&f, joined_b["device_token"].as_str().unwrap()).await;
    let (access_b, _) = pair(&f, &code_b).await;
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/contacts",
        Some(&access_b),
        None,
        Some(json!({ "channel": "email", "contact": "FIRST@example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, me, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/me",
        Some(&access),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !me.to_string().contains("first@example.com"),
        "contact must be masked"
    );

    // Since contacts are not login factors, the last one can be deleted.
    let (status, _, _) = call(
        &f.router,
        "DELETE",
        &format!("/api/v1/account/contacts/{first_id}"),
        Some(&access),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/appeals",
        Some(&access),
        None,
        Some(json!({ "kind": "eligibility", "detail": "出口分类似乎有误" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, appeals, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/appeals",
        Some(&access),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(appeals["appeals"].as_array().unwrap().len(), 1);
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/appeals",
        Some(&access),
        None,
        Some(json!({ "kind": "invalid", "detail": "x" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Closing revokes sessions, devices and pending pairing codes, and erases
    // contact hints; no OTP challenge state exists anywhere.
    let pending_code = mint_pair_code(&f, joined["device_token"].as_str().unwrap()).await;
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/close",
        Some(&access),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/me",
        Some(&access),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/pair",
        None,
        None,
        Some(json!({ "pairing_code": pending_code })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let snap = f.accounts.snapshot();
    let account_id = joined["account_id"].as_str().unwrap();
    assert!(snap
        .sessions
        .iter()
        .filter(|s| s.account_id == account_id)
        .all(|s| s.revoked_ts_ms.is_some()));
    assert!(snap
        .devices
        .iter()
        .filter(|d| d.account_id == account_id)
        .all(|d| d.revoked_ts_ms.is_some()));
    let account = snap
        .accounts
        .iter()
        .find(|a| a.account_id == account_id)
        .unwrap();
    assert!(account.contacts.is_empty());
    assert!(!account
        .contacts
        .iter()
        .any(|c| c.contact_hash == hash_contact(&SECRET, "email", "first@example.com")));
}

#[tokio::test]
async fn refresh_rejects_cross_origin_cookie_requests() {
    let f = fixture();
    let owner_id = "owner-origin";
    let invite_code = next_invite_code();
    f.invites
        .insert(fresh_invite(
            &invite_code,
            owner_id,
            &format!("subj:{owner_id}"),
        ))
        .unwrap();
    let joined = join_fresh(&f, EDGE1, owner_id).await;
    let device_token = joined["device_token"].as_str().unwrap().to_owned();
    let pair_code = mint_pair_code(&f, &device_token).await;
    let (status, paired, set_cookie) = call(
        &f.router,
        "POST",
        "/api/v1/account/pair",
        None,
        None,
        Some(json!({ "pairing_code": pair_code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cookie = set_cookie.split(';').next().unwrap().to_owned();

    let resp = f
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/account/refresh")
                .header(header::HOST, "portal.example.com")
                .header(header::ORIGIN, "https://evil.example.com")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = f
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/account/refresh")
                .header(header::HOST, "portal.example.com")
                .header(header::ORIGIN, "https://portal.example.com")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(paired["access_token"].as_str().unwrap().starts_with("acc-"));
}

#[tokio::test]
async fn invite_can_directly_attribute_an_existing_account() {
    let f = fixture();
    let owner_id = "owner-direct";
    let subject_id = format!("subj:{owner_id}");
    let first = join_fresh(&f, EDGE1, owner_id).await;
    let account_id = first["account_id"].as_str().unwrap().to_owned();
    let bootstrap = json!({ "gateway_id": GATEWAY, "relay_urls": [] });

    let (status, err_body, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/invites",
        Some("admin-token"),
        None,
        Some(json!({
            "owner_id": owner_id,
            "subject_id": "subj:someone-else",
            "account_id": account_id,
            "bootstrap": bootstrap,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err_body["error"], "account_owner_mismatch");

    let (status, issued, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/invites",
        Some("admin-token"),
        None,
        Some(json!({
            "owner_id": owner_id,
            "subject_id": subject_id,
            "account_id": account_id,
            "bootstrap": bootstrap,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(issued["invite"]["account_id"], account_id);
    let invite_code = issued["invite_code"].as_str().unwrap().to_owned();

    let (status, joined, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/join",
        None,
        None,
        Some(json!({
            "invite_code": invite_code,
            "endpoint_id": EDGE2,
            "owner_consent": "self-owned",
            "accepts_tos": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(joined["account_id"], account_id);
    assert_eq!(joined["owner_id"], owner_id);
    assert!(joined["device_token"].as_str().unwrap().starts_with("dev-"));

    let snap = f.accounts.snapshot();
    assert_eq!(snap.accounts.len(), 1);
    assert_eq!(snap.accounts[0].account_id, account_id);
    assert_eq!(
        snap.devices
            .iter()
            .filter(|d| d.account_id == account_id && d.revoked_ts_ms.is_none())
            .count(),
        2
    );

    let second_device = joined["device_token"].as_str().unwrap();
    let pair_code = mint_pair_code(&f, second_device).await;
    let (status, paired, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/pair",
        None,
        None,
        Some(json!({ "pairing_code": pair_code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(paired["account_id"], account_id);
}

#[tokio::test]
async fn operator_reviews_accounts_devices_and_appeals_with_audit() {
    let f = fixture();
    let owner_id = "owner-review";
    let joined = join_fresh(&f, EDGE1, owner_id).await;
    let account_id = joined["account_id"].as_str().unwrap().to_owned();
    let device_token = joined["device_token"].as_str().unwrap().to_owned();
    let pair_code = mint_pair_code(&f, &device_token).await;
    let (_, paired, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/pair",
        None,
        None,
        Some(json!({ "pairing_code": pair_code })),
    )
    .await;
    let access = paired["access_token"].as_str().unwrap();

    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/contacts",
        Some(access),
        None,
        Some(json!({ "channel": "email", "contact": "review@example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/appeals",
        Some(access),
        None,
        Some(json!({ "kind": "recovery", "detail": "lost old device" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/user-accounts",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, listing, text) = call(
        &f.router,
        "GET",
        "/api/v1/billing/user-accounts",
        Some("viewer-token"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listing["total"], 1);
    let acc = &listing["accounts"][0];
    assert_eq!(acc["account_id"], account_id);
    assert_eq!(acc["owner_id"], owner_id);
    assert_eq!(acc["contacts"][0]["masked"], "r***@example.com");
    assert_eq!(acc["devices"].as_array().unwrap().len(), 1);
    assert_eq!(acc["active_sessions"], 1);
    assert_eq!(acc["active_pairing_codes"], 0);
    assert_eq!(acc["open_appeals"], 1);
    assert!(
        !text.contains("review@example.com"),
        "contact plaintext leaked"
    );
    assert!(!text.contains("contact_hash"), "contact digest leaked");
    assert!(!text.contains("token_hash"), "token digest leaked");

    let (status, appeals, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/appeals?status=open",
        Some("viewer-token"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ticket_id = appeals["appeals"][0]["ticket_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(appeals["appeals"][0]["owner_id"], owner_id);

    // Viewer cannot resolve appeals or revoke device credentials.
    let (status, _, _) = call(
        &f.router,
        "POST",
        &format!("/api/v1/billing/appeals/{ticket_id}/resolve"),
        Some("viewer-token"),
        None,
        Some(json!({ "status": "resolved", "resolution": "verified" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = call(
        &f.router,
        "POST",
        &format!("/api/v1/billing/appeals/{ticket_id}/resolve"),
        Some("admin-token"),
        None,
        Some(json!({ "status": "resolved", "resolution": "已核验设备归属" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(
        &f.router,
        "POST",
        &format!("/api/v1/billing/appeals/{ticket_id}/resolve"),
        Some("admin-token"),
        None,
        Some(json!({ "status": "rejected", "resolution": "重复结案" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let device_id = acc["devices"][0]["device_id"].as_str().unwrap().to_owned();
    let (status, _, _) = call(
        &f.router,
        "DELETE",
        &format!("/api/v1/billing/user-accounts/{account_id}/devices/{device_id}"),
        Some("admin-token"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(f.accounts.snapshot().devices[0].revoked_ts_ms.is_some());

    let audit = f.audit.0.lock().unwrap();
    assert!(audit
        .iter()
        .any(|r| r.action == "billing.account.appeal.resolve"));
    assert!(audit
        .iter()
        .any(|r| r.action == "billing.account.device.revoke" && r.target == device_id));
    assert!(!format!("{:?}", *audit).contains("review@example.com"));
}

async fn settle_ingest(
    f: &Fixture,
    trace_id: &str,
    credential_hash: &str,
    edge_id: &str,
    start_ts_ms: u64,
    billable_bytes: u64,
) {
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/ingest/reserve",
        Some("ingest-token"),
        None,
        Some(json!({
            "trace_id": trace_id,
            "credential_hash": credential_hash,
            "hold": default_reserve_points(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "reserve failed: {body}");
    let event = BillingEvent {
        trace_id: trace_id.into(),
        start_ts_ms,
        end_ts_ms: start_ts_ms + 1,
        credential_hash: credential_hash.into(),
        edge_id: edge_id.into(),
        outcome: "established".into(),
        bytes_out: billable_bytes / 2,
        bytes_in: billable_bytes / 2,
        billable_bytes,
    };
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/ingest/finalize",
        Some("ingest-token"),
        None,
        Some(serde_json::to_value(event).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "finalize failed: {body}");
}

#[tokio::test]
async fn unified_wallet_and_consumer_credential_self_issue() {
    let f = fixture();
    let joined = join_fresh(&f, EDGE1, "owner-u1").await;
    let dev = joined["device_token"].as_str().unwrap().to_owned();
    let code = mint_pair_code(&f, &dev).await;
    let (acc, rfr) = pair(&f, &code).await;

    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&acc),
        None,
        Some(json!({ "credential_hash": "plain-secret" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_credential_hash");

    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&acc),
        None,
        Some(json!({ "label": "daily" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "issue failed: {body}");
    let cred_self = body["credential_hash"].as_str().unwrap().to_owned();
    assert!(cred_self.starts_with("cred_"));
    assert_eq!(body["source"], "self_issued");
    assert_eq!(body["subject_id"], "subj:owner-u1");

    let cred_bound = "cred_12345678";
    for _ in 0..2 {
        let (status, body, _) = call(
            &f.router,
            "POST",
            "/api/v1/account/credentials",
            Some(&acc),
            None,
            Some(json!({ "credential_hash": cred_bound, "label": "platform" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "bind failed: {body}");
        assert_eq!(body["source"], "bound");
    }
    let (status, body, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/credentials",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let creds = body["credentials"].as_array().unwrap();
    assert_eq!(creds.len(), 2);
    assert!(creds.iter().all(|c| c["subject_linked"] == true));

    f.risk
        .graph
        .link("subj:other", "credential", "cred_aaaaaaaa", "test", 1)
        .unwrap();
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&acc),
        None,
        Some(json!({ "credential_hash": "cred_aaaaaaaa" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "credential_subject_conflict");

    f.ledger.link_edge(EDGE1, "owner-u1");
    for cred in [cred_self.as_str(), cred_bound, "cred_99999999"] {
        f.ledger
            .adjust(&format!("consumer:{cred}"), 10000, "test grant", 1)
            .unwrap();
    }
    settle_ingest(
        &f,
        "trace-u1-ext",
        "cred_99999999",
        EDGE1,
        10,
        10 * 1024 * 1024,
    )
    .await;
    settle_ingest(&f, "trace-u1-self", &cred_self, EDGE1, 20, 10 * 1024 * 1024).await;

    let (status, wallet, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/wallet?limit=50",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "wallet failed: {wallet}");
    assert_eq!(wallet["subject_id"], "subj:owner-u1");
    assert_eq!(wallet["providers"].as_array().unwrap().len(), 1);
    assert!(wallet["providers"][0]["total_earned"].as_i64().unwrap() > 0);
    let consumers = wallet["consumers"].as_array().unwrap();
    assert_eq!(consumers.len(), 2);
    assert!(consumers.iter().any(|c| c["credential_hash"] == cred_self));
    assert!(consumers.iter().any(|c| c["credential_hash"] == cred_bound));
    let entries = wallet["entries"].as_array().unwrap();
    assert!(entries
        .iter()
        .any(|e| e["side"] == "provider" && e["kind"] == "credit"));
    assert!(entries
        .iter()
        .any(|e| e["side"] == "consumer" && e["reason"] == "risk:same_subject"));
    assert!(wallet["total_available"].as_i64().unwrap() > 0);

    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/refresh",
        None,
        Some(&rfr),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["must_accept_terms"], false);
}

#[tokio::test]
async fn bound_consumer_credential_blocks_self_trade_points_without_harming_others() {
    let f = fixture();
    let joined = join_fresh(&f, EDGE2, "owner-u2").await;
    let dev = joined["device_token"].as_str().unwrap().to_owned();
    let code = mint_pair_code(&f, &dev).await;
    let (acc, _) = pair(&f, &code).await;
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&acc),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "issue failed: {body}");
    let cred_self = body["credential_hash"].as_str().unwrap().to_owned();
    assert!(f.risk.graph.same_subject(&cred_self, "owner-u2", EDGE2));

    f.ledger.link_edge(EDGE2, "owner-u2");
    let cred_ext = "cred_feedface";
    f.risk
        .graph
        .link("subj:external", "credential", cred_ext, "test", 1)
        .unwrap();
    assert!(!f.risk.graph.same_subject(cred_ext, "owner-u2", EDGE2));
    for cred in [cred_self.as_str(), cred_ext] {
        f.ledger
            .adjust(&format!("consumer:{cred}"), 10000, "test grant", 1)
            .unwrap();
    }

    settle_ingest(&f, "trace-self", &cred_self, EDGE2, 10, 10 * 1024 * 1024).await;
    let provider_entries = f.ledger.entries("provider:owner-u2", None, None);
    assert!(!provider_entries.iter().any(|e| e.kind == EntryKind::Credit));
    let consumer_entries = f
        .ledger
        .entries(&format!("consumer:{cred_self}"), None, None);
    assert!(consumer_entries
        .iter()
        .any(|e| e.reason.as_deref() == Some("risk:same_subject")));

    settle_ingest(&f, "trace-ext", cred_ext, EDGE2, 20, 10 * 1024 * 1024).await;
    let provider_entries = f.ledger.entries("provider:owner-u2", None, None);
    assert!(provider_entries
        .iter()
        .any(|e| e.kind == EntryKind::Credit && e.amount > 0));
}

#[tokio::test]
async fn terms_upgrade_blocks_account_writes_until_reaccepted() {
    let f = fixture();
    let joined = join_fresh(&f, EDGE3, "owner-u3").await;
    let dev = joined["device_token"].as_str().unwrap().to_owned();
    let code = mint_pair_code(&f, &dev).await;
    let (acc, rfr) = pair(&f, &code).await;
    let (status, me, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/me",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let account_id = me["account_id"].as_str().unwrap().to_owned();

    f.accounts
        .update(&mut |snapshot| {
            let account = snapshot
                .accounts
                .iter_mut()
                .find(|a| a.account_id == account_id)
                .ok_or("account missing")?;
            account.terms_version = Some("platform-v0".into());
            Ok(())
        })
        .unwrap();

    let (status, body, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/me",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["must_accept_terms"], true);

    for (method, path, payload) in [
        ("POST", "/api/v1/account/credentials", Some(json!({}))),
        ("GET", "/api/v1/account/wallet", None),
    ] {
        let (status, body, _) = call(&f.router, method, path, Some(&acc), None, payload).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path} should require terms");
        assert_eq!(body["error"], "terms_required");
    }

    let (status, body, set_cookie) = call(
        &f.router,
        "POST",
        "/api/v1/account/refresh",
        None,
        Some(&rfr),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["must_accept_terms"], true);
    let acc2 = body["access_token"].as_str().unwrap().to_owned();
    let refreshed = set_cookie
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("meow_rfr=")
        .to_owned();
    let rfr2 = format!("meow_rfr={refreshed}");
    let (status, _, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/me",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/terms/accept",
        Some(&acc2),
        None,
        Some(json!({ "terms_version": CURRENT_PLATFORM_TERMS_VERSION })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["terms_version"], CURRENT_PLATFORM_TERMS_VERSION);

    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&acc2),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/logout",
        None,
        Some(&rfr2),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn login_sessions_list_and_single_session_revocation() {
    let f = fixture();
    let joined = join_fresh(&f, EDGE1, "owner-sessions").await;
    let dev = joined["device_token"].as_str().unwrap();
    let account_id = joined["account_id"].as_str().unwrap().to_owned();

    let (acc_a, rfr_a) = pair(&f, &mint_pair_code(&f, dev).await).await;
    let (acc_b, rfr_b) = pair(&f, &mint_pair_code(&f, dev).await).await;

    let (status, body, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/sessions",
        Some(&acc_a),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sessions = body["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions.iter().filter(|s| s["current"] == true).count(), 1);
    assert_eq!(sessions.iter().filter(|s| s["revoked"] == true).count(), 0);
    let serialized = body.to_string();
    assert!(!serialized.contains("refresh_token_hash"));
    assert!(!serialized.contains("access_token_hash"));
    assert!(!serialized.contains("rfr-"));
    let session_a = sessions.iter().find(|s| s["current"] == true).unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, body_b, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/sessions",
        Some(&acc_b),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let session_b = body_b["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["current"] == true)
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(session_a, session_b);

    // Revoke only session B from session A.
    let (status, revoked, _) = call(
        &f.router,
        "DELETE",
        &format!("/api/v1/account/sessions/{session_b}"),
        Some(&acc_a),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(revoked["ok"], true);
    assert_eq!(revoked["current"], false);
    assert!(f.audit.0.lock().unwrap().iter().any(|r| {
        r.action == "billing.account.session.revoke"
            && r.target == session_b
            && r.actor == format!("account:{account_id}")
    }));

    // Session B is immediately dead for both access and refresh; A is intact.
    let (status, _, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/me",
        Some(&acc_b),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/refresh",
        None,
        Some(&rfr_b),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/me",
        Some(&acc_a),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Repeated revocation and cross-account revocation fail closed.
    let (status, body, _) = call(
        &f.router,
        "DELETE",
        &format!("/api/v1/account/sessions/{session_b}"),
        Some(&acc_a),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "session_not_found");

    let other = join_fresh(&f, EDGE2, "owner-other").await;
    let (acc_other, _) = pair(
        &f,
        &mint_pair_code(&f, other["device_token"].as_str().unwrap()).await,
    )
    .await;
    let (status, body, _) = call(
        &f.router,
        "DELETE",
        &format!("/api/v1/account/sessions/{session_a}"),
        Some(&acc_other),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "session_not_found");

    // Revoking the current session clears the refresh cookie and kills access.
    let (status, revoked, set_cookie) = call(
        &f.router,
        "DELETE",
        &format!("/api/v1/account/sessions/{session_a}"),
        Some(&acc_a),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(revoked["current"], true);
    assert!(set_cookie.contains("meow_rfr=;"));
    assert!(set_cookie.contains("Max-Age=0"));
    let (status, _, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/me",
        Some(&acc_a),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/refresh",
        None,
        Some(&rfr_a),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn transfer_api_requires_same_subject_and_writes_wallet_entries() {
    let f = fixture();
    let joined = join_fresh(&f, EDGE1, "owner-u1").await;
    let dev = joined["device_token"].as_str().unwrap();
    let code = mint_pair_code(&f, dev).await;
    let (acc, _) = pair(&f, &code).await;
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&acc),
        None,
        Some(json!({ "label": "daily" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "issue failed: {body}");
    let cred = body["credential_hash"].as_str().unwrap().to_owned();
    f.ledger
        .adjust("provider:owner-u1", 2000, "grant", 1)
        .unwrap();

    let req = json!({
        "credential_hash": cred,
        "amount": 500,
        "idempotency_key": "k1",
    });
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/transfers",
        Some(&acc),
        None,
        Some(req.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "transfer failed: {body}");
    assert_eq!(body["transfer_id"], "xfer:k1");
    assert_eq!(body["from"], "provider:owner-u1");
    assert_eq!(body["to"], format!("consumer:{cred}"));
    assert_eq!(body["amount"], 500);
    assert_eq!(body["fee"], 0);
    assert_eq!(body["provider_available"], 1500);
    assert_eq!(body["consumer_available"], 500);

    let (status, repeat, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/transfers",
        Some(&acc),
        None,
        Some(req.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(repeat["transfer_id"], "xfer:k1");
    assert_eq!(repeat["provider_available"], 1500);

    let (status, wallet, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/wallet?limit=50",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let transfer_entries: Vec<_> = wallet["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "transfer")
        .collect();
    assert_eq!(transfer_entries.len(), 2);
    assert!(transfer_entries.iter().any(|e| e["side"] == "provider"
        && e["amount"] == -500
        && e["counterparty"] == format!("consumer:{cred}")));
    assert!(transfer_entries.iter().any(|e| e["side"] == "consumer"
        && e["amount"] == 500
        && e["counterparty"] == "provider:owner-u1"));

    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/transfers",
        Some(&acc),
        None,
        Some(json!({ "credential_hash": cred, "amount": 20_000, "idempotency_key": "k2" })),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], "transfer_limit_exceeded");

    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/transfers",
        Some(&acc),
        None,
        Some(json!({ "credential_hash": cred, "amount": 1600, "idempotency_key": "k3" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "insufficient_points");

    // A credential belonging to another account must not be reachable.
    let other = join_fresh(&f, EDGE2, "owner-u2").await;
    let other_code = mint_pair_code(&f, other["device_token"].as_str().unwrap()).await;
    let (acc2, _) = pair(&f, &other_code).await;
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&acc2),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cred2 = body["credential_hash"].as_str().unwrap();
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/transfers",
        Some(&acc),
        None,
        Some(json!({ "credential_hash": cred2, "amount": 100, "idempotency_key": "k4" })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "credential_not_found");

    let audit = f.audit.0.lock().unwrap();
    assert!(audit
        .iter()
        .any(|r| r.action == "billing.account.transfer" && r.target == "xfer:k1"));
}

#[tokio::test]
async fn transfer_still_blocks_self_trade_points() {
    let f = fixture();
    let joined = join_fresh(&f, EDGE2, "owner-u2").await;
    let code = mint_pair_code(&f, joined["device_token"].as_str().unwrap()).await;
    let (acc, _) = pair(&f, &code).await;
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&acc),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "issue failed: {body}");
    let cred = body["credential_hash"].as_str().unwrap().to_owned();
    assert!(f.risk.graph.same_subject(&cred, "owner-u2", EDGE2));

    f.ledger.link_edge(EDGE2, "owner-u2");
    f.ledger
        .adjust("provider:owner-u2", 2000, "grant", 1)
        .unwrap();
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/transfers",
        Some(&acc),
        None,
        Some(json!({ "credential_hash": cred, "amount": 500, "idempotency_key": "self-1" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "transfer failed: {body}");

    settle_ingest(&f, "trace-self-xfer", &cred, EDGE2, 10, 10 * 1024 * 1024).await;
    let provider_entries = f.ledger.entries("provider:owner-u2", None, None);
    assert!(!provider_entries.iter().any(|e| e.kind == EntryKind::Credit));
    let consumer_entries = f.ledger.entries(&format!("consumer:{cred}"), None, None);
    assert!(consumer_entries
        .iter()
        .any(|e| e.reason.as_deref() == Some("risk:same_subject")));
}

#[tokio::test]
async fn consumption_switch_and_policy_are_configurable() {
    let f = fixture();
    let joined = join_fresh(&f, EDGE1, "owner-u1").await;
    let dev = joined["device_token"].as_str().unwrap();
    let code = mint_pair_code(&f, dev).await;
    let (acc, _) = pair(&f, &code).await;
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&acc),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cred = body["credential_hash"].as_str().unwrap().to_owned();
    f.ledger
        .adjust("provider:owner-u1", 2000, "grant", 1)
        .unwrap();

    let mut disabled = f.state.clone();
    disabled.consumption_enabled = false;
    let (status, body, _) = call(
        &account_router(disabled),
        "POST",
        "/api/v1/account/transfers",
        Some(&acc),
        None,
        Some(json!({ "credential_hash": cred, "amount": 100, "idempotency_key": "off" })),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "consumption_disabled");

    let mut tuned = f.state.clone();
    tuned.transfer_policy = TransferPolicy {
        max_per_tx: 100,
        max_per_day: 150,
        fee_bps: 1000,
    };
    let router = account_router(tuned);
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/account/transfers",
        Some(&acc),
        None,
        Some(json!({ "credential_hash": cred, "amount": 100, "idempotency_key": "fee-1" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "tuned transfer failed: {body}");
    assert_eq!(body["fee"], 10);
    assert_eq!(body["consumer_available"], 90);

    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/account/transfers",
        Some(&acc),
        None,
        Some(json!({ "credential_hash": cred, "amount": 60, "idempotency_key": "fee-2" })),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], "transfer_limit_exceeded");

    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/account/transfers",
        Some(&acc),
        None,
        Some(json!({ "credential_hash": cred, "amount": 50, "idempotency_key": "fee-3" })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "second tuned transfer failed: {body}"
    );
    assert_eq!(body["fee"], 5);
    assert_eq!(body["consumer_available"], 135);
}

/// P0-1 + P0-2 joint acceptance: one natural person self-issues a consumer
/// credential, transfers matured contribution points into it, dials with the
/// one-time proxy password, then rotates/revokes with immediate effect.
#[tokio::test]
async fn consumer_credential_auth_sync_and_revocation() {
    consumer_auth::set_consumer_auth(None);
    let f = fixture();
    let joined = join_fresh(&f, EDGE1, "owner-u1").await;
    let dev = joined["device_token"].as_str().unwrap();
    let code = mint_pair_code(&f, dev).await;
    let (acc, _) = pair(&f, &code).await;

    // 1. Self-issue returns the proxy user and password exactly once.
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&acc),
        None,
        Some(json!({ "label": "laptop" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "issue failed: {body}");
    let cred = body["credential_hash"].as_str().unwrap().to_owned();
    let pass = body["proxy_pass"].as_str().unwrap().to_owned();
    assert_eq!(body["proxy_user"], cred);
    assert!(cred.starts_with("cred_") && !cred.contains('-'));
    assert!(pass.starts_with("ps_") && pass.len() == 35);
    let stored = f
        .accounts
        .snapshot()
        .consumer_credentials
        .into_iter()
        .find(|c| c.credential_hash == cred)
        .unwrap();
    assert_ne!(stored.proxy_pass_digest.as_deref(), Some(pass.as_str()));
    assert_eq!(
        stored.inbound_digest.as_deref(),
        Some(hash_inbound_proxy_pass(&pass).as_str())
    );

    // 2. Controller pushes the persisted authorization snapshot in-process.
    consumer_auth::set_consumer_auth(Some(f.accounts.snapshot().consumer_auth_snapshot()));
    assert_eq!(
        verify_consumer_auth(&format!("{cred}-region-us"), &pass),
        Some(cred.clone())
    );
    assert!(verify_consumer_auth(&cred, "ps_wrong").is_none());

    // 3. Ingest authorization feed carries only the inbound digest.
    let (status, feed, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/ingest/consumer-credentials",
        Some("ingest-token"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(feed["credentials"][0]["credential_hash"], cred);
    assert_eq!(feed["credentials"][0]["proxy_user"], cred);
    assert_eq!(
        feed["credentials"][0]["inbound_digest"],
        hash_inbound_proxy_pass(&pass)
    );
    assert!(!feed.to_string().contains(&pass));

    // 4. P0-2: transfer matured available points into the consumer account.
    f.ledger
        .adjust("provider:owner-u1", 1000, "grant", 1)
        .unwrap();
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/transfers",
        Some(&acc),
        None,
        Some(json!({
            "credential_hash": cred,
            "amount": 400,
            "idempotency_key": "joint-1"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "transfer failed: {body}");
    assert_eq!(body["consumer_available"], 400);

    // 5. Reserve with the authoritative credential hash succeeds.
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/ingest/reserve",
        Some("ingest-token"),
        None,
        Some(json!({
            "trace_id": "trace-joint-1",
            "credential_hash": cred,
            "hold": default_reserve_points()
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "reserve failed: {body}");

    // 6. Rotation invalidates the old password immediately and keeps balance.
    let (status, body, _) = call(
        &f.router,
        "POST",
        &format!("/api/v1/account/credentials/{cred}/rotate"),
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "rotate failed: {body}");
    let pass2 = body["proxy_pass"].as_str().unwrap().to_owned();
    assert_ne!(pass, pass2);
    consumer_auth::set_consumer_auth(Some(f.accounts.snapshot().consumer_auth_snapshot()));
    assert!(verify_consumer_auth(&cred, &pass).is_none());
    assert_eq!(verify_consumer_auth(&cred, &pass2), Some(cred.clone()));
    let (_, snap) = f.ledger.account(&format!("consumer:{cred}")).unwrap();
    assert_eq!(snap.balance, 400);
    assert_eq!(snap.hold, default_reserve_points());

    // 7. Revocation removes inbound access, feed entry, and controller reserve.
    let (status, body, _) = call(
        &f.router,
        "DELETE",
        &format!("/api/v1/account/credentials/{cred}"),
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "revoke failed: {body}");
    consumer_auth::set_consumer_auth(Some(f.accounts.snapshot().consumer_auth_snapshot()));
    assert!(verify_consumer_auth(&cred, &pass2).is_none());
    let (status, feed, _) = call(
        &f.router,
        "GET",
        "/api/v1/billing/ingest/consumer-credentials",
        Some("ingest-token"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(feed["credentials"].as_array().unwrap().is_empty());
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/ingest/reserve",
        Some("ingest-token"),
        None,
        Some(json!({
            "trace_id": "trace-joint-2",
            "credential_hash": cred,
            "hold": default_reserve_points()
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "credential_revoked");

    let dumped = format!("{:?}", f.audit.0.lock().unwrap());
    assert!(dumped.contains("billing.account.credential.issue"));
    assert!(dumped.contains("billing.account.credential.rotate"));
    assert!(dumped.contains("billing.account.credential.revoke"));
    assert!(!dumped.contains(&pass) && !dumped.contains(&pass2));
    consumer_auth::set_consumer_auth(None);
}

// ---------------------------------------------------------------------------
// P0-3 + P1 acceptance: connection/usage, notifications, statements/disputes,
// versioned announcements and self-service invite quotas.
// ---------------------------------------------------------------------------

fn test_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[tokio::test]
async fn connection_usage_statements_and_dispute_window() {
    let f = fixture_with_experience(|e| {
        e.portal_endpoint = Some("proxy.meow.example".into());
        e.portal_port = 443;
        e.dispute_window_days = 7;
    });
    let joined = join_fresh(&f, EDGE1, "owner-exp-1").await;
    let dev = joined["device_token"].as_str().unwrap().to_owned();
    let code = mint_pair_code(&f, &dev).await;
    let (acc, _) = pair(&f, &code).await;

    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&acc),
        None,
        Some(json!({ "label": "daily" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "issue failed: {body}");
    let cred = body["credential_hash"].as_str().unwrap().to_owned();
    let pass = body["proxy_pass"].as_str().unwrap().to_owned();

    let (status, conn, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/connection",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "connection failed: {conn}");
    assert_eq!(conn["endpoint"], "proxy.meow.example");
    assert_eq!(conn["port"], 443);
    assert_eq!(conn["configured"], true);
    assert_eq!(conn["credentials"][0]["credential_hash"], cred);
    assert_eq!(conn["credentials"][0]["proxy_user"], cred);
    assert_eq!(conn["credentials"][0]["can_dial"], true);
    assert!(conn["clash_template"].as_str().unwrap().contains(&cred));
    assert!(conn["clash_template"]
        .as_str()
        .unwrap()
        .contains("<proxy_pass>"));
    assert!(!format!("{conn}").contains(&pass));

    f.ledger.link_edge(EDGE1, "owner-exp-1");
    f.ledger.link_edge(EDGE2, "owner-exp-2");
    f.ledger
        .adjust("provider:owner-exp-1", 20_000, "test grant", 1)
        .unwrap();
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/transfers",
        Some(&acc),
        None,
        Some(json!({
            "credential_hash": cred,
            "amount": 8000,
            "idempotency_key": "exp-xfer-1"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "transfer failed: {body}");

    let ts = test_now_ms();
    settle_ingest(&f, "trace-exp-1", &cred, EDGE2, ts, 4 * 1024 * 1024).await;

    let (status, usage, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/usage?days=7",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "usage failed: {usage}");
    assert!(usage["total_points"].as_i64().unwrap() > 0);
    assert_eq!(
        usage["total_billable_bytes"].as_u64().unwrap(),
        4 * 1024 * 1024
    );
    assert_eq!(usage["daily"].as_array().unwrap().len(), 1);
    assert_eq!(usage["by_credential"][&cred], usage["total_points"]);

    let (status, statements, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/statements?days=30",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "statements failed: {statements}");
    assert_eq!(statements["dispute_window_days"], 7);
    assert_eq!(statements["periods"].as_array().unwrap().len(), 1);
    let period = &statements["periods"][0];
    assert_eq!(period["transferred_in"], 8000);
    assert!(period["consumed"].as_i64().unwrap() > 0);
    assert_eq!(period["dispute_open"], true);

    let today = utc_date(test_now_ms() / 86_400_000);
    let (status, dispute, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/statements/dispute",
        Some(&acc),
        None,
        Some(json!({ "statement_date": today, "detail": "结算明细与预期不符" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "dispute failed: {dispute}");
    assert_eq!(dispute["status"], "open");
    assert!(f
        .accounts
        .snapshot()
        .appeals
        .iter()
        .any(|a| a.ticket_id == dispute["ticket_id"] && a.kind == "statement_dispute"));

    let expired = utc_date(test_now_ms() / 86_400_000 - 30);
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/statements/dispute",
        Some(&acc),
        None,
        Some(json!({ "statement_date": expired, "detail": "过期争议" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "statement_dispute_window_closed");
    consumer_auth::set_consumer_auth(None);
}

#[tokio::test]
async fn notifications_preferences_and_appeal_resolution_delivery() {
    let f = fixture();
    let joined = join_fresh(&f, EDGE1, "owner-ntf-1").await;
    let dev = joined["device_token"].as_str().unwrap().to_owned();
    let code = mint_pair_code(&f, &dev).await;
    let (acc, _) = pair(&f, &code).await;

    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&acc),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "issue failed: {body}");
    let cred = body["credential_hash"].as_str().unwrap().to_owned();

    let (status, _, _) = call(
        &f.router,
        "POST",
        &format!("/api/v1/account/credentials/{cred}/rotate"),
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(
        &f.router,
        "DELETE",
        &format!("/api/v1/account/credentials/{cred}"),
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, list, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/notifications",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "notifications failed: {list}");
    assert_eq!(list["unread"], 2);
    let kinds: Vec<&str> = list["notifications"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"credential_rotated"));
    assert!(kinds.contains(&"credential_revoked"));

    let (status, prefs, _) = call(
        &f.router,
        "PUT",
        "/api/v1/account/notifications/preferences",
        Some(&acc),
        None,
        Some(json!({ "enabled": true, "muted_kinds": ["credential_rotated"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "prefs failed: {prefs}");
    assert_eq!(prefs["muted_kinds"][0], "credential_rotated");

    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&acc),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "reissue failed: {body}");
    let cred2 = body["credential_hash"].as_str().unwrap().to_owned();
    let (status, _, _) = call(
        &f.router,
        "POST",
        &format!("/api/v1/account/credentials/{cred2}/rotate"),
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, list, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/notifications",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Rotated notification was muted; only the revoke + new rotated still muted.
    assert_eq!(list["total"], 2);

    let (status, appeal, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/appeals",
        Some(&acc),
        None,
        Some(json!({ "kind": "ledger", "detail": "请核对冻结积分" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "appeal failed: {appeal}");
    let ticket_id = appeal["ticket_id"].as_str().unwrap();
    let (status, body, _) = call(
        &f.router,
        "POST",
        &format!("/api/v1/billing/appeals/{ticket_id}/resolve"),
        Some("admin-token"),
        None,
        Some(json!({ "status": "resolved", "resolution": "已核实并冲正" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "appeal resolve failed: {body}");

    let (status, list, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/notifications",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["total"], 3);
    assert_eq!(list["notifications"][0]["kind"], "appeal_resolved");
    assert_eq!(list["notifications"][0]["body"], "已核实并冲正");
    let ntf_id = list["notifications"][0]["id"].as_str().unwrap().to_owned();

    // Cross-account notification access is isolated.
    let joined2 = join_fresh(&f, EDGE2, "owner-ntf-2").await;
    let dev2 = joined2["device_token"].as_str().unwrap().to_owned();
    let code2 = mint_pair_code(&f, &dev2).await;
    let (acc2, _) = pair(&f, &code2).await;
    let (status, _, _) = call(
        &f.router,
        "POST",
        &format!("/api/v1/account/notifications/{ntf_id}/read"),
        Some(&acc2),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/notifications/read-all",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["updated"], 3);
    consumer_auth::set_consumer_auth(None);
}

#[tokio::test]
async fn announcement_transition_terms_reaccept_and_notifications() {
    let f = fixture();
    let joined = join_fresh(&f, EDGE1, "owner-ann-1").await;
    let dev = joined["device_token"].as_str().unwrap().to_owned();
    let code = mint_pair_code(&f, &dev).await;
    let (acc, _) = pair(&f, &code).await;

    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/announcements",
        Some("admin-token"),
        None,
        Some(json!({
            "version": "platform-v2",
            "kind": "terms",
            "title": "平台条款更新",
            "summary": "补充划转不可撤回与积分仅限平台内使用",
            "notice_period_ms": 60_000,
            "requires_reaccept": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "publish failed: {body}");
    assert_eq!(body["notified"], 1);

    let (status, view, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/announcements",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "announcements failed: {view}");
    assert_eq!(view["terms_version"], CURRENT_PLATFORM_TERMS_VERSION);
    assert_eq!(view["must_accept_terms"], false);
    assert_eq!(view["announcements"][0]["pending"], true);
    assert_eq!(view["history"].as_array().unwrap().len(), 0);

    // During the notice period the old terms remain effective.
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&acc),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "pre-effective write failed: {body}");

    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/announcements/platform-v2/activate",
        Some("admin-token"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "activate failed: {body}");

    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&acc),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "terms_required");

    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/terms/accept",
        Some(&acc),
        None,
        Some(json!({ "terms_version": "platform-v2" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "reaccept failed: {body}");

    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&acc),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "post-reaccept write failed: {body}");

    let (status, view, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/announcements",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["terms_version"], "platform-v2");
    assert_eq!(view["must_accept_terms"], false);
    assert_eq!(view["history"].as_array().unwrap().len(), 1);

    let (status, ntf, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/notifications",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let kinds: Vec<&str> = ntf["notifications"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"announcement"));
    assert!(kinds.contains(&"terms_updated"));
    consumer_auth::set_consumer_auth(None);
}

#[tokio::test]
async fn self_service_invite_quota_and_anti_abuse() {
    let f = fixture_with_experience(|e| {
        e.self_invite_gateway_id = Some(GATEWAY.into());
        e.self_invite_min_account_age_ms = 0;
        e.self_invite_daily_limit = 2;
        e.self_invite_total_limit = 3;
    });
    let joined = join_fresh(&f, EDGE1, "owner-inv-1").await;
    let dev = joined["device_token"].as_str().unwrap().to_owned();
    let code = mint_pair_code(&f, &dev).await;
    let (acc, _) = pair(&f, &code).await;

    let (status, limits, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/invites",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "invite limits failed: {limits}");
    assert_eq!(limits["eligible"], true);
    assert_eq!(limits["no_points_reward"], true);
    assert_eq!(limits["multi_level_distribution"], false);

    for i in 1..=2 {
        let (status, body, _) = call(
            &f.router,
            "POST",
            "/api/v1/account/invites",
            Some(&acc),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "self invite {i} failed: {body}");
        assert!(body["invite_code"].as_str().unwrap().starts_with("inv-"));
        assert!(body["qr_rows"].is_array());
        assert!(body["invite_url"]
            .as_str()
            .unwrap()
            .ends_with(body["invite_code"].as_str().unwrap()));
    }
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/invites",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], "invite_limit_exceeded");

    let snap = f.invites.list();
    // 1 onboarding invite from join_fresh + 2 self-service invites.
    assert_eq!(snap.len(), 3);
    let self_invites: Vec<_> = snap
        .iter()
        .filter(|i| i.account_id.as_deref().is_some())
        .collect();
    assert_eq!(self_invites.len(), 2);
    assert!(self_invites
        .iter()
        .all(|i| i.bootstrap.gateway_id == GATEWAY));
    assert_eq!(f.accounts.snapshot().self_invite_issuances.len(), 2);
    consumer_auth::set_consumer_auth(None);
}

#[tokio::test]
async fn social_invite_attribution_binds_inviter_once_without_plaintext() {
    let f = fixture_with_experience(|e| {
        e.self_invite_gateway_id = Some(GATEWAY.into());
        e.self_invite_min_account_age_ms = 0;
        e.self_invite_daily_limit = 2;
        e.self_invite_total_limit = 2;
    });
    let inviter = join_fresh(&f, EDGE1, "owner-social-inviter").await;
    let inviter_account = inviter["account_id"].as_str().unwrap().to_owned();
    let dev = inviter["device_token"].as_str().unwrap().to_owned();
    let code = mint_pair_code(&f, &dev).await;
    let (acc, _) = pair(&f, &code).await;

    let (status, issued, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/invites",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "issue failed: {issued}");
    let invite_code = issued["invite_code"].as_str().unwrap().to_owned();

    let (status, joined, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/join",
        None,
        None,
        Some(json!({
            "invite_code": invite_code,
            "endpoint_id": EDGE2,
            "egress_ip": "203.0.113.44",
            "owner_consent": "self-owned",
            "accepts_tos": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "invitee join failed: {joined}");
    let invitee_account = joined["account_id"].as_str().unwrap().to_owned();
    assert_ne!(invitee_account, inviter_account);

    let snap = f.accounts.snapshot();
    assert_eq!(snap.invite_attributions.len(), 1);
    let attribution = snap.invite_attributions[0].clone();
    assert_eq!(attribution.inviter_account_id, inviter_account);
    assert_eq!(attribution.invited_account_id, invitee_account);
    assert_ne!(attribution.invite_code_hash, invite_code);
    assert_eq!(
        attribution.invite_code_hash,
        meow_billing::onboarding::hash_invite_code(&invite_code)
    );

    // A later invite for the same account must not overwrite the first attribution.
    let (status, second, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/invites",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "second issue failed: {second}");
    let second_code = second["invite_code"].as_str().unwrap().to_owned();
    let (status, rejoined, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/join",
        None,
        None,
        Some(json!({
            "invite_code": second_code,
            "endpoint_id": EDGE3,
            "egress_ip": "203.0.113.44",
            "owner_consent": "self-owned",
            "accepts_tos": true,
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "second invitee join failed: {rejoined}"
    );
    let second_account = rejoined["account_id"].as_str().unwrap().to_owned();
    assert_ne!(second_account, invitee_account);
    assert_ne!(second_account, inviter_account);
    let snap = f.accounts.snapshot();
    assert_eq!(snap.invite_attributions.len(), 2);
    assert!(snap.invite_attributions.iter().all(|a| {
        a.inviter_account_id == inviter_account
            && a.invite_code_hash != invite_code
            && a.invite_code_hash != second_code
    }));
    consumer_auth::set_consumer_auth(None);
}

#[tokio::test]
async fn device_session_self_invite_respects_quota() {
    let f = fixture_with_experience(|e| {
        e.self_invite_gateway_id = Some(GATEWAY.into());
        e.self_invite_min_account_age_ms = 0;
        e.self_invite_daily_limit = 1;
        e.self_invite_total_limit = 1;
    });
    let joined = join_fresh(&f, EDGE1, "owner-dev-inv-1").await;
    let dev = joined["device_token"].as_str().unwrap().to_owned();
    let ds = exchange_device_session(&f, &dev).await;
    let acc = ds["access_token"].as_str().unwrap().to_owned();
    assert!(ds["scope"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "invites:write"));

    let (status, limits, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/invites",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "self-invite limits: {limits}");
    assert_eq!(limits["eligible"], true);

    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/invites",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "device self invite failed: {body}");
    assert!(body["invite_code"].as_str().unwrap().starts_with("inv-"));

    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/invites",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], "invite_limit_exceeded");
    consumer_auth::set_consumer_auth(None);
}

// --- Desktop consumer mode (docs/specs/desktop-consumer-mode-design.md) ---

async fn exchange_device_session(f: &Fixture, dev: &str) -> Value {
    let (status, body, set_cookie) = call(
        &f.router,
        "POST",
        "/api/v1/account/device-session",
        Some(dev),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "device-session failed: {body}");
    assert_eq!(
        set_cookie, "",
        "device session must not set a refresh cookie"
    );
    assert!(body["access_token"].as_str().unwrap().starts_with("acc-"));
    body
}

#[tokio::test]
async fn device_session_exchange_is_scoped_and_auditable() {
    let f = fixture();
    let joined = join_fresh(&f, EDGE1, "owner-dev-1").await;
    let dev = joined["device_token"].as_str().unwrap().to_owned();

    // Only `dev-` can exchange; operator / acc- / wlt- tokens are rejected.
    for token in ["admin-token", "wlt-legacy"] {
        let (status, _, _) = call(
            &f.router,
            "POST",
            "/api/v1/account/device-session",
            Some(token),
            None,
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "accepted {token}");
    }

    let ds = exchange_device_session(&f, &dev).await;
    let acc = ds["access_token"].as_str().unwrap().to_owned();
    assert_eq!(ds["expires_in_ms"], 900_000);
    assert_eq!(ds["account_id"], joined["account_id"]);
    assert!(!ds["device_id"].as_str().unwrap().is_empty());
    assert!(ds["scope"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "connection:read"));
    assert!(!ds["scope"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "sessions:write"));

    // Allowed read endpoints.
    for path in [
        "/api/v1/account/me",
        "/api/v1/account/connection",
        "/api/v1/account/usage?days=7",
        "/api/v1/account/notifications",
        "/api/v1/account/statements?days=7",
        "/api/v1/account/announcements",
        "/api/v1/account/credentials",
        "/api/v1/billing/wallet/summary",
    ] {
        let (status, _, _) = call(&f.router, "GET", path, Some(&acc), None, None).await;
        assert_eq!(status, StatusCode::OK, "allowed scope failed on {path}");
    }

    // Denied by default: account management, pairing-code escalation, wallet revoke.
    let device_id = ds["device_id"].as_str().unwrap();
    let delete_device_path = format!("/api/v1/account/devices/{device_id}");
    let denied: Vec<(&str, &str, Option<Value>)> = vec![
        ("GET", "/api/v1/account/sessions", None),
        ("GET", "/api/v1/account/devices", None),
        ("DELETE", &delete_device_path, None),
        ("GET", "/api/v1/account/contacts", None),
        ("POST", "/api/v1/account/pairing-codes", Some(json!({}))),
        ("POST", "/api/v1/account/close", Some(json!({}))),
        (
            "POST",
            "/api/v1/billing/wallet/revoke",
            Some(json!({ "edge_id": EDGE1 })),
        ),
    ];
    for (method, path, body) in denied {
        let (status, resp, _) = call(&f.router, method, path, Some(&acc), None, body).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "device session must be denied on {method} {path}: {resp}"
        );
        assert_eq!(resp["error"], "insufficient_scope");
    }

    // Self-service invite is explicitly delegated to device sessions.
    let (status, limits, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/invites",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "self-invite limits: {limits}");

    // Browser sessions remain independent: only the pair-created session appears.
    let code = mint_pair_code(&f, &dev).await;
    let (browser_acc, _) = pair(&f, &code).await;
    let (status, sessions, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/sessions",
        Some(&browser_acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sessions["sessions"].as_array().unwrap().len(), 1);

    // Re-exchange rotates the device session: the old access token dies at once.
    let ds2 = exchange_device_session(&f, &dev).await;
    assert_ne!(ds2["access_token"], acc);
    let (status, _, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/connection",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let audit_dump = format!("{:?}", *f.audit.0.lock().unwrap());
    assert!(audit_dump.contains("billing.account.device_session.issue"));
    assert!(!audit_dump.contains(ds2["access_token"].as_str().unwrap()));
    assert!(!audit_dump.contains(&dev));
}

#[tokio::test]
async fn device_session_consumption_flow_credentials_transfer_usage_and_secret_hygiene() {
    let f = fixture_with_experience(|e| {
        e.portal_endpoint = Some("proxy.miaonode.example".into());
        e.portal_port = 443;
    });
    let joined = join_fresh(&f, EDGE1, "owner-dev-2").await;
    let dev = joined["device_token"].as_str().unwrap().to_owned();
    let acc = exchange_device_session(&f, &dev).await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, cred, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&acc),
        None,
        Some(json!({ "label": "desktop" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "issue failed: {cred}");
    let hash = cred["credential_hash"].as_str().unwrap().to_owned();
    let pass = cred["proxy_pass"].as_str().unwrap().to_owned();
    assert!(pass.starts_with("ps_"));

    let (status, conn, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/connection",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(conn["endpoint"], "proxy.miaonode.example");
    assert!(conn["clash_template"]
        .as_str()
        .unwrap()
        .contains("<proxy_pass>"));
    assert!(!format!("{conn}").contains(&pass));

    f.ledger
        .adjust("provider:owner-dev-2", 20_000, "test grant", 1)
        .unwrap();
    let (status, transfer, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/transfers",
        Some(&acc),
        None,
        Some(json!({
            "credential_hash": hash,
            "amount": 5_000,
            "idempotency_key": "gui:desktop:1"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "transfer failed: {transfer}");

    let (status, rotated, _) = call(
        &f.router,
        "POST",
        &format!("/api/v1/account/credentials/{hash}/rotate"),
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "rotate failed: {rotated}");
    let new_pass = rotated["proxy_pass"].as_str().unwrap().to_owned();
    assert_ne!(new_pass, pass);
    assert!(new_pass.starts_with("ps_"));

    let (status, notifications, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/notifications",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(format!("{notifications}").contains("credential_rotated"));

    let (status, usage, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/usage?days=7",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "usage failed: {usage}");

    let audit_dump = format!("{:?}", *f.audit.0.lock().unwrap());
    assert!(!audit_dump.contains(&pass));
    assert!(!audit_dump.contains(&new_pass));
    consumer_auth::set_consumer_auth(None);
}

#[tokio::test]
async fn device_session_expires_on_terms_upgrade_and_device_or_wallet_revoke() {
    let f = fixture();
    let joined = join_fresh(&f, EDGE1, "owner-dev-3").await;
    let dev = joined["device_token"].as_str().unwrap().to_owned();

    // Terms upgrade: device-session mints a terms-only token; after explicit
    // accept it returns the full restricted scope.
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/announcements",
        Some("admin-token"),
        None,
        Some(json!({
            "version": "platform-v2",
            "kind": "terms",
            "title": "平台条款更新",
            "summary": "补充消费模式说明",
            "notice_period_ms": 60_000,
            "requires_reaccept": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/announcements/platform-v2/activate",
        Some("admin-token"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Instead of a 403 dead-end, the device gets a terms-only `acc-` so the
    // GUI can accept the upgraded terms without a browser pairing code.
    let gated = exchange_device_session(&f, &dev).await;
    assert_eq!(gated["must_accept_terms"], true);
    assert_eq!(gated["terms_version"], "platform-v2");
    assert_eq!(gated["scope"], json!(["terms:accept"]));
    let gated_acc = gated["access_token"].as_str().unwrap();
    let (status, body, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/connection",
        Some(gated_acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "insufficient_scope");
    let (status, body, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/terms/accept",
        Some(gated_acc),
        None,
        Some(json!({ "terms_version": "platform-v2" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "terms accept failed: {body}");
    let acc = exchange_device_session(&f, &dev).await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Browser-side device revocation immediately invalidates derived acc-.
    let code = mint_pair_code(&f, &dev).await;
    let (browser_acc, _) = pair(&f, &code).await;
    let device_id = f.accounts.snapshot().devices[0].device_id.clone();
    let (status, _, _) = call(
        &f.router,
        "DELETE",
        &format!("/api/v1/account/devices/{device_id}"),
        Some(&browser_acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/connection",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // GUI opt-out (wallet/revoke with dev-) also revokes the device and sessions.
    // A newly joined account under upgraded terms must first reaccept them.
    let joined2 = join_fresh(&f, EDGE2, "owner-dev-4").await;
    let dev2 = joined2["device_token"].as_str().unwrap().to_owned();
    let code2 = mint_pair_code(&f, &dev2).await;
    let (browser_acc2, _) = pair(&f, &code2).await;
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/terms/accept",
        Some(&browser_acc2),
        None,
        Some(json!({ "terms_version": "platform-v2" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let acc2 = exchange_device_session(&f, &dev2).await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/wallet/revoke",
        Some(&dev2),
        None,
        Some(json!({ "edge_id": EDGE2 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/connection",
        Some(&acc2),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/device-session",
        Some(&dev2),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn console_manages_portal_endpoint_without_restart() {
    let mut f = fixture();
    let joined = join_fresh(&f, EDGE1, "owner-exp-1").await;
    let dev = joined["device_token"].as_str().unwrap().to_owned();
    let code = mint_pair_code(&f, &dev).await;
    let (acc, _) = pair(&f, &code).await;

    let dir = std::env::temp_dir().join(format!("meow-portal-test-{}", std::process::id()));
    let path = dir.join("portal.json");
    let mut state = f.state.clone();
    state.portal_file = Some(path.clone());
    f.state = state.clone();
    f.router = billing_router(state.clone())
        .merge(billing_join_router(state.clone()))
        .merge(account_router(state.clone()))
        .merge(billing_ingest_router(BillingIngestState {
            ledger: Arc::clone(&f.ledger),
            auth: Arc::new(TestIngestAuth),
            ownership: Arc::clone(&f.ownership) as Arc<dyn BillingEdgeOwnership>,
            authenticity: Arc::new(TestAuthenticity::new()) as Arc<dyn BillingEdgeAuthenticity>,
            audit: Arc::clone(&f.audit) as Arc<dyn BillingAudit>,
            accounts: Arc::clone(&f.accounts) as Arc<dyn AccountStore>,
        }));

    let (status, _, _) = call(
        &f.router,
        "PUT",
        "/api/v1/billing/consumption/portal",
        Some("viewer-token"),
        None,
        Some(json!({ "endpoint": "edge.example.com", "port": 4433 })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = call(
        &f.router,
        "PUT",
        "/api/v1/billing/consumption/portal",
        Some("admin-token"),
        None,
        Some(json!({ "endpoint": "https://edge.example.com", "port": 4433 })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, portal, _) = call(
        &f.router,
        "PUT",
        "/api/v1/billing/consumption/portal",
        Some("admin-token"),
        None,
        Some(json!({ "endpoint": "edge.example.com", "port": 4433 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "update failed: {portal}");
    assert_eq!(portal["endpoint"], "edge.example.com");
    assert_eq!(portal["port"], 4433);

    let saved = meow_billing::PortalConfig::load_or(&path, meow_billing::PortalConfig::default());
    assert_eq!(saved.endpoint.as_deref(), Some("edge.example.com"));
    assert_eq!(saved.port, 4433);

    let (status, conn, _) = call(
        &f.router,
        "GET",
        "/api/v1/account/connection",
        Some(&acc),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(conn["endpoint"], "edge.example.com");
    assert_eq!(conn["port"], 4433);
    let tpl = conn["clash_template"].as_str().unwrap();
    assert!(tpl.contains("tls: true"));
    assert!(tpl.contains("sni: edge.example.com"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mobile_control_is_owner_only_and_requires_edge_acknowledgement() {
    let f = fixture();
    let joined = join_fresh(&f, EDGE1, "mobile-a").await;
    let dev = joined["device_token"].as_str().unwrap();
    let (access, _) = pair(&f, &mint_pair_code(&f, dev).await).await;
    let other = join_fresh(&f, EDGE2, "mobile-b").await;
    let (foreign, _) = pair(
        &f,
        &mint_pair_code(&f, other["device_token"].as_str().unwrap()).await,
    )
    .await;
    let path = "/api/v1/account/edge-control";
    let beat = "/api/v1/account/edge-heartbeat";
    let heartbeat = |paused| {
        json!({"connected":true, "local_paused":false, "remote_paused":paused,
        "uptime_secs":35, "bytes_relayed":456, "active_streams":0})
    };
    let command = |paused| json!({"edge_id":EDGE1,"paused":paused, "accepted_ts_ms":1});
    let (status, view, _) = call(
        &f.router,
        "POST",
        beat,
        Some(dev),
        None,
        Some(heartbeat(false)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["paused"], false);
    for token in [dev, foreign.as_str(), "admin-token"] {
        let (status, _, _) = call(
            &f.router,
            "POST",
            path,
            Some(token),
            None,
            Some(command(true)),
        )
        .await;
        assert!(matches!(
            status,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
        ));
    }
    let (status, _, _) = call(
        &f.router,
        "POST",
        beat,
        Some(&access),
        None,
        Some(heartbeat(true)),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &f.router,
        "POST",
        path,
        Some(&access),
        None,
        Some(command(true)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, view, _) = call(&f.router, "GET", path, Some(&access), None, None).await;
    assert_eq!(view["edges"][0]["pending"], true);
    assert_eq!(view["edges"][0]["online"], true);
    assert_eq!(view["edges"][0]["status"]["bytes_relayed"], 456);
    let (_, view, _) = call(&f.router, "GET", path, Some(&foreign), None, None).await;
    assert!(!view.to_string().contains(EDGE1));
    let (_, view, _) = call(
        &f.router,
        "POST",
        beat,
        Some(dev),
        None,
        Some(heartbeat(false)),
    )
    .await;
    assert_eq!(view["paused"], true);
    let (_, _, _) = call(
        &f.router,
        "POST",
        beat,
        Some(dev),
        None,
        Some(heartbeat(true)),
    )
    .await;
    let (_, view, _) = call(&f.router, "GET", path, Some(&access), None, None).await;
    assert_eq!(view["edges"][0]["pending"], false);
    let (status, _, _) = call(
        &f.router,
        "POST",
        path,
        Some(&access),
        None,
        Some(command(false)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, view, _) = call(
        &f.router,
        "POST",
        beat,
        Some(dev),
        None,
        Some(heartbeat(true)),
    )
    .await;
    assert_eq!(view["paused"], false);
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/wallet/revoke",
        Some(&access),
        None,
        Some(json!({"edge_id":EDGE1})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(
        &f.router,
        "POST",
        beat,
        Some(dev),
        None,
        Some(heartbeat(false)),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &f.router,
        "POST",
        path,
        Some(&access),
        None,
        Some(command(false)),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn revoked_edge_cannot_rejoin_with_its_spent_invite() {
    let f = fixture();
    let code = next_invite_code();
    f.invites
        .insert(fresh_invite(&code, "mobile-owner", "mobile-subj"))
        .unwrap();
    let join = json!({"invite_code":code, "endpoint_id":EDGE1, "owner_consent":"self-owned","accepts_tos":true});
    let (status, joined, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/join",
        None,
        None,
        Some(join.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dev = joined["device_token"].as_str().unwrap();
    let outstanding_code = mint_pair_code(&f, dev).await;
    let (access, _) = pair(&f, &mint_pair_code(&f, dev).await).await;
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/wallet/revoke",
        Some(&access),
        None,
        Some(json!({"edge_id":EDGE1})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/billing/join",
        None,
        None,
        Some(join),
    )
    .await;
    let (pair_status, _, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/pair",
        None,
        None,
        Some(json!({"pairing_code":outstanding_code})),
    )
    .await;
    assert_eq!(pair_status, StatusCode::UNAUTHORIZED);
    assert!(!status.is_success());
    assert!(f
        .accounts
        .snapshot()
        .resolve_device(&hash_invite_code(dev))
        .is_none());
}

const GEO_PATH: &str = "/api/v2/billing/ingest/edges/authorized";
const CONSENT: &str = "/api/v1/account/geo-consent";

#[tokio::test]
async fn geo_v2_requires_ingest_and_explicit_activation() {
    let f = fixture();
    assert_eq!(
        call(&f.router, "GET", GEO_PATH, None, None, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&f.router, "GET", GEO_PATH, Some("ingest-token"), None, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert!(
        !call(&f.router, "POST", CONSENT, None, None, Some(json!({})))
            .await
            .0
            .is_success()
    );
}

#[tokio::test]
async fn geo_binding_consent_and_lease_are_independent_from_v1_and_points() {
    let mut f = fixture();
    let joined = join_fresh(&f, EDGE1, "geo-owner").await;
    let dev = joined["device_token"].as_str().unwrap();
    let (access, _) = pair(&f, &mint_pair_code(&f, dev).await).await;
    let other = join_fresh(&f, EDGE2, "other").await;
    let (foreign, _) = pair(
        &f,
        &mint_pair_code(&f, other["device_token"].as_str().unwrap()).await,
    )
    .await;
    let (_, cred, _) = call(
        &f.router,
        "POST",
        "/api/v1/account/credentials",
        Some(&foreign),
        None,
        Some(json!({"label":"geo"})),
    )
    .await;
    let hash = cred["credential_hash"].as_str().unwrap();
    let owner = f.ownership.get(EDGE1).unwrap().owner_id;
    let account = f
        .accounts
        .snapshot()
        .find_by_consumer_credential(hash)
        .unwrap()
        .account_id
        .clone();
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let dir = tempfile::tempdir().unwrap();
    f.router = f
        .router
        .layer(axum::Extension(meow_billing::geo::GeoPilot::new(
            dir.path(),
        )));
    let write = |name: &str, value: &Value| {
        std::fs::write(dir.path().join(name), value.to_string()).unwrap();
    };
    let mut policy = json!({"geo_dispatch":false,"geo_credit":false,"gateway_id":GATEWAY,
        "accounts":[account],"devices":[{"edge_id":EDGE1,"owner_id":owner,"accepted_ts_ms":1}],
        "targets":["127.0.0.1:9099"],"approved_p1_end":time-60});
    write("policy.json", &policy);
    let mut report = json!({"state":"OBSERVING","checks_to_review":[],"start":time-60-604800,
       "end":time-60,"last":time-65,"max_gap_s":30,"samples":21000,"pilots":{"first":{"proofs":3},"second":{"proofs":2}}});
    write("final.json", &report);
    let proof = json!({"gateway_id":GATEWAY,"at":time,"paths":[{"edge_id":EDGE1,"owner_id":owner,
        "accepted_ts_ms":1,"country":"SG","kind":"datacenter","egress_ip":"203.0.113.11",
        "epoch":"one","evidence_id":"proof1","verified_at":time,"valid_until":time+300}]});
    write("paths.json", &proof);
    f.state
        .authenticity
        .report(EDGE1, "203.0.113.11", "gw", time * 1000)
        .unwrap();
    let version = f.state.authenticity.policy().terms_version;
    f.state
        .authenticity
        .accept_terms(EDGE1, &version, "device", time * 1000)
        .unwrap();
    let v1 = || {
        call(
            &f.router,
            "GET",
            "/api/v1/billing/ingest/edges/authorized",
            Some("ingest-token"),
            None,
            None,
        )
    };
    let before = v1().await.1;
    let control = "/api/v1/account/edge-control";
    let consent = |enabled| json!({"edge_id":EDGE1,"accepted_ts_ms":1,"version":"geo-pilot-v1","enabled":enabled,"revision":"initial"});
    let (_, view, _) = call(&f.router, "GET", control, Some(&access), None, None).await;
    assert_eq!(view["edges"][0]["geo"]["consented"], false);
    let display = &view["edges"][0]["geo"];
    assert_eq!(display["admission"], "closed");
    assert_eq!(display["available"], false);
    assert!(display["valid_until"].as_u64().unwrap() <= time + 45);
    let heartbeat = || {
        call(
            &f.router,
            "POST",
            "/api/v1/account/edge-heartbeat",
            Some(dev),
            None,
            Some(
                json!({"connected":true,"local_paused":false,"remote_paused":false,
            "uptime_secs":22,"bytes_relayed":0,"active_streams":0}),
            ),
        )
    };
    let (status, reply, _) = heartbeat().await;
    assert_eq!(status, StatusCode::OK);
    for k in [
        "country",
        "kind",
        "admission",
        "verified_at",
        "valid_until",
        "credit_enabled",
        "consented",
        "version",
    ] {
        assert_eq!(reply["geo"][k], display[k]);
    }
    for k in [
        "owner_id",
        "revision",
        "egress_ip",
        "evidence_id",
        "epoch",
        "paths",
    ] {
        assert!(reply["geo"].get(k).is_none());
    }
    let mut stale_proof = proof.clone();
    stale_proof["at"] = json!(time - 46);
    write("paths.json", &stale_proof);
    let reply = heartbeat().await.1;
    assert!(reply["geo"]["country"].is_null());
    assert_eq!(reply["paused"], false);
    write("paths.json", &proof);
    let path=format!("{GEO_PATH}?version=2&gateway_id={GATEWAY}&nonce=0123456789abcdef0123456789abcdef&credential_hash={hash}");
    let get = || call(&f.router, "GET", &path, Some("ingest-token"), None, None);
    assert!(!get().await.0.is_success());
    policy["geo_dispatch"] = json!(true);
    write("policy.json", &policy);
    assert!(!get().await.0.is_success());
    report["state"] = json!("REVIEW");
    write("final.json", &report);
    assert!(!get().await.0.is_success(), "REVIEW alone cannot open P2");
    use sha2::{Digest, Sha256};
    write(
        "approval.json",
        &json!({"approved_at":time,"report_sha256":hex::encode(Sha256::digest(report.to_string())),
        "gateway_id":GATEWAY,"ingest_sha256":hex::encode(Sha256::digest("ingest-token"))}),
    );
    assert_eq!(get().await.1["edges"], json!([]));
    for token in [dev, &foreign] {
        assert!(!call(
            &f.router,
            "POST",
            CONSENT,
            Some(token),
            None,
            Some(consent(true))
        )
        .await
        .0
        .is_success());
    }
    let mut stale = consent(true);
    stale["accepted_ts_ms"] = json!(2);
    assert!(
        !call(&f.router, "POST", CONSENT, Some(&access), None, Some(stale))
            .await
            .0
            .is_success()
    );
    assert_eq!(
        call(
            &f.router,
            "POST",
            CONSENT,
            Some(&access),
            None,
            Some(consent(true))
        )
        .await
        .0,
        StatusCode::OK
    );
    policy["targets"] = json!(["[::ffff:192.0.2.1]:443"]);
    write("policy.json", &policy);
    assert!(
        !get().await.0.is_success(),
        "mapped addresses cannot prove IPv6"
    );
    policy["targets"] = json!(["127.0.0.1:9099"]);
    write("policy.json", &policy);
    let snapshot = get().await.1;
    assert_eq!(snapshot["edges"][0]["edge_id"], EDGE1, "{snapshot}");
    assert_eq!(snapshot["credit_enabled"], false);
    assert!(!snapshot.to_string().contains("203.0.113.11"));
    assert_eq!(v1().await.1, before);
    let hold = |paused| json!({"edge_id":EDGE1,"accepted_ts_ms":1,"paused":paused});
    for paused in [true, false] {
        assert_eq!(
            call(
                &f.router,
                "POST",
                control,
                Some(&access),
                None,
                Some(hold(paused))
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            get().await.1["edges"].as_array().unwrap().is_empty(),
            paused
        );
    }
    policy["geo_credit"] = json!(true);
    write("policy.json", &policy);
    assert!(!get().await.0.is_success());
    policy["geo_credit"] = json!(false);
    write("policy.json", &policy);
    assert_eq!(
        call(
            &f.router,
            "POST",
            CONSENT,
            Some(&access),
            None,
            Some(consent(false))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(get().await.1["edges"], json!([]));
    assert_eq!(
        call(
            &f.router,
            "POST",
            CONSENT,
            Some(&access),
            None,
            Some(consent(true))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    report["last"] = json!(time - 64);
    write("final.json", &report);
    assert!(!get().await.0.is_success());
    assert_eq!(f.ledger.counters().settled_events, 0);
    assert_eq!(f.ledger.counters().open_reservations, 0);
}

const OWNER_REVIEW: &str = "/api/v1/account/geo-review";
const REVIEW: &str = "/api/v1/billing/geo-review";

struct ReviewAuth;
impl BillingAuth for ReviewAuth {
    fn authenticate(&self, token: &str) -> Option<BillingPrincipal> {
        let (id, role) = match token {
            "viewer-token" => ("reader", BillingRole::Viewer),
            "reviewer-token" => ("first", BillingRole::Operator),
            "same-admin" => ("first", BillingRole::Admin),
            "admin-token" => ("second", BillingRole::Admin),
            _ => return None,
        };
        Some(BillingPrincipal {
            id: id.into(),
            role,
        })
    }
}
fn review_app(state: &BillingApiState, root: &std::path::Path) -> Router {
    let review = meow_billing::geo_ops::Review::open(root, &state.account_secret).unwrap();
    mount_review(state, review)
}
fn mount_review(state: &BillingApiState, review: meow_billing::geo_ops::Review) -> Router {
    let (public, ops) = review.routes(state.clone());
    billing_router(state.clone())
        .merge(billing_join_router(state.clone()))
        .merge(account_router(state.clone()))
        .merge(public)
        .merge(ops)
        .layer(axum::Extension(review))
}
async fn request_review(
    app: &Router,
    actor: &str,
    url: &str,
    body: Option<Value>,
    expected: u16,
) -> Value {
    let (status, r, _) = call(
        app,
        if body.is_some() { "POST" } else { "GET" },
        url,
        Some(actor),
        None,
        body,
    )
    .await;
    assert_eq!(status.as_u16(), expected, "{url} {r}");
    r
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn review_real_wallet_two_person_approval_restart_and_revocation() {
    let f = fixture();
    let joined = join_fresh(&f, EDGE1, "review-user").await;
    let dev = joined["device_token"].as_str().unwrap();
    let (access, _) = pair(&f, &mint_pair_code(&f, dev).await).await;
    let second = join_fresh(&f, EDGE2, "foreign").await;
    let (foreign, _) = pair(
        &f,
        &mint_pair_code(&f, second["device_token"].as_str().unwrap()).await,
    )
    .await;
    let credential = request_review(
        &f.router,
        &access,
        "/api/v1/account/credentials",
        Some(json!({"label":"private-label"})),
        200,
    )
    .await;
    let hash = credential["credential_hash"].as_str().unwrap();
    let me = request_review(&f.router, &access, "/api/v1/account/me", None, 200).await;
    let account = me["account_id"].as_str().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("review");
    std::fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let wal = temp.path().join("billing/ledger.wal");
    let mut state = f.state.clone();
    state.auth = Arc::new(ReviewAuth);
    state.ledger = Arc::new(Ledger::open(&wal).unwrap());
    state
        .ledger
        .adjust(
            &meow_billing::provider_account("review-user"),
            120,
            "seed",
            1,
        )
        .unwrap();
    state
        .ledger
        .adjust(&meow_billing::consumer_account(hash), 500, "seed", 2)
        .unwrap();
    state.ledger.reserve("private-trace", hash, 70, 3).unwrap();
    let original = std::fs::read(&wal).unwrap();
    request_review(
        &account_router(state.clone()),
        &access,
        OWNER_REVIEW,
        None,
        404,
    )
    .await;
    let app = review_app(&state, &root);
    assert!(me.get("geo_review").is_none());
    let enabled = request_review(&app, &access, "/api/v1/account/me", None, 200).await;
    assert_eq!(enabled["geo_review"]["status"], "waiting");
    let users = request_review(
        &app,
        "viewer-token",
        "/api/v1/billing/user-accounts",
        None,
        200,
    )
    .await;
    assert_eq!(users["geo_review_enabled"], true);
    assert!(meow_billing::geo_ops::Review::open(&root, &state.account_secret).is_err());
    let wallet = request_review(&app, &access, "/api/v1/account/wallet", None, 200).await;
    assert_eq!(wallet["total_available"], 550);
    let v = request_review(&app, &access, OWNER_REVIEW, None, 200).await;
    request_review(&app, dev, OWNER_REVIEW, None, 401).await;
    request_review(&app, &access, REVIEW, None, 401).await;
    let consent = json!({"op":"consent","revision":v["revision"],"digest":v["digest"],"binding":v["binding"]});
    request_review(&app, &foreign, OWNER_REVIEW, Some(consent.clone()), 409).await;
    let mine = request_review(&app, &access, OWNER_REVIEW, Some(consent.clone()), 200).await;
    request_review(&app, &access, OWNER_REVIEW, Some(consent), 409).await;
    let list = request_review(&app, "viewer-token", REVIEW, None, 200).await;
    assert_eq!(list["accounts"].as_array().unwrap().len(), 1);
    let alias = list["accounts"][0]["account"].as_str().unwrap();
    let path = format!("{REVIEW}/{alias}");
    assert!(list["accounts"][0]["balance"].is_null());
    let first = json!({"op":"endorse","revision":mine["revision"]});
    request_review(&app, "viewer-token", &path, Some(first.clone()), 403).await;
    let approved = request_review(&app, "reviewer-token", &path, Some(first), 200).await;
    let approve = json!({"op":"approve","revision":approved["revision"]});
    request_review(&app, "reviewer-token", &path, Some(approve.clone()), 403).await;
    request_review(&app, "same-admin", &path, Some(approve.clone()), 403).await;
    let ok = request_review(&app, "admin-token", &path, Some(approve.clone()), 200).await;
    request_review(&app, "admin-token", &path, Some(approve), 409).await;
    drop(app);
    let app = review_app(&state, &root);
    let r = request_review(&app, "viewer-token", REVIEW, None, 200).await;
    assert_eq!(r["credit_enabled"], false);
    assert_eq!(r["dispatch_enabled"], false);
    assert_eq!(r["accounts"][0]["available"], wallet["total_available"]);
    assert_eq!(r["accounts"][0]["hold"], 70);
    assert_eq!(r["accounts"][0]["hold_check"], "matched");
    assert_eq!(r["holds"][0]["status"], "open");
    for private in [
        hash,
        account,
        dev,
        EDGE1,
        "private-trace",
        "private-label",
        "review-user",
    ] {
        assert!(!r.to_string().contains(private));
    }
    let sample: Value = serde_json::from_str(include_str!(
        "../../../docs/runbooks/geo-review-sample.json"
    ))
    .unwrap();
    let checked = request_review(
        &app,
        "viewer-token",
        &format!("{REVIEW}/reconcile"),
        Some(sample),
        200,
    )
    .await;
    assert_eq!(checked["status"], "matched");
    assert_eq!(original, std::fs::read(&wal).unwrap());
    state.ledger.release("private-trace", 5).unwrap();
    let released = request_review(&app, "viewer-token", REVIEW, None, 200).await;
    assert_eq!(released["holds"][0]["status"], "released");
    assert_eq!(released["accounts"][0]["available"], 620);
    drop(app);
    bulk_review_pages(&state, &root, hash).await;
    let app = review_app(&state, &root);
    for i in 0..24 {
        let id = format!("p3-{i}");
        state.ledger.reserve(&id, hash, 2, 10 + i * 2).unwrap();
        state.ledger.release(&id, 11 + i * 2).unwrap();
    }
    let base = format!("{REVIEW}?view=holds&limit=10");
    let a = request_review(&app, "viewer-token", &base, None, 200).await;
    assert_eq!(a["totals"]["holds"], 25);
    assert_eq!(a["holds"].as_array().unwrap().len(), 10);
    assert_eq!(a["totals"]["released"], 25);
    let next = format!("{base}&cursor={}", a["next"].as_str().unwrap());
    let b = request_review(&app, "viewer-token", &next, None, 200).await;
    let last = format!("{base}&cursor={}", b["next"].as_str().unwrap());
    let c = request_review(&app, "viewer-token", &last, None, 200).await;
    assert_eq!(c["holds"].as_array().unwrap().len(), 5);
    assert!(c["next"].is_null());
    let unique: std::collections::HashSet<_> = [&a, &b, &c]
        .iter()
        .flat_map(|v| v["holds"].as_array().unwrap())
        .map(|h| h["trace"].as_str().unwrap())
        .collect();
    assert_eq!(unique.len(), 25);
    request_review(&app, "viewer-token", &format!("{next}f"), None, 409).await;
    request_review(&app, "reviewer-token", &next, None, 409).await;
    request_review(
        &app,
        "viewer-token",
        &next.replace("holds", "events"),
        None,
        409,
    )
    .await;
    request_review(
        &app,
        "viewer-token",
        &format!("{REVIEW}?limit=101"),
        None,
        400,
    )
    .await;
    state.ledger.reserve("late", hash, 2, 90).unwrap();
    request_review(&app, "viewer-token", &next, None, 409).await;
    let after = request_review(&app, "viewer-token", &base, None, 200).await;
    assert_eq!(after["totals"]["open"], 1);
    assert_eq!(after["accounts"][0]["hold_check"], "matched");
    state.ledger.release("late", 91).unwrap();
    let changed = request_review(
        &app,
        &access,
        "/api/v1/account/credentials",
        Some(json!({"label":"scope-change"})),
        200,
    )
    .await;
    assert!(changed["credential_hash"].is_string());
    let stale = request_review(&app, "viewer-token", REVIEW, None, 200).await;
    assert_eq!(stale["accounts"][0]["status"], "stale");
    assert!(stale["accounts"][0]["available"].is_null());
    assert_eq!(stale["holds"], json!([]));
    let frozen = request_review(
        &app,
        "reviewer-token",
        &path,
        Some(json!({"op":"freeze","revision":ok["revision"]})),
        200,
    )
    .await;
    let blocked = request_review(&app, "viewer-token", REVIEW, None, 200).await;
    assert!(blocked["accounts"][0]["available"].is_null());
    assert_eq!(blocked["holds"], json!([]));
    request_review(
        &app,
        &access,
        OWNER_REVIEW,
        Some(json!({"op":"revoke","revision":frozen["revision"]})),
        200,
    )
    .await;
    let revoked = request_review(&app, &access, OWNER_REVIEW, None, 200).await;
    assert_eq!(revoked["status"], "frozen");
    assert_eq!(revoked["can_consent"], false);
    let thaw = json!({"op":"thaw","revision":revoked["revision"]});
    request_review(&app, "reviewer-token", &path, Some(thaw.clone()), 403).await;
    request_review(&app, "admin-token", &path, Some(thaw), 200).await;
    let reset = request_review(&app, &access, OWNER_REVIEW, None, 200).await;
    assert_eq!(reset["status"], "waiting");
    assert_eq!(state.ledger.counters().settled_events, 0);
    assert!(f
        .audit
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|r| r.action == "geo.review.approve"));
    assert_eq!(
        request_review(&app, &access, "/api/v1/account/wallet", None, 200).await["total_available"],
        620
    );
    // An interrupted commit must not leave the previous projection readable.
    std::fs::write(root.join("review.tmp"), b"partial").unwrap();
    request_review(&app,&access,OWNER_REVIEW,Some(json!({"op":"consent","revision":reset["revision"],"digest":reset["digest"],"binding":reset["binding"]})),503).await;
    request_review(&app, "viewer-token", REVIEW, None, 503).await;
    assert_eq!(
        request_review(&app, &access, "/api/v1/account/wallet", None, 200).await["total_available"],
        620
    );
    drop(app);
    assert!(meow_billing::geo_ops::Review::open(&root, &state.account_secret).is_err());
    std::fs::remove_file(root.join("review.tmp")).unwrap();
    assert!(meow_billing::geo_ops::Review::open(&root, &[0; 32]).is_err());
    assert!(meow_billing::geo_ops::Review::open(&root, &[99; 32]).is_err());
    let file = root.join("review.json");
    let raw = std::fs::read_to_string(&file).unwrap();
    assert!(!raw.contains(hash) && !raw.contains("admin-token"));
    std::fs::write(file, raw.replace("approved", "revoked")).unwrap();
    assert!(meow_billing::geo_ops::Review::open(&root, &state.account_secret).is_err());
}

// Replay a separate file made from real reservation and release templates.
// Walk the complete result set over the authenticated HTTP router.
async fn bulk_review_pages(state: &BillingApiState, root: &std::path::Path, hash: &str) {
    use meow_billing::{EntryKind, LedgerStore, WalLedger};
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("bulk.wal");
    let mut store = WalLedger::open(&path).unwrap();
    let entries = state
        .ledger
        .entries(&meow_billing::consumer_account(hash), None, None);
    let pair: Vec<_> = entries
        .into_iter()
        .filter(|e| matches!(e.kind, EntryKind::Reservation | EntryKind::Release))
        .collect();
    assert_eq!(pair.len(), 2);
    for batch in 0..100 {
        let mut chunk = Vec::with_capacity(1000);
        for n in batch * 500..batch * 500 + 500 {
            for (k, e) in pair.iter().enumerate() {
                let mut entry = e.clone();
                entry.seq = 2 * n + 1 + k as u64;
                entry.event_id = format!("synthetic-{n}");
                entry.trace_id = entry.event_id.clone();
                entry.ts_ms = entry.seq;
                chunk.push(entry);
            }
        }
        store.append(&chunk).unwrap();
    }
    drop(store);
    let mut bulk = state.clone();
    bulk.ledger = Arc::new(Ledger::open(&path).unwrap());
    let before = bulk.ledger.counters();
    assert_eq!(before.entries, 100_000);
    let app = review_app(&bulk, root);
    let start = std::time::Instant::now();
    let base = format!("{REVIEW}?view=holds&limit=100");
    let mut next = base.clone();
    let mut seen = std::collections::HashSet::new();
    let mut largest = 0;
    for page in 0..500 {
        let r = request_review(&app, "viewer-token", &next, None, 200).await;
        assert_eq!(r["totals"]["released"], 50_000);
        assert_eq!(r["accounts"][0]["hold_check"], "matched");
        let rows = r["holds"].as_array().unwrap();
        assert_eq!(rows.len(), 100);
        assert_eq!(rows[0]["start"], 99_999 - 200 * page);
        for row in rows {
            assert!(seen.insert(row["trace"].as_str().unwrap().to_owned()));
        }
        largest = largest.max(r.to_string().len());
        if page == 499 {
            assert!(r["next"].is_null());
        } else {
            next = format!("{base}&cursor={}", r["next"].as_str().unwrap());
        }
    }
    assert!(largest < 64 * 1024);
    assert_eq!(seen.len(), 50_000);
    assert_eq!(before.seq, bulk.ledger.counters().seq);
    assert_eq!(bulk.ledger.counters().settled_events, 0);
    eprintln!(
        "P3 bulk: 100000 WAL entries, 500 pages, 50000 unique holds, max {largest} bytes, {:?}",
        start.elapsed()
    );
}

#[path = "account_api/soak.rs"]
mod soak;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_multi_subject_capacity() {
    if std::env::var_os("MEOW_TEST_AUDIT_MIRROR").is_some()
        && std::env::var_os("MEOW_TEST_REVIEW_CHILD").is_none()
    {
        let status = std::process::Command::new("python3")
            .args(["-B", "../../deploy/controller/geo-audit/test_mirror.py"])
            .arg(std::env::current_exe().unwrap())
            .arg("capacity")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let tenant = if std::env::var_os("MEOW_TEST_SOAK").is_some()
        && std::env::var_os("MEOW_TEST_AUDIT_MIRROR").is_some()
    {
        let id: u64 = std::env::var("MEOW_TEST_TENANT").unwrap().parse().unwrap();
        assert!((1..=8).contains(&id));
        id
    } else {
        0
    };
    let subjects: u64 = if tenant > 0 { 64 } else { 32 };
    let seed = 100 + tenant * 100;
    const READERS: usize = 8;
    let f = if tenant == 0 {
        fixture()
    } else {
        fixture_with_secret(rand::random(), |_| {})
    };
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut state = f.state.clone();
    state.auth = Arc::new(ReviewAuth);
    let mirrored = std::env::var_os("MEOW_TEST_AUDIT_MIRROR").is_some();
    let app = if mirrored {
        let path = std::env::var_os("MEOW_GEO_WITNESS_SOCKET").unwrap();
        mount_review(
            &state,
            meow_billing::geo_ops::Review::open_witnessed(
                dir.path(),
                &state.account_secret,
                std::path::Path::new(&path),
            )
            .unwrap(),
        )
    } else {
        review_app(&state, dir.path())
    };
    let mut proposals = vec![];
    for i in 1..=subjects {
        let owner = format!("scale-{tenant}-{i}");
        let joined = join_fresh(&f, &format!("{i:064x}"), &owner).await;
        let code = mint_pair_code(&f, joined["device_token"].as_str().unwrap()).await;
        let (access, _) = pair(&f, &code).await;
        let c = request_review(
            &app,
            &access,
            "/api/v1/account/credentials",
            Some(json!({"label":"load"})),
            200,
        )
        .await;
        let hash = c["credential_hash"].as_str().unwrap();
        state
            .ledger
            .adjust(
                &meow_billing::consumer_account(hash),
                seed as i64,
                "seed",
                1,
            )
            .unwrap();
        state
            .ledger
            .reserve(&format!("synthetic-{i}"), hash, i as i64, 2)
            .unwrap();
        let v = request_review(&app, &access, OWNER_REVIEW, None, 200).await;
        proposals.push((
            access,
            json!({"op":"consent","revision":0,"digest":v["digest"],"binding":v["binding"]}),
        ));
    }
    let mut writes = tokio::task::JoinSet::new();
    for (key, cmd) in proposals {
        let app = app.clone();
        writes.spawn(async move {
            request_review(&app, &key, OWNER_REVIEW, Some(cmd), 200).await;
        });
    }
    while let Some(done) = writes.join_next().await {
        done.unwrap();
    }
    let url = format!("{REVIEW}?limit=100");
    let pending = request_review(&app, "viewer-token", &url, None, 200).await;
    assert_eq!(pending["totals"]["accounts"], subjects);
    for row in pending["accounts"].as_array().unwrap() {
        assert!(row["available"].is_null());
        let endpoint = format!("{REVIEW}/{}", row["account"].as_str().unwrap());
        let app = app.clone();
        let rev = row["revision"].clone();
        writes.spawn(async move {
            let endorsed = request_review(
                &app,
                "reviewer-token",
                &endpoint,
                Some(json!({"op":"endorse","revision":rev})),
                200,
            )
            .await;
            request_review(
                &app,
                "admin-token",
                &endpoint,
                Some(json!({"op":"approve","revision":endorsed["revision"]})),
                200,
            )
            .await;
        });
    }
    while let Some(done) = writes.join_next().await {
        done.unwrap();
    }
    let before = state.ledger.counters().seq;
    let scans = f.risk.scans.load(Ordering::Relaxed);
    let first = request_review(&app, "viewer-token", &url, None, 200).await;
    assert_eq!(
        f.risk.scans.load(Ordering::Relaxed) - scans,
        1,
        "each page must snapshot the identity graph once"
    );
    assert_eq!(first["audit"]["seq"], 3 * subjects);
    assert_eq!(first["audit"]["independent"], mirrored);
    let mut reads = tokio::task::JoinSet::new();
    let barrier = Arc::new(tokio::sync::Barrier::new(READERS));
    let time = std::time::Instant::now();
    for _ in 0..READERS {
        let app = app.clone();
        let url = url.clone();
        let barrier = Arc::clone(&barrier);
        reads.spawn(async move {
            let mut timings = vec![];
            barrier.wait().await;
            for _ in 0..16 {
                let start = std::time::Instant::now();
                let page = request_review(&app, "viewer-token", &url, None, 200).await;
                timings.push(start.elapsed().as_micros());
                assert_eq!(page["totals"]["approved"], subjects);
                assert_eq!(
                    page["totals"]["available"],
                    subjects * seed - subjects * (subjects + 1) / 2
                );
                for row in page["accounts"].as_array().unwrap() {
                    let h: Vec<_> = page["holds"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter(|h| h["account"] == row["account"])
                        .collect();
                    assert_eq!(h.len(), 1);
                    assert_eq!(row["hold"], h[0]["points"]);
                    assert_eq!(row["hold_check"], "matched");
                }
            }
            timings
        });
    }
    let mut timings = vec![];
    while let Some(done) = reads.join_next().await {
        timings.extend(done.unwrap());
    }
    timings.sort_unstable();
    eprintln!(
        "P3 multi: {subjects} subjects, {READERS} readers, {} pages in {:?}, p95={}us",
        timings.len(),
        time.elapsed(),
        timings[timings.len() * 95 / 100]
    );
    let row = &first["accounts"][0];
    let path = format!("{REVIEW}/{}", row["account"].as_str().unwrap());
    let op = json!({"op":"freeze","revision":row["revision"]});
    let (a, b) = tokio::join!(
        call(
            &app,
            "POST",
            &path,
            Some("reviewer-token"),
            None,
            Some(op.clone())
        ),
        call(&app, "POST", &path, Some("reviewer-token"), None, Some(op))
    );
    let mut codes = [a.0.as_u16(), b.0.as_u16()];
    codes.sort_unstable();
    assert_eq!(codes, [200, 409]);
    let after = request_review(&app, "viewer-token", &url, None, 200).await;
    assert_eq!(after["totals"]["approved"], subjects - 1);
    assert_eq!(after["totals"]["holds"], subjects - 1);
    if tenant > 0 {
        soak::run(app, after, url, row["account"].as_str().unwrap(), tenant).await;
    }
    assert_eq!(state.ledger.counters().seq, before);
    assert_eq!(state.ledger.counters().settled_events, 0);
}

#[tokio::test]
async fn product_owner_device_binding_is_single_use() {
    let f = fixture_with_experience(|e| {
        e.self_invite_gateway_id = Some(GATEWAY.into());
        e.self_invite_min_account_age_ms = 0;
    });
    let first = join_fresh(&f, EDGE1, "primary").await;
    let dev = first["device_token"].as_str().unwrap();
    let (acc, _) = pair(&f, &mint_pair_code(&f, dev).await).await;
    let invite = "/api/v1/account/device-invite";
    let req = json!({"edge_id":EDGE2});
    assert!(!call(
        &f.router,
        "POST",
        invite,
        Some(dev),
        None,
        Some(req.clone())
    )
    .await
    .0
    .is_success());
    let (status, issued, _) = call(&f.router, "POST", invite, Some(&acc), None, Some(req)).await;
    assert_eq!(status, StatusCode::OK);
    let join = |id: &str| {
        call(
            &f.router,
            "POST",
            "/api/v1/billing/join",
            None,
            None,
            Some(json!({
                "invite_code":issued["invite_code"],"endpoint_id":id,"owner_consent":"personal","accepts_tos":true
            })),
        )
    };
    assert!(!join(EDGE3).await.0.is_success());
    let (status, second, _) = join(EDGE2).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["account_id"], second["account_id"]);
    assert!(!join(EDGE2).await.0.is_success());
}

#[tokio::test]
async fn product_profile_and_group_do_not_clear_manual_hold() {
    let f = fixture();
    let first = join_fresh(&f, EDGE1, "primary").await;
    let dev = first["device_token"].as_str().unwrap();
    let (acc, _) = pair(&f, &mint_pair_code(&f, dev).await).await;
    join_fresh(&f, EDGE2, "primary").await;
    join_fresh(&f, EDGE3, "unrelated").await;
    let control = "/api/v1/account/edge-control";
    let get = || call(&f.router, "GET", control, Some(&acc), None, None);
    let list = get().await.1;
    let members: Vec<Value> = list["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            json!({
        "edge_id":e["edge_id"],"accepted_ts_ms":e["accepted_ts_ms"]})
        })
        .collect();
    assert_eq!(members.len(), 2);
    let post =
        |path: &'static str, body| call(&f.router, "POST", path, Some(&acc), None, Some(body));
    let profile = "/api/v1/account/edge-profile";
    let limits = json!({"daily_mib":128,"monthly_mib":4096,"upload_kib":256,"download_kib":512,
                       "start_minute":1200,"end_minute":480});
    for m in &members {
        let mut data = m.clone();
        data["name"] = json!("工作机");
        data["group"] = json!("家");
        data["limits"] = limits.clone();
        assert_eq!(post(profile, data.clone()).await.0, StatusCode::OK);
        data["limits"]["start_minute"] = json!(1440);
        assert!(!post(profile, data.clone()).await.0.is_success());
        data["limits"] = limits.clone();
        data["edge_id"] = json!(EDGE3);
        assert_eq!(post(profile, data).await.0, StatusCode::NOT_FOUND);
    }
    let mut hold = members[0].clone();
    hold["paused"] = json!(true);
    assert_eq!(post(control, hold).await.0, StatusCode::OK);
    let group = "/api/v1/account/edge-group";
    let command = |paused| json!({"group":"家","members":members,"paused":paused});
    let mut stale = command(true);
    stale["members"][1]["accepted_ts_ms"] = json!(0);
    assert!(!post(group, stale).await.0.is_success());
    assert_eq!(post(group, command(true)).await.0, StatusCode::OK);
    assert!(get().await.1["edges"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["paused"] == true));
    assert_eq!(post(group, command(false)).await.0, StatusCode::OK);
    for edge in get().await.1["edges"].as_array().unwrap() {
        assert_eq!(edge["paused"], edge["edge_id"] == members[0]["edge_id"]);
        assert_eq!(edge["profile"]["limits"], limits);
    }
}

#[tokio::test]
async fn product_region_is_account_scoped_and_never_dials() {
    let f = fixture();
    let first = join_fresh(&f, EDGE1, "first").await;
    let other = join_fresh(&f, EDGE2, "second").await;
    let (access, _) = pair(
        &f,
        &mint_pair_code(&f, first["device_token"].as_str().unwrap()).await,
    )
    .await;
    let (foreign, _) = pair(
        &f,
        &mint_pair_code(&f, other["device_token"].as_str().unwrap()).await,
    )
    .await;
    let path = "/api/v1/account/connection";
    let before = call(&f.router, "GET", path, Some(&access), None, None)
        .await
        .1;
    let region = "/api/v1/account/region";
    let choice = json!({"country":"JP","residential":true,"sticky":true});
    let save = |v| call(&f.router, "POST", region, Some(&access), None, Some(v));
    assert_eq!(save(choice.clone()).await.0, StatusCode::OK);
    for code in ["ZZ", "jp", "USA", ""] {
        let mut bad = choice.clone();
        bad["country"] = json!(code);
        assert!(!save(bad).await.0.is_success());
    }
    let after = call(&f.router, "GET", path, Some(&access), None, None)
        .await
        .1;
    assert_eq!(after["region"]["preference"], choice);
    assert_eq!(after["region"]["dispatch"], false);
    assert_eq!(after["region"]["credit"], false);
    assert_eq!(after["clash_template"], before["clash_template"]);
    assert!(call(&f.router, "GET", path, Some(&foreign), None, None)
        .await
        .1["region"]["preference"]
        .is_null());
    assert_eq!(save(Value::Null).await.0, StatusCode::OK);
    assert!(call(&f.router, "GET", path, Some(&access), None, None)
        .await
        .1["region"]["preference"]
        .is_null());
}

#[tokio::test]
async fn product_household_is_bound_to_two_authorizations_and_pause_is_independent() {
    let f = fixture();
    let first = join_fresh(&f, EDGE1, "family").await;
    let other = join_fresh(&f, EDGE2, "family").await;
    let stranger = join_fresh(&f, EDGE3, "stranger").await;
    let dev = first["device_token"].as_str().unwrap();
    let (access, _) = pair(&f, &mint_pair_code(&f, dev).await).await;
    let (foreign, _) = pair(
        &f,
        &mint_pair_code(&f, stranger["device_token"].as_str().unwrap()).await,
    )
    .await;
    let path = "/api/v1/account/edge-control";
    let get = || call(&f.router, "GET", path, Some(&access), None, None);
    let post = |body| {
        call(
            &f.router,
            "POST",
            "/api/v1/account/household",
            Some(&access),
            None,
            Some(body),
        )
    };
    let list = get().await.1;
    let binding = |i: usize| {
        let v = &list["edges"][i];
        json!({"edge_id":v["edge_id"],"accepted_ts_ms":v["accepted_ts_ms"]})
    };
    let setup = json!({"action":"create","primary":binding(0),"standby":binding(1)});
    let mut wrong = setup.clone();
    wrong["standby"]["edge_id"] = json!(EDGE3);
    assert!(!post(wrong).await.0.is_success());
    assert!(
        !post(json!({"action":"create","primary":binding(0),"standby":binding(0)}))
            .await
            .0
            .is_success()
    );
    assert_eq!(post(setup.clone()).await.0, StatusCode::OK);
    assert!(!post(setup).await.0.is_success());
    let view = get().await.1;
    let h = &view["household"];
    assert_eq!(h["dispatch"], false);
    assert_eq!(h["credit"], false);
    assert!(h["holder"].is_null());
    assert!(call(&f.router, "GET", path, Some(&foreign), None, None)
        .await
        .1["household"]
        .is_null());
    let pause = json!({"action":"pause","revision":h["revision"]});
    assert!(!call(
        &f.router,
        "POST",
        "/api/v1/account/household",
        Some(&foreign),
        None,
        Some(pause.clone())
    )
    .await
    .0
    .is_success());
    let mut single = binding(0);
    single["paused"] = json!(true);
    assert_eq!(
        call(&f.router, "POST", path, Some(&access), None, Some(single))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(post(pause.clone()).await.0, StatusCode::OK);
    assert!(!post(pause).await.0.is_success());
    let held = get().await.1;
    let rev = &held["household"]["revision"];
    assert!(!post(json!({"action":"remove","revision":rev}))
        .await
        .0
        .is_success());
    for token in [dev, other["device_token"].as_str().unwrap()] {
        let status = json!({"connected":true,"local_paused":false,"remote_paused":false,"active_streams":0,"bytes_relayed":0,"uptime_secs":1});
        let reply = call(
            &f.router,
            "POST",
            "/api/v1/account/edge-heartbeat",
            Some(token),
            None,
            Some(status),
        )
        .await
        .1;
        assert_eq!(reply["paused"], true);
    }
    assert_eq!(
        post(json!({"action":"resume","revision":rev})).await.0,
        StatusCode::OK
    );
    let resumed = get().await.1;
    for v in resumed["edges"].as_array().unwrap() {
        assert_eq!(v["paused"], v["edge_id"] == binding(0)["edge_id"]);
    }
    assert_eq!(
        post(json!({"action":"remove","revision":resumed["household"]["revision"]}))
            .await
            .0,
        StatusCode::OK
    );
    assert!(get().await.1["household"].is_null());
}

#[tokio::test]
async fn product_resident_health_never_impersonates_forwarding_heartbeat() {
    let f = fixture();
    let first = join_fresh(&f, EDGE1, "appliance").await;
    let dev = first["device_token"].as_str().unwrap();
    let (access, _) = pair(&f, &mint_pair_code(&f, dev).await).await;
    let post = |token, body| {
        call(
            &f.router,
            "POST",
            "/api/v1/account/resident-heartbeat",
            Some(token),
            None,
            Some(body),
        )
    };
    let data = json!({"arch":"aarch64","health":"low_memory","version":1});
    assert!(!post(&access, data.clone()).await.0.is_success());
    let (status, response, _) = post(dev, data).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response["edge_id"], EDGE1);
    assert_eq!(response["dispatch"], false);
    assert_eq!(response["credit"], false);
    assert!(!post(
        dev,
        json!({"arch":"x86_64","health":"ok","version":1,"edge_id":EDGE2})
    )
    .await
    .0
    .is_success());
    let list = call(
        &f.router,
        "GET",
        "/api/v1/account/edge-control",
        Some(&access),
        None,
        None,
    )
    .await
    .1;
    assert_eq!(list["edges"][0]["resident"]["health"], "low_memory");
    assert_eq!(list["edges"][0]["online"], false);
    assert!(list["edges"][0]["status"].is_null());
}
