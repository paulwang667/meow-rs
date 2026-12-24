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
    account_router, billing_join_router, billing_router, BillingApiState, BillingAudit,
    BillingAuditRecord, BillingAuth, BillingEdgeAuthenticity, BillingEdgeOwnership,
    BillingPricingControl, BillingPrincipal, BillingRiskControl, BillingRole, EdgeOwnerError,
    EdgeOwnershipChange, EdgeOwnershipView, PricingControlError, RiskControlError,
    StaticAuditSource,
};
use meow_billing::{
    hash_contact, hash_invite_code, AccountState, AccountStore, AuthenticityError,
    AuthenticityPolicy, DeviceCredential, EdgeAuthenticityStore, EdgeEligibilityView,
    EligibilityEvent, EligibilityStatus, IdentityGraph, IdentityLink, Invite, InviteBootstrap,
    InviteStore, MemoryAccountStore, MemoryInviteStore, MemoryLedger, NetworkDirectory,
    NewRateCard, PairingCode, PricingSnapshot, ProviderQuality, RateCard, RateTable, RiskPolicy,
    CURRENT_PLATFORM_TERMS_VERSION,
};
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

#[derive(Default)]
struct TestRiskControl {
    graph: IdentityGraph,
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
    accounts: Arc<MemoryAccountStore>,
    invites: Arc<MemoryInviteStore>,
    ownership: Arc<TestOwnership>,
    audit: Arc<TestAudit>,
}

fn fixture() -> Fixture {
    let accounts = Arc::new(MemoryAccountStore::new());
    let invites = Arc::new(MemoryInviteStore::new());
    let ownership = Arc::new(TestOwnership::default());
    let audit = Arc::new(TestAudit::default());
    let authenticity = Arc::new(TestAuthenticity::new());
    let state = BillingApiState {
        ledger: Arc::new(
            meow_billing::Ledger::with_store_and_risk_and_rates(
                Box::new(MemoryLedger::default()),
                RiskPolicy::default(),
                Arc::new(IdentityGraph::new()),
                Arc::new(RateTable::new()),
            )
            .unwrap(),
        ),
        auth: Arc::new(TestAuth),
        audit: Arc::clone(&audit) as Arc<dyn BillingAudit>,
        audit_source: Arc::new(StaticAuditSource::default()),
        ownership: Arc::clone(&ownership) as Arc<dyn BillingEdgeOwnership>,
        risk: Arc::new(TestRiskControl::default()) as Arc<dyn BillingRiskControl>,
        pricing: Arc::new(TestPricing) as Arc<dyn BillingPricingControl>,
        authenticity: Arc::clone(&authenticity) as Arc<dyn BillingEdgeAuthenticity>,
        invites: Arc::clone(&invites) as Arc<dyn InviteStore>,
        accounts: Arc::clone(&accounts) as Arc<dyn AccountStore>,
        account_secret: SECRET,
    };
    Fixture {
        router: billing_router(state.clone())
            .merge(billing_join_router(state.clone()))
            .merge(account_router(state)),
        accounts,
        invites,
        ownership,
        audit,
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
