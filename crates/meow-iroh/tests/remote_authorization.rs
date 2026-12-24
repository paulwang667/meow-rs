//! P2-2 remote gateway acceptance: the remote billing worker polls the
//! controller's authorized-edge feed and installs it as the process-wide
//! pool authorization set; revocation takes effect on the next poll.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use meow_billing::api::{
    billing_ingest_router, BillingAudit, BillingAuditRecord, BillingEdgeAuthenticity,
    BillingEdgeOwnership, BillingIngestAuth, BillingIngestState, EdgeOwnerError,
    EdgeOwnershipChange, EdgeOwnershipView,
};
use meow_billing::{
    AuthenticityPolicy, EdgeAuthenticityStore, Ledger, MemoryAccountStore, MemoryLedger,
    NetworkDirectory, CURRENT_TERMS_VERSION,
};
use meow_iroh::remote_billing::{RemoteBillingConfig, RemoteBillingSink};
use meow_iroh::{enforcement_enabled, is_edge_authorized, set_authorized_edges};

const EDGE: &str = "abababababababababababababababababababababababababababababababab";
const OTHER: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
const INGEST_TOKEN: &str = "ingest-secret";

struct NoopAudit;

impl BillingAudit for NoopAudit {
    fn append(&self, _record: BillingAuditRecord) {}
}

struct TestIngestAuth;

impl BillingIngestAuth for TestIngestAuth {
    fn authenticate(&self, token: &str) -> bool {
        token == INGEST_TOKEN
    }
}

#[derive(Default)]
struct MutableOwnership(Mutex<Vec<EdgeOwnershipView>>);

impl MutableOwnership {
    fn set_active(&self, ids: &[&str]) {
        let views = ids
            .iter()
            .map(|edge_id| EdgeOwnershipView {
                edge_id: (*edge_id).to_owned(),
                owner_id: "owner-a".into(),
                agreement_version: "residential-edge-v1".into(),
                accepted_ts_ms: 1,
                accepted_by: "test".into(),
                active: true,
                revoked_ts_ms: None,
                revoked_by: None,
                revoke_reason: None,
            })
            .collect();
        *self.0.lock().unwrap() = views;
    }
}

impl BillingEdgeOwnership for MutableOwnership {
    fn bind(
        &self,
        _edge_id: &str,
        _owner_id: &str,
        _agreement_version: &str,
        _actor: &str,
        _ts_ms: u64,
    ) -> Result<EdgeOwnershipView, EdgeOwnerError> {
        Err(EdgeOwnerError::Invalid("unused in test"))
    }

    fn revoke(
        &self,
        _edge_id: &str,
        _actor: &str,
        _reason: &str,
        _ts_ms: u64,
    ) -> Result<EdgeOwnershipView, EdgeOwnerError> {
        Err(EdgeOwnerError::NotFound)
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
        Vec::new()
    }

    fn authorized(&self) -> Vec<EdgeOwnershipView> {
        self.0.lock().unwrap().clone()
    }
}

async fn start_server(ownership: Arc<MutableOwnership>) -> SocketAddr {
    start_server_with_accounts(ownership, Arc::new(MemoryAccountStore::new())).await
}

async fn start_server_with_accounts(
    ownership: Arc<MutableOwnership>,
    accounts: Arc<MemoryAccountStore>,
) -> SocketAddr {
    let ledger = Arc::new(Ledger::with_store(Box::new(MemoryLedger::default())).unwrap());
    let authenticity = EdgeAuthenticityStore::new(
        Arc::new(NetworkDirectory::default()),
        AuthenticityPolicy {
            require_verification: false,
            terms_version: CURRENT_TERMS_VERSION.into(),
            blocked_domains: BTreeSet::from(["example.com".to_owned()]),
        },
    )
    .unwrap();
    let router: Router = billing_ingest_router(BillingIngestState {
        ledger,
        auth: Arc::new(TestIngestAuth),
        ownership,
        authenticity: Arc::new(authenticity) as Arc<dyn BillingEdgeAuthenticity>,
        audit: Arc::new(NoopAudit),
        accounts,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    addr
}

async fn wait_until<F: Fn() -> bool>(pred: F) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !pred() {
        assert!(
            Instant::now() < deadline,
            "condition not met before timeout"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_sink_polls_authorized_edges_and_drops_revoked_ones() {
    set_authorized_edges(None);
    let ownership = Arc::new(MutableOwnership::default());
    ownership.set_active(&[EDGE]);
    let addr = start_server(Arc::clone(&ownership)).await;

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = RemoteBillingConfig::new(
        format!("http://{addr}"),
        INGEST_TOKEN,
        dir.path().join("spool.json"),
    );
    cfg.timeout = Duration::from_millis(1_000);
    cfg.retry_interval = Duration::from_millis(50);
    let sink = RemoteBillingSink::spawn(cfg).unwrap();

    wait_until(|| enforcement_enabled() && is_edge_authorized(EDGE)).await;
    assert!(
        !is_edge_authorized(OTHER),
        "an edge without an active agreement must not be dispatchable"
    );
    assert!(
        meow_iroh::is_target_blocked("api.example.com"),
        "gateway must install the controller's target domain blocklist"
    );

    // Revoking EDGE and authorizing OTHER becomes visible on a later poll.
    ownership.set_active(&[OTHER]);
    wait_until(|| is_edge_authorized(OTHER) && !is_edge_authorized(EDGE)).await;

    // Empty active set: nothing is dispatchable while enforcement is on.
    ownership.set_active(&[]);
    wait_until(|| enforcement_enabled() && !is_edge_authorized(OTHER)).await;

    drop(sink);
    set_authorized_edges(None);
    meow_iroh::set_blocked_domains(None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_sink_polls_consumer_credentials_and_installs_auth() {
    use meow_billing::account::ConsumerCredential;
    use meow_billing::AccountStore;
    use meow_common::consumer_auth::{self, verify_consumer_auth};

    const CRED: &str = "cred_abcdef0123456789abcdef0123456789abcdef";
    const PASS: &str = "ps_0123456789abcdef0123456789abcdef";

    consumer_auth::set_consumer_auth(None);
    set_authorized_edges(None);
    let ownership = Arc::new(MutableOwnership::default());
    ownership.set_active(&[EDGE]);
    let accounts = Arc::new(MemoryAccountStore::new());
    let addr = start_server_with_accounts(ownership, Arc::clone(&accounts)).await;

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = RemoteBillingConfig::new(
        format!("http://{addr}"),
        INGEST_TOKEN,
        dir.path().join("spool.json"),
    );
    cfg.timeout = Duration::from_millis(1_000);
    cfg.retry_interval = Duration::from_millis(50);
    cfg.auth_refresh_interval = Duration::from_millis(1_000);
    let sink = RemoteBillingSink::spawn(cfg).unwrap();

    accounts
        .update(&mut |state| {
            let mut cred = ConsumerCredential {
                account_id: "acct_remote".into(),
                credential_hash: CRED.into(),
                label: "remote".into(),
                source: "self_issued".into(),
                created_ts_ms: 1,
                proxy_pass_digest: None,
                inbound_digest: None,
                disabled: false,
                disabled_ts_ms: None,
            };
            cred.set_proxy_pass(&[0u8; 32], PASS);
            state.consumer_credentials.push(cred);
            Ok(())
        })
        .unwrap();

    wait_until(|| {
        consumer_auth::consumer_auth_enabled()
            && verify_consumer_auth(&format!("{CRED}-region-us"), PASS).as_deref() == Some(CRED)
    })
    .await;
    assert!(verify_consumer_auth(CRED, "ps_wrong").is_none());

    accounts
        .update(&mut |state| {
            state.consumer_credentials[0].revoke(2);
            Ok(())
        })
        .unwrap();
    wait_until(|| verify_consumer_auth(CRED, PASS).is_none()).await;

    drop(sink);
    consumer_auth::set_consumer_auth(None);
    set_authorized_edges(None);
    meow_iroh::set_blocked_domains(None);
}
