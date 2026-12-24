//! P2-1 remote billing acceptance tests: a real HTTP controller exposing the
//! ingest router from `meow-billing`, and `RemoteBillingSink` settling over
//! the network with a durable local spool.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use meow_billing::api::{
    billing_ingest_router, BillingEdgeAuthenticity, BillingEdgeOwnership, BillingIngestAuth,
    BillingIngestState, EdgeOwnerError, EdgeOwnershipChange, EdgeOwnershipView,
};
use meow_billing::{
    consumer_account, provider_account, AccountStatus, EdgeAuthenticityStore, Ledger,
    MemoryAccountStore, MemoryLedger, NetworkDirectory, RiskPolicy, MIB,
};
use meow_common::{BillingError, BillingEvent, BillingSink};
use meow_iroh::observability::{self, AlertKind};
use meow_iroh::remote_billing::{
    RemoteBillingConfig, RemoteBillingSink, RemoteBillingStats, BILLING_ENDPOINT_ENV,
};
use meow_iroh::ChannelBillingSink;

const CRED: &str = "cred_12345678";
const EDGE: &str = "abababababababababababababababababababababababababababababababab";
const OWNER: &str = "owner-a";
const INGEST_TOKEN: &str = "ingest-secret";

struct NoOwnership;

impl BillingEdgeOwnership for NoOwnership {
    fn bind(
        &self,
        _edge_id: &str,
        _owner_id: &str,
        _agreement_version: &str,
        _actor: &str,
        _ts_ms: u64,
    ) -> Result<EdgeOwnershipView, EdgeOwnerError> {
        Err(EdgeOwnerError::NotFound)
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

    fn get(&self, _edge_id: &str) -> Option<EdgeOwnershipView> {
        None
    }

    fn list(&self) -> Vec<EdgeOwnershipView> {
        Vec::new()
    }

    fn history(&self, _edge_id: &str) -> Vec<EdgeOwnershipChange> {
        Vec::new()
    }

    fn authorized(&self) -> Vec<EdgeOwnershipView> {
        Vec::new()
    }
}

struct TestIngestAuth;

impl BillingIngestAuth for TestIngestAuth {
    fn authenticate(&self, token: &str) -> bool {
        token == INGEST_TOKEN
    }
}

struct NoopAudit;

impl meow_billing::api::BillingAudit for NoopAudit {
    fn append(&self, _record: meow_billing::api::BillingAuditRecord) {}
}

struct GateState {
    up: AtomicBool,
    auth_delay: Duration,
    finalize_delay: Duration,
}

async fn gate(State(state): State<Arc<GateState>>, req: Request<Body>, next: Next) -> Response {
    if !state.up.load(Ordering::SeqCst) {
        return (StatusCode::SERVICE_UNAVAILABLE, "controller down").into_response();
    }
    let path = req.uri().path();
    if path.ends_with("/edges/authorized") && !state.auth_delay.is_zero() {
        tokio::time::sleep(state.auth_delay).await;
    }
    if path.ends_with("/finalize") && !state.finalize_delay.is_zero() {
        tokio::time::sleep(state.finalize_delay).await;
    }
    next.run(req).await
}

struct IngestServer {
    addr: SocketAddr,
    state: Arc<GateState>,
    handle: tokio::task::JoinHandle<()>,
}

impl IngestServer {
    async fn start(ledger: Arc<Ledger>) -> Self {
        Self::start_with_auth_delay(ledger, Duration::ZERO).await
    }

    async fn start_with_auth_delay(ledger: Arc<Ledger>, auth_delay: Duration) -> Self {
        Self::start_with_delays(ledger, auth_delay, Duration::ZERO).await
    }

    async fn start_with_delays(
        ledger: Arc<Ledger>,
        auth_delay: Duration,
        finalize_delay: Duration,
    ) -> Self {
        let state = Arc::new(GateState {
            up: AtomicBool::new(true),
            auth_delay,
            finalize_delay,
        });
        let ingest = BillingIngestState {
            ledger,
            auth: Arc::new(TestIngestAuth),
            ownership: Arc::new(NoOwnership),
            authenticity: Arc::new(EdgeAuthenticityStore::permissive(Arc::new(
                NetworkDirectory::default(),
            ))) as Arc<dyn BillingEdgeAuthenticity>,
            audit: Arc::new(NoopAudit),
            accounts: Arc::new(MemoryAccountStore::new()),
        };
        let router = billing_ingest_router(ingest)
            .layer(middleware::from_fn_with_state(Arc::clone(&state), gate));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            addr,
            state,
            handle,
        }
    }

    fn set_up(&self, up: bool) {
        self.state.up.store(up, Ordering::SeqCst);
    }

    fn stop(self) {
        self.handle.abort();
    }
}

fn test_ledger() -> Arc<Ledger> {
    let ledger = Arc::new(Ledger::with_store(Box::new(MemoryLedger::default())).unwrap());
    ledger.link_edge(EDGE, OWNER);
    ledger
        .adjust(&consumer_account(CRED), 1000, "initial grant", 1)
        .unwrap();
    ledger
}

fn remote_config(addr: SocketAddr, spool: PathBuf) -> RemoteBillingConfig {
    let mut cfg = RemoteBillingConfig::new(format!("http://{addr}"), INGEST_TOKEN, spool);
    cfg.timeout = Duration::from_millis(1_000);
    cfg.retry_interval = Duration::from_millis(100);
    cfg
}

fn event(trace_id: &str, mib_total: u64) -> BillingEvent {
    let half = mib_total / 2;
    let bytes_out = half * MIB as u64;
    let bytes_in = (mib_total - half) * MIB as u64;
    BillingEvent {
        trace_id: trace_id.into(),
        start_ts_ms: now_ms(),
        end_ts_ms: now_ms(),
        credential_hash: CRED.into(),
        edge_id: EDGE.into(),
        outcome: meow_common::BILLABLE_OUTCOME.into(),
        bytes_out,
        bytes_in,
        billable_bytes: bytes_out + bytes_in,
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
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
async fn remote_sink_settles_over_http_and_maps_error_codes() {
    let ledger = test_ledger();
    let server = IngestServer::start(Arc::clone(&ledger)).await;
    let dir = tempfile::tempdir().unwrap();
    let sink = RemoteBillingSink::spawn(remote_config(server.addr, dir.path().join("spool.json")))
        .unwrap();

    // Pre-dial reserve then settle 2 MiB: 20 debit = 14 credit + 6 fee.
    sink.reserve("t-remote-1", CRED, 160).unwrap();
    sink.finalize(event("t-remote-1", 2)).unwrap();
    wait_until(|| {
        ledger
            .account(&consumer_account(CRED))
            .is_some_and(|(_, s)| s.balance == 980 && s.hold == 0)
    })
    .await;
    let (_, provider) = ledger.account(&provider_account(OWNER)).unwrap();
    assert_eq!(provider.balance, 14);
    let entries_before = ledger.entries(&consumer_account(CRED), None, None).len();

    // Duplicate finalize is an idempotent 200 settled=false on the wire.
    sink.finalize(event("t-remote-1", 2)).unwrap();
    wait_until(|| sink.stats().delivered_total == 2).await;
    let (_, consumer) = ledger.account(&consumer_account(CRED)).unwrap();
    assert_eq!(consumer.balance, 980);
    assert_eq!(
        ledger.entries(&consumer_account(CRED), None, None).len(),
        entries_before
    );

    // Machine-readable rejection codes map to BillingError variants.
    assert!(matches!(
        sink.reserve("t-remote-poor", CRED, 5_000),
        Err(BillingError::InsufficientPoints)
    ));
    ledger.set_account_status("consumer:cred_deadbeef", AccountStatus::Suspended);
    assert!(matches!(
        sink.reserve("t-remote-susp", "cred_deadbeef", 10),
        Err(BillingError::Suspended(_))
    ));

    // Release path: reserve then release returns the hold.
    sink.reserve("t-remote-rel", CRED, 50).unwrap();
    sink.release("t-remote-rel").unwrap();
    wait_until(|| {
        ledger
            .account(&consumer_account(CRED))
            .is_some_and(|(_, s)| s.hold == 0)
    })
    .await;

    wait_until(|| sink.stats().delivered_total == 3).await;
    let stats = sink.stats();
    assert_eq!(stats.pending, 0);
    assert_eq!(stats.spooled_total, 0);
    // finalize + duplicate finalize + release (reserve is not a delivery).
    assert_eq!(stats.delivered_total, 3);
    drop(sink);
    server.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_sink_spools_across_outage_and_restart_then_replays() {
    let ledger = test_ledger();
    let server = IngestServer::start(Arc::clone(&ledger)).await;
    let dir = tempfile::tempdir().unwrap();
    let spool = dir.path().join("spool.json");

    let sink = RemoteBillingSink::spawn(remote_config(server.addr, spool.clone())).unwrap();
    sink.reserve("t-spool-a", CRED, 160).unwrap();
    sink.reserve("t-spool-b", CRED, 160).unwrap();

    // Controller outage: both finalizes are durably spooled by the delivery
    // workers after the enqueue calls already returned Ok.
    server.set_up(false);
    let before_alerts = observability::observability().alert_snapshot().len();
    sink.finalize(event("t-spool-a", 2)).unwrap();
    sink.finalize(event("t-spool-b", 2)).unwrap();
    wait_until(|| {
        let stats = sink.stats();
        stats.pending == 2 && stats.spooled_total == 2
    })
    .await;
    let stats = sink.stats();
    assert_eq!(stats.pending, 2);
    assert_eq!(stats.spooled_total, 2);
    assert_eq!(stats.spool_errors, 0);
    let mut spooled_ids: Vec<String> = std::fs::read_to_string(&spool)
        .unwrap()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|record| {
            let event = record.get("op")?.get("event")?;
            serde_json::from_value::<BillingEvent>(event.clone()).ok()
        })
        .map(|event| event.trace_id)
        .collect();
    spooled_ids.sort();
    assert_eq!(spooled_ids, vec!["t-spool-a", "t-spool-b"]);
    // Concurrent workers spool in completion order, so the first offline
    // alert may name either trace.
    wait_until(|| {
        observability::observability()
            .alert_snapshot()
            .iter()
            .skip(before_alerts)
            .any(|a| {
                matches!(
                    &a.kind,
                    AlertKind::BillingUnavailable { trace_id }
                        if trace_id == "t-spool-a" || trace_id == "t-spool-b"
                )
            })
    })
    .await;
    // Nothing was settled during the outage; holds remain frozen.
    let (_, consumer) = ledger.account(&consumer_account(CRED)).unwrap();
    assert_eq!((consumer.balance, consumer.hold), (1000, 320));

    // Simulate a gateway process restart after a crash mid-append: a partial
    // trailing spool record must be discarded, leaving the two durable ops.
    drop(sink);
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&spool)
            .unwrap();
        file.write_all(br#"{"kind":"op","seq":99,"op":{"op":"release""#)
            .unwrap();
        file.sync_all().unwrap();
    }
    server.set_up(true);
    let restarted = RemoteBillingSink::spawn(remote_config(server.addr, spool.clone())).unwrap();
    wait_until(|| {
        restarted.stats().pending == 0
            && ledger
                .account(&consumer_account(CRED))
                .is_some_and(|(_, s)| s.balance == 960 && s.hold == 0)
    })
    .await;
    let (_, provider) = ledger.account(&provider_account(OWNER)).unwrap();
    assert_eq!(provider.balance, 28);
    assert_eq!(ledger.counters().settled_events, 2);
    let remaining = std::fs::read_to_string(&spool).unwrap();
    assert!(remaining.is_empty(), "spool is compacted after replay");

    drop(restarted);
    server.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_sink_maps_risk_rejections_to_risk_error() {
    let ledger = Arc::new(
        Ledger::with_store_and_risk(
            Box::new(MemoryLedger::default()),
            RiskPolicy {
                trust_freeze_ms: 0,
                max_concurrent_tunnels: 1,
                ..RiskPolicy::default()
            },
            Arc::new(meow_billing::IdentityGraph::new()),
        )
        .unwrap(),
    );
    ledger.link_edge(EDGE, OWNER);
    ledger
        .adjust(&consumer_account(CRED), 1000, "initial grant", 1)
        .unwrap();
    let server = IngestServer::start(Arc::clone(&ledger)).await;
    let dir = tempfile::tempdir().unwrap();
    let sink = RemoteBillingSink::spawn(remote_config(server.addr, dir.path().join("spool.json")))
        .unwrap();

    sink.reserve("t-risk-1", CRED, 160).unwrap();
    assert!(matches!(
        sink.reserve("t-risk-2", CRED, 160),
        Err(BillingError::RiskRejected(_))
    ));
    sink.release("t-risk-1").unwrap();
    wait_until(|| {
        ledger
            .account(&consumer_account(CRED))
            .is_some_and(|(_, s)| s.hold == 0)
    })
    .await;
    assert_eq!(sink.stats().spool_errors, 0);
    drop(sink);
    server.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_sink_drops_permanent_errors_and_bounds_spool() {
    let ledger = test_ledger();
    let server = IngestServer::start(Arc::clone(&ledger)).await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = remote_config(server.addr, dir.path().join("spool.json"));
    cfg.max_spool = 1;
    let sink = RemoteBillingSink::spawn(cfg).unwrap();

    // 409 missing reservation is permanent: accepted as "dropped", not spooled.
    sink.finalize(event("t-missing-reservation", 2)).unwrap();
    wait_until(|| sink.stats().dropped_permanent == 1).await;
    let stats: RemoteBillingStats = sink.stats();
    assert_eq!(stats.pending, 0);

    // Outage + max_spool=1: the pool spools one settlement and drops the
    // other, counting it as a spool error and raising an alert.
    server.set_up(false);
    let before_alerts = observability::observability().alert_snapshot().len();
    sink.finalize(event("t-overflow-1", 2)).unwrap();
    sink.finalize(event("t-overflow-2", 2)).unwrap();
    wait_until(|| {
        let stats = sink.stats();
        stats.pending == 1 && stats.spooled_total == 1 && stats.spool_errors == 1
    })
    .await;
    let stats = sink.stats();
    assert_eq!(stats.pending, 1);
    assert_eq!(stats.spooled_total, 1);
    assert_eq!(stats.spool_errors, 1);
    // One alert for the controller outage, one for the dropped overflow op.
    wait_until(|| observability::observability().alert_snapshot().len() >= before_alerts + 2).await;
    drop(sink);
    server.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_authorization_refresh_does_not_block_online_billing() {
    let ledger = test_ledger();
    // The authorized-edge feed hangs longer than the sink timeout, while the
    // ingest reserve/finalize endpoints keep responding immediately.
    let server =
        IngestServer::start_with_auth_delay(Arc::clone(&ledger), Duration::from_millis(1_500))
            .await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = remote_config(server.addr, dir.path().join("spool.json"));
    cfg.timeout = Duration::from_millis(600);
    let sink = RemoteBillingSink::spawn(cfg).unwrap();

    // Give the maintenance thread time to enter the slow authorization fetch.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let started = Instant::now();
    sink.reserve("t-fast-reserve", CRED, 160).unwrap();
    sink.finalize(event("t-fast-reserve", 2)).unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(400),
        "online billing waited for the slow maintenance cycle: {elapsed:?}"
    );
    wait_until(|| {
        ledger
            .account(&consumer_account(CRED))
            .is_some_and(|(_, s)| s.balance == 980 && s.hold == 0)
    })
    .await;
    drop(sink);
    server.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delivery_workers_run_in_parallel_and_reserve_stays_responsive() {
    let ledger = test_ledger();
    // Every finalize takes 500 ms on the controller: four of them can only
    // finish in ~500 ms when the pool delivers them concurrently (a serial
    // worker needs >= 2 s), and a reserve issued meanwhile must not wait.
    let server = IngestServer::start_with_delays(
        Arc::clone(&ledger),
        Duration::ZERO,
        Duration::from_millis(500),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = remote_config(server.addr, dir.path().join("spool.json"));
    cfg.timeout = Duration::from_secs(3);
    cfg.workers = 4;
    let sink = RemoteBillingSink::spawn(cfg).unwrap();

    for i in 1..=4 {
        sink.reserve(&format!("t-par-{i}"), CRED, 160).unwrap();
    }
    let started = Instant::now();
    for i in 1..=4 {
        sink.finalize(event(&format!("t-par-{i}"), 2)).unwrap();
    }
    let enqueue_elapsed = started.elapsed();
    assert!(
        enqueue_elapsed < Duration::from_millis(200),
        "finalize must enqueue and return immediately, took {enqueue_elapsed:?}"
    );

    // Reserve uses its own priority worker and must stay fast while all four
    // delivery workers are blocked on slow finalize responses.
    let reserve_started = Instant::now();
    sink.reserve("t-par-extra", CRED, 160).unwrap();
    let reserve_elapsed = reserve_started.elapsed();
    assert!(
        reserve_elapsed < Duration::from_millis(300),
        "reserve waited behind slow finalizes: {reserve_elapsed:?}"
    );
    sink.release("t-par-extra").unwrap();

    wait_until(|| {
        sink.stats().delivered_total == 5
            && sink.stats().pending == 0
            && ledger
                .account(&consumer_account(CRED))
                .is_some_and(|(_, s)| s.balance == 920 && s.hold == 0)
    })
    .await;
    let settle_elapsed = started.elapsed();
    assert!(
        settle_elapsed < Duration::from_millis(1_500),
        "four 500 ms finalizes were serialized: {settle_elapsed:?}"
    );
    assert_eq!(sink.stats().spooled_total, 0);
    drop(sink);
    server.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_flag_flows_through_channel_wrapper() {
    let dir = tempfile::tempdir().unwrap();

    // Default: fail-open (P1 degradation semantics).
    let open = RemoteBillingConfig::new(
        "http://127.0.0.1:1",
        INGEST_TOKEN,
        dir.path().join("open.json"),
    );
    assert!(!open.fail_closed);
    let open_sink = RemoteBillingSink::spawn(open).unwrap();
    let (open_wrapped, open_worker) = ChannelBillingSink::spawn(open_sink, 8);
    assert!(!open_wrapped.fail_closed());
    drop(open_wrapped);
    open_worker.await.unwrap();

    // Opt-in fail-closed must be visible to the pool through the wrapper.
    let mut closed = RemoteBillingConfig::new(
        "http://127.0.0.1:1",
        INGEST_TOKEN,
        dir.path().join("closed.json"),
    );
    closed.timeout = Duration::from_millis(200);
    closed.fail_closed = true;
    let closed_sink = RemoteBillingSink::spawn(closed).unwrap();
    let (closed_wrapped, closed_worker) = ChannelBillingSink::spawn(closed_sink, 8);
    assert!(closed_wrapped.fail_closed());
    drop(closed_wrapped);
    closed_worker.await.unwrap();

    // Unreachable controller: reserve reports Unavailable (pool then either
    // degrades or refuses based on fail_closed()).
    let unreachable = RemoteBillingConfig::new(
        "http://127.0.0.1:1",
        INGEST_TOKEN,
        dir.path().join("reserve.json"),
    );
    let mut unreachable = unreachable;
    unreachable.timeout = Duration::from_millis(200);
    let sink = RemoteBillingSink::spawn(unreachable).unwrap();
    assert!(matches!(
        sink.reserve("t-unreachable", CRED, 160),
        Err(BillingError::Unavailable)
    ));
    // The test env does not define the endpoint; from_env stays disabled.
    if std::env::var(BILLING_ENDPOINT_ENV).is_err() {
        assert!(meow_iroh::RemoteBillingConfig::from_env()
            .unwrap()
            .is_none());
    }
}
