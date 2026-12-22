//! P1 billing data-plane e2e over a REAL in-process iroh-relay server.
//!
//! These tests exercise the exact gateway path introduced by
//! `feat(iroh): emit reliable billing events from gateway tunnels`:
//! `trace_id → check_quota → reserve → audit → BillingConn → BillingEvent →
//! ChannelBillingSink → Ledger`. They use a real TLS/QUIC relay with
//! relay-only endpoints (IP transports removed), a real echo target, and a
//! real WAL-backed double-entry ledger.
//!
//! The global billing sink and observability ring are process-wide, so every
//! test acquires `E2E_LOCK` and installs/clears its own sink.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::endpoint::presets::N0;
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, RelayMode, RelayUrl, SecretKey};
use meow_billing::{
    consumer_account, provider_account, settlement_amounts, Ledger, PLATFORM_ACCOUNT,
};
use meow_common::{
    BillingError, BillingEvent, BillingSink, ConnType, Metadata, ProxyAdapter,
    DEFAULT_RESERVE_POINTS,
};
use meow_iroh::adapter::IrohAdapter;
use meow_iroh::billing::{credential_hash, edge_id_hex, ChannelBillingSink};
use meow_iroh::edge::{AclPolicy, StrictAcl};
use meow_iroh::gateway::IrohGateway;
use meow_iroh::observability::{self, AlertKind, DialOutcome};
use meow_iroh::pool::{PoolConfig, ResidentialPoolGroup};
use meow_iroh::wire::{self, Target};
use meow_iroh::{set_billing_sink, BreakerConfig, EdgeTags, IrohAdapterConfig};
use smol_str::SmolStr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

static E2E_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn sk(byte: u8) -> SecretKey {
    SecretKey::from_bytes(&[byte; 32])
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

async fn bind_relay_only(byte: u8, relay_map: iroh::RelayMap) -> Endpoint {
    Endpoint::builder(N0)
        .secret_key(sk(byte))
        .relay_mode(RelayMode::Custom(relay_map))
        .ca_tls_config(CaTlsConfig::insecure_skip_verify())
        .alpns(vec![wire::ALPN.to_vec()])
        .clear_ip_transports()
        .bind()
        .await
        .unwrap()
}

fn relay_only(id: iroh::EndpointId, relay_url: &RelayUrl) -> EndpointAddr {
    EndpointAddr::new(id).with_relay_url(relay_url.clone())
}

struct TestAcl(StrictAcl);

impl AclPolicy for TestAcl {
    fn allow_target(&self, target: &Target, port: u16) -> bool {
        if let Target::Ipv4([127, 0, 0, 1]) = target {
            return true;
        }
        self.0.allow_target(target, port)
    }
    fn allow_ip(&self, ip: IpAddr, port: u16) -> bool {
        if ip.is_loopback() {
            return true;
        }
        self.0.allow_ip(ip, port)
    }
}

async fn echo_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

async fn wait_for_edges(gateway: &IrohGateway, n: usize) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while gateway.edge_count() < n {
        assert!(
            tokio::time::Instant::now() < deadline,
            "only {} of {n} edges registered over relay",
            gateway.edge_count()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Start a relay-only gateway and one relay-only edge, returning the pool,
/// edge id, echo target port, and cleanup handles.
#[allow(clippy::type_complexity)]
async fn setup_relay(
    edge_byte: u8,
) -> (
    Arc<ResidentialPoolGroup>,
    iroh::EndpointId,
    u16,
    JoinHandle<()>,
    Arc<IrohGateway>,
) {
    let (relay_map, relay_url, _relay) = iroh::test_utils::run_relay_server().await.unwrap();
    let target_port = echo_server().await;
    let edge_id = sk(edge_byte).public();
    let mut allowed = HashMap::new();
    allowed.insert(edge_id, Arc::from("edge-1"));
    let gateway = IrohGateway::new([0x11; 32], Some(allowed), Duration::from_secs(15));
    gateway.install_endpoint(bind_relay_only(0x11, relay_map.clone()).await);

    let edge_ep = bind_relay_only(edge_byte, relay_map).await;
    let addr = relay_only(sk(0x11).public(), &relay_url);
    let edge_task = tokio::spawn(async move {
        meow_iroh::edge::connect_and_serve_with_acl(&edge_ep, addr, Arc::new(TestAcl(StrictAcl)))
            .await
            .unwrap();
    });
    wait_for_edges(&gateway, 1).await;

    let adapter = Arc::new(IrohAdapter::new(
        IrohAdapterConfig {
            name: "edge-1".into(),
            endpoint_id: edge_id,
            open_timeout: None,
            tags: EdgeTags {
                region: Some(SmolStr::from("us")),
                city: None,
                isp: None,
            },
        },
        Arc::clone(&gateway),
    ));
    let group = Arc::new(ResidentialPoolGroup::new(
        PoolConfig {
            name: "residential".into(),
            targeting: false,
            breaker: BreakerConfig::default(),
            ..Default::default()
        },
        vec![adapter],
    ));
    (group, edge_id, target_port, edge_task, gateway)
}

fn dial_metadata(credential: &str, port: u16) -> Metadata {
    Metadata {
        host: SmolStr::from("127.0.0.1"),
        dst_port: port,
        conn_type: ConnType::Socks5,
        in_user: Some(SmolStr::from(credential)),
        ..Default::default()
    }
}

async fn wait_until<F: Fn() -> bool>(pred: F) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !pred() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "condition not met before timeout"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn echo_exact(conn: &mut Box<dyn meow_common::ProxyConn>, size: usize) {
    let payload = vec![0x5A_u8; size];
    conn.write_all(&payload).await.unwrap();
    conn.flush().await.unwrap();
    let mut echo = vec![0u8; size];
    tokio::time::timeout(Duration::from_secs(15), conn.read_exact(&mut echo))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(echo, payload);
    let _ = conn.shutdown().await;
}

/// Records finalized events so assertions can compare the exact immutable
/// `BillingEvent` with the audit ring and ledger entries.
struct RecordingSink {
    ledger: Arc<Ledger>,
    events: Arc<Mutex<Vec<BillingEvent>>>,
}

impl BillingSink for RecordingSink {
    fn reserve(
        &self,
        trace_id: &str,
        credential_hash: &str,
        hold: i64,
    ) -> Result<(), BillingError> {
        <Ledger as BillingSink>::reserve(&*self.ledger, trace_id, credential_hash, hold)
    }
    fn finalize(&self, event: BillingEvent) -> Result<(), BillingError> {
        <Ledger as BillingSink>::finalize(&*self.ledger, event.clone())?;
        self.events.lock().unwrap().push(event);
        Ok(())
    }
    fn release(&self, trace_id: &str) -> Result<(), BillingError> {
        <Ledger as BillingSink>::release(&*self.ledger, trace_id)
    }
}

struct FailingSink;

impl BillingSink for FailingSink {
    fn reserve(&self, _: &str, _: &str, _: i64) -> Result<(), BillingError> {
        Err(BillingError::Unavailable)
    }
    fn finalize(&self, _: BillingEvent) -> Result<(), BillingError> {
        Err(BillingError::Unavailable)
    }
    fn release(&self, _: &str) -> Result<(), BillingError> {
        Err(BillingError::Unavailable)
    }
}

/// Unavailable ledger with fail-closed pre-dial authorization (P2-1).
struct FailClosedSink;

impl BillingSink for FailClosedSink {
    fn reserve(&self, _: &str, _: &str, _: i64) -> Result<(), BillingError> {
        Err(BillingError::Unavailable)
    }
    fn finalize(&self, _: BillingEvent) -> Result<(), BillingError> {
        Err(BillingError::Unavailable)
    }
    fn release(&self, _: &str) -> Result<(), BillingError> {
        Err(BillingError::Unavailable)
    }
    fn fail_closed(&self) -> bool {
        true
    }
}

/// P2-3: risk control rejects the pre-dial authorization; the dial must be
/// refused even without fail-closed (a rejection, not an outage).
struct RiskRejectedSink;

impl BillingSink for RiskRejectedSink {
    fn reserve(&self, _: &str, _: &str, _: i64) -> Result<(), BillingError> {
        Err(BillingError::RiskRejected("max_concurrent_tunnels".into()))
    }
    fn finalize(&self, _: BillingEvent) -> Result<(), BillingError> {
        Ok(())
    }
    fn release(&self, _: &str) -> Result<(), BillingError> {
        Ok(())
    }
}

/// Blocks the first finalize call so a bounded queue can be filled to test
/// backpressure deterministically.
struct BlockingSink {
    entered: Mutex<Option<Sender<()>>>,
    entered_flag: std::sync::atomic::AtomicBool,
    release: Mutex<Receiver<()>>,
}

impl BlockingSink {
    fn new() -> (Arc<Self>, Receiver<()>, Sender<()>) {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        (
            Arc::new(Self {
                entered: Mutex::new(Some(entered_tx)),
                entered_flag: std::sync::atomic::AtomicBool::new(false),
                release: Mutex::new(release_rx),
            }),
            entered_rx,
            release_tx,
        )
    }
}

impl BillingSink for BlockingSink {
    fn reserve(&self, _: &str, _: &str, _: i64) -> Result<(), BillingError> {
        Ok(())
    }
    fn finalize(&self, _: BillingEvent) -> Result<(), BillingError> {
        if !self
            .entered_flag
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            if let Some(tx) = self.entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let _ = self.release.lock().unwrap().recv();
        }
        Ok(())
    }
    fn release(&self, _: &str) -> Result<(), BillingError> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn billing_settles_double_entry_over_real_relay_and_recovers_wal() {
    let _lock = E2E_LOCK.lock().await;
    let (group, edge_id, port, edge_task, gateway) = setup_relay(0xE1).await;
    let dir = tempfile::tempdir().unwrap();
    let wal = dir.path().join("ledger.wal");
    let ledger = Arc::new(Ledger::open(&wal).unwrap());

    let cred = "bill-e2e-consumer";
    let cred_hash = credential_hash(cred);
    let owner = "owner-edge-1";
    ledger
        .adjust(&consumer_account(&cred_hash), 1000, "grant", now_ms())
        .unwrap();
    ledger.link_edge(&edge_id_hex(edge_id), owner);

    let events = Arc::new(Mutex::new(Vec::new()));
    let inner = Arc::new(RecordingSink {
        ledger: Arc::clone(&ledger),
        events: Arc::clone(&events),
    });
    let (sink, worker) = ChannelBillingSink::spawn(inner, 64);
    set_billing_sink(Some(Arc::clone(&sink) as Arc<dyn BillingSink>));

    let mut conn = group
        .dial_tcp(&dial_metadata(cred, port))
        .await
        .expect("billable relay dial");
    echo_exact(&mut conn, 8192).await;
    drop(conn);

    wait_until(|| events.lock().unwrap().len() == 1).await;
    set_billing_sink(None);
    drop(sink);
    worker.await.unwrap();

    let finalized = events.lock().unwrap()[0].clone();
    assert_eq!(finalized.credential_hash, cred_hash);
    assert_eq!(finalized.edge_id, edge_id_hex(edge_id));
    assert_eq!(finalized.outcome, "established");
    assert_eq!(
        finalized.billable_bytes,
        finalized.bytes_out + finalized.bytes_in
    );
    assert!(finalized.billable_bytes >= 8192);

    // I2 + OBS-08: the audit ring and the billing event share one trace_id
    // and identical final byte counters.
    let audit = observability::observability()
        .audit_snapshot()
        .into_iter()
        .find(|a| a.credential == cred && a.outcome == DialOutcome::Established)
        .expect("established audit record");
    assert_eq!(audit.trace_id, finalized.trace_id);
    assert_eq!(audit.bytes_out, finalized.bytes_out);
    assert_eq!(audit.bytes_in, finalized.bytes_in);

    // I3: debit == credit + platform_fee, hold fully released.
    let entries = ledger.event(&finalized.trace_id).unwrap();
    let reserved = entries
        .iter()
        .find(|e| e.kind == meow_billing::EntryKind::Reservation)
        .map(|e| -e.amount)
        .expect("pre-dial reservation entry");
    assert_eq!(reserved, DEFAULT_RESERVE_POINTS);
    let debit = entries
        .iter()
        .find(|e| e.kind == meow_billing::EntryKind::Capture)
        .map(|e| -e.amount)
        .expect("capture entry");
    let credit = entries
        .iter()
        .find(|e| e.kind == meow_billing::EntryKind::Credit)
        .map(|e| e.amount)
        .expect("credit entry");
    let fee = entries
        .iter()
        .find(|e| e.kind == meow_billing::EntryKind::PlatformFee)
        .map(|e| e.amount)
        .expect("platform fee entry");
    assert_eq!(
        (debit, credit, fee),
        settlement_amounts(finalized.billable_bytes)
    );
    assert_eq!(debit, credit + fee);

    let consumer = ledger.account(&consumer_account(&cred_hash)).unwrap().1;
    let provider = ledger.account(&provider_account(owner)).unwrap().1;
    let platform = ledger.account(PLATFORM_ACCOUNT).unwrap().1;
    assert_eq!((consumer.balance, consumer.hold), (1000 - debit, 0));
    assert_eq!(provider.balance, credit);
    assert_eq!(platform.balance, fee);

    // Replay of the same event cannot double-charge (I2).
    assert_eq!(ledger.finalize(&finalized).unwrap(), None);
    assert_eq!(
        ledger.event(&finalized.trace_id).unwrap().len(),
        entries.len()
    );

    // WAL recovery: reopening the ledger preserves balances and settled set.
    drop(ledger);
    let reopened = Ledger::open(&wal).unwrap();
    assert_eq!(
        reopened.account(&consumer_account(&cred_hash)).unwrap().1,
        consumer
    );
    assert_eq!(
        reopened.account(&provider_account(owner)).unwrap().1,
        provider
    );
    assert_eq!(reopened.account(PLATFORM_ACCOUNT).unwrap().1, platform);
    assert_eq!(reopened.counters().settled_events, 1);
    assert!(reopened.event(&finalized.trace_id).is_some());

    edge_task.abort();
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn billing_rejects_insufficient_points_and_releases_nonthreshold_flows() {
    let _lock = E2E_LOCK.lock().await;
    let (group, edge_id, port, edge_task, gateway) = setup_relay(0xE2).await;
    let dir = tempfile::tempdir().unwrap();
    let ledger = Arc::new(Ledger::open(&dir.path().join("ledger.wal")).unwrap());
    let cred = "bill-e2e-poor";
    let cred_hash = credential_hash(cred);
    ledger.link_edge(&edge_id_hex(edge_id), "owner-edge-2");

    let (sink, worker) = ChannelBillingSink::spawn(Arc::clone(&ledger) as Arc<dyn BillingSink>, 64);
    set_billing_sink(Some(Arc::clone(&sink) as Arc<dyn BillingSink>));

    // No points: pre-dial authorization refuses the tunnel (I6), no hold left.
    assert!(group.dial_tcp(&dial_metadata(cred, port)).await.is_err());
    assert!(observability::observability()
        .audit_snapshot()
        .iter()
        .any(|a| a.credential == cred && a.outcome == DialOutcome::QuotaExceeded));
    assert_eq!(ledger.counters().open_reservations, 0);
    assert_eq!(ledger.counters().settled_events, 0);

    // Grant points, then send a frame below MIN_BILLABLE_BYTES: hold is
    // released without minting provider credit or consumer debit (I5).
    ledger
        .adjust(&consumer_account(&cred_hash), 1000, "grant", now_ms())
        .unwrap();
    let mut conn = group
        .dial_tcp(&dial_metadata(cred, port))
        .await
        .expect("authorized dial");
    echo_exact(&mut conn, 128).await;
    drop(conn);

    wait_until(|| {
        ledger
            .account(&consumer_account(&cred_hash))
            .is_some_and(|(_, s)| s.hold == 0)
    })
    .await;
    set_billing_sink(None);
    drop(sink);
    worker.await.unwrap();

    let snapshot = ledger.account(&consumer_account(&cred_hash)).unwrap().1;
    assert_eq!((snapshot.balance, snapshot.hold), (1000, 0));
    assert_eq!(ledger.counters().total_debits, 0);
    assert_eq!(ledger.counters().total_credits, 0);
    assert_eq!(ledger.counters().open_reservations, 0);

    edge_task.abort();
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn billing_failure_and_backpressure_degrade_without_blocking_traffic() {
    let _lock = E2E_LOCK.lock().await;
    let (group, _edge_id, port, edge_task, gateway) = setup_relay(0xE3).await;
    let cred = "bill-e2e-degrade";

    // 1) Sink unavailable on reserve: tunnel traffic still works (P1 §7).
    set_billing_sink(Some(Arc::new(FailingSink)));
    let mut conn = group
        .dial_tcp(&dial_metadata(cred, port))
        .await
        .expect("traffic must not be blocked by a failing ledger");
    echo_exact(&mut conn, 512).await;
    drop(conn);
    assert!(observability::observability()
        .alert_snapshot()
        .iter()
        .any(|a| matches!(a.kind, AlertKind::BillingUnavailable { .. })));
    set_billing_sink(None);

    // 1b) Opt-in fail_closed: an unavailable ledger refuses the dial instead
    // of degrading to unmetered forwarding.
    let before_alerts = observability::observability().alert_snapshot().len();
    set_billing_sink(Some(Arc::new(FailClosedSink)));
    let Err(err) = group.dial_tcp(&dial_metadata(cred, port)).await else {
        panic!("fail-closed must refuse the dial");
    };
    assert!(
        err.to_string().contains("fail-closed"),
        "unexpected error: {err}"
    );
    let alerts = observability::observability().alert_snapshot();
    assert!(alerts.len() > before_alerts);
    assert!(alerts
        .iter()
        .skip(before_alerts)
        .any(|a| matches!(a.kind, AlertKind::QuotaExceeded { .. })));
    set_billing_sink(None);

    // 1c) Risk guardrail rejection refuses the dial without fail-closed.
    let before_alerts = observability::observability().alert_snapshot().len();
    set_billing_sink(Some(Arc::new(RiskRejectedSink)));
    let Err(err) = group.dial_tcp(&dial_metadata(cred, port)).await else {
        panic!("risk rejection must refuse the dial");
    };
    assert!(
        err.to_string().contains("billing authorization rejected"),
        "unexpected error: {err}"
    );
    let alerts = observability::observability().alert_snapshot();
    assert!(alerts.len() > before_alerts);
    assert!(alerts
        .iter()
        .skip(before_alerts)
        .any(|a| matches!(a.kind, AlertKind::QuotaExceeded { .. })));
    set_billing_sink(None);

    // 2) Bounded queue full: enqueue is non-blocking and emits backpressure.
    let (blocking, entered_rx, release_tx) = BlockingSink::new();
    let (sink, worker) = ChannelBillingSink::spawn(blocking, 1);
    let wrap = |id: &str| BillingEvent {
        trace_id: id.into(),
        start_ts_ms: 1,
        end_ts_ms: 2,
        credential_hash: "cred_00000000".into(),
        edge_id: "00".repeat(32),
        outcome: meow_common::BILLABLE_OUTCOME.into(),
        bytes_out: 8192,
        bytes_in: 0,
        billable_bytes: 8192,
    };
    sink.finalize(wrap("bp-1")).unwrap();
    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker entered first finalize");
    sink.finalize(wrap("bp-2")).unwrap();
    assert!(matches!(
        sink.finalize(wrap("bp-3")),
        Err(BillingError::Backpressure)
    ));
    assert!(
        observability::observability()
            .alert_snapshot()
            .iter()
            .any(|a| matches!(a.kind, AlertKind::BillingBackpressure { .. })),
        "backpressure alert must be emitted"
    );
    let _ = release_tx.send(());
    drop(sink);
    worker.await.unwrap();

    // Default authorization must agree across crates.
    assert_eq!(DEFAULT_RESERVE_POINTS, 160);

    edge_task.abort();
    gateway.shutdown().await;
}
