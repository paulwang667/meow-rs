//! P0-2: pre-dial billing authorization must not block Tokio worker threads
//! and a cancelled dial must release its reservation.
//!
//! The global billing sink is process-wide, so both tests acquire `SINK_LOCK`
//! and install/clear their own sink.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use meow_common::{BillingError, BillingEvent, BillingSink, Metadata, ProxyAdapter};
use meow_iroh::adapter::IrohAdapter;
use meow_iroh::gateway::IrohGateway;
use meow_iroh::pool::{PoolConfig, ResidentialPoolGroup};
use meow_iroh::{set_billing_sink, BreakerConfig, EdgeTags, IrohAdapterConfig};
use smol_str::SmolStr;

static SINK_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn group() -> Arc<ResidentialPoolGroup> {
    let gateway = IrohGateway::new([0x11; 32], Some(HashMap::new()), Duration::from_secs(1));
    let endpoint_id = iroh::SecretKey::from_bytes(&[0x31; 32]).public();
    let adapter = IrohAdapter::new(
        IrohAdapterConfig {
            name: "edge-a".into(),
            endpoint_id,
            open_timeout: None,
            tags: EdgeTags {
                region: Some(SmolStr::from("us")),
                city: None,
                isp: None,
            },
        },
        gateway,
    );
    // No bound gateway in this test: force the edge online so only billing
    // gates the dial.
    adapter.set_online_override(Some(true));
    Arc::new(ResidentialPoolGroup::new(
        PoolConfig {
            breaker: BreakerConfig::default(),
            ..PoolConfig::default()
        },
        vec![Arc::new(adapter)],
    ))
}

fn metadata() -> Metadata {
    Metadata {
        host: SmolStr::from("example.com"),
        dst_port: 443,
        ..Default::default()
    }
}

/// Sink whose `reserve` sleeps like a slow remote controller round trip and
/// then refuses authorization, so the dial ends right after reserve.
struct SlowRejectSink {
    delay: Duration,
    reserve_calls: AtomicUsize,
}

impl BillingSink for SlowRejectSink {
    fn reserve(&self, _: &str, _: &str, _: i64) -> Result<(), BillingError> {
        self.reserve_calls.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(self.delay);
        Err(BillingError::InsufficientPoints)
    }

    fn finalize(&self, _: BillingEvent) -> Result<(), BillingError> {
        Ok(())
    }

    fn release(&self, _: &str) -> Result<(), BillingError> {
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn blocking_reserve_runs_off_the_tokio_reactor() {
    let _lock = SINK_LOCK.lock().await;
    let sink = Arc::new(SlowRejectSink {
        delay: Duration::from_millis(300),
        reserve_calls: AtomicUsize::new(0),
    });
    set_billing_sink(Some(Arc::clone(&sink) as Arc<dyn BillingSink>));
    let group = group();
    let dial = tokio::spawn(async move {
        let md = metadata();
        group.dial_tcp(&md).await
    });

    // On a current-thread runtime, a synchronous reserve would occupy the only
    // worker thread for the whole 300ms and delay this timer past its budget.
    let started = Instant::now();
    tokio::time::sleep(Duration::from_millis(40)).await;
    let slept = started.elapsed();
    assert!(
        slept < Duration::from_millis(200),
        "blocking reserve stalled the Tokio reactor: timer took {slept:?}"
    );

    let result = dial.await.expect("dial task");
    assert!(
        result.is_err(),
        "insufficient points must still refuse the dial"
    );
    assert_eq!(sink.reserve_calls.load(Ordering::SeqCst), 1);
    set_billing_sink(None);
}

/// Sink whose `reserve` blocks on a gate until the test releases it, recording
/// the trace id it saw and any `release`/`finalize` calls afterwards.
struct GateSink {
    entered: Mutex<Option<std::sync::mpsc::Sender<String>>>,
    gate: (Mutex<bool>, Condvar),
    released: Mutex<Vec<String>>,
    finalized: AtomicUsize,
}

impl BillingSink for GateSink {
    fn reserve(&self, trace_id: &str, _: &str, _: i64) -> Result<(), BillingError> {
        if let Some(tx) = self.entered.lock().unwrap().take() {
            let _ = tx.send(trace_id.to_owned());
        }
        let (lock, condvar) = &self.gate;
        let mut open = lock.lock().unwrap();
        while !*open {
            open = condvar.wait(open).unwrap();
        }
        Ok(())
    }

    fn finalize(&self, _: BillingEvent) -> Result<(), BillingError> {
        self.finalized.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn release(&self, trace_id: &str) -> Result<(), BillingError> {
        self.released.lock().unwrap().push(trace_id.to_owned());
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_dial_releases_reservation_made_on_blocking_task() {
    let _lock = SINK_LOCK.lock().await;
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let sink = Arc::new(GateSink {
        entered: Mutex::new(Some(entered_tx)),
        gate: (Mutex::new(false), Condvar::new()),
        released: Mutex::new(Vec::new()),
        finalized: AtomicUsize::new(0),
    });
    set_billing_sink(Some(Arc::clone(&sink) as Arc<dyn BillingSink>));
    let group = group();
    let dial = tokio::spawn(async move {
        let md = metadata();
        let _ = group.dial_tcp(&md).await;
    });

    let trace_id = tokio::task::spawn_blocking(move || {
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("dial reached reserve")
    })
    .await
    .expect("join entered recv");
    // Cancel the dial while its reserve is still in flight on the blocking pool.
    dial.abort();
    let _ = dial.await;

    // Let reserve succeed now; the abandoned task output carries the armed
    // guard, so dropping it must release the reservation promptly.
    {
        let (lock, condvar) = &sink.gate;
        let mut open = lock.lock().unwrap();
        *open = true;
        condvar.notify_all();
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while sink.released.lock().unwrap().is_empty() {
        assert!(
            Instant::now() < deadline,
            "cancelled dial did not release its reservation"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        sink.released.lock().unwrap().as_slice(),
        [trace_id.as_str()]
    );
    assert_eq!(
        sink.finalized.load(Ordering::SeqCst),
        0,
        "a cancelled dial must never finalize"
    );
    set_billing_sink(None);
}
