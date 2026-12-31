//! Gateway-side billing hooks (spec `docs/specs/meow-billing-p1.md` §6).
//!
//! The residential pool reserves points before dialing an edge, stamps a
//! [`BillingConn`] around the established tunnel, and emits one immutable
//! [`BillingEvent`] when the conn is dropped. The event carries only the
//! `trace_id` shared with `AuditEvent`, `cred_<8hex>`, edge id, timestamps and
//! byte totals — never the target or plaintext credential.
//!
//! Both `finalize` and `release` are kept off the hot path by
//! [`ChannelBillingSink`]: a bounded queue drained by a blocking worker so a
//! slow WAL fsync cannot stall proxy forwarding. Full queues emit a
//! `BillingBackpressure` alert and drop the event (P1 §7: under-bill, never
//! block traffic or mint unbacked credit).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use iroh::EndpointId;
use meow_common::{BillingError, BillingEvent, BillingSink, ProxyConn, TrafficFlow};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::task::JoinHandle;

use crate::observability::{self, Alert, AlertKind};

/// Default capacity of the billing settlement queue (spec §6.2).
pub const BILLING_CHANNEL_CAPACITY: usize = 8192;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Opaque consumer identifier derived from the proxy username, matching the
/// `cred_<8hex>` label used by the Prometheus diagnostic surface (OBS-07).
pub fn credential_hash(credential: &str) -> String {
    let digest = Sha256::digest(credential.as_bytes());
    format!("cred_{}", &hex::encode(digest)[..8])
}

/// Lowercase hex representation of an edge's stable `EndpointId`.
pub fn edge_id_hex(id: EndpointId) -> String {
    hex::encode(id.as_bytes())
}

/// Emit a `BillingUnavailable` alert tied to the affected trace. Backpressure
/// already emits its own alert in `ChannelBillingSink`, so it is not doubled.
pub(crate) fn emit_billing_error(trace_id: &str, err: &BillingError) {
    if matches!(err, BillingError::Backpressure) {
        return;
    }
    tracing::warn!(trace_id, error = %err, "billing sink error");
    observability::observability().emit(Alert {
        ts_ms: now_ms(),
        trace_id: Some(trace_id.to_owned()),
        kind: AlertKind::BillingUnavailable {
            trace_id: trace_id.to_owned(),
        },
    });
}

/// State captured at dial time for the eventual settlement event.
#[derive(Clone)]
pub struct BillingContext {
    pub trace_id: String,
    pub credential_hash: String,
    pub edge_id: String,
    pub start_ts_ms: u64,
    pub flow: Arc<TrafficFlow>,
    pub sink: Arc<dyn BillingSink>,
}

impl std::fmt::Debug for BillingContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BillingContext")
            .field("trace_id", &self.trace_id)
            .field("credential_hash", &self.credential_hash)
            .field("edge_id", &self.edge_id)
            .field("start_ts_ms", &self.start_ts_ms)
            .finish_non_exhaustive()
    }
}

/// Wrap a tunneled connection so dropping it emits one [`BillingEvent`] with
/// the final `flow.totals()` (I1). `ProxyConn` hooks and I/O are forwarded
/// transparently. The wrapper disables `tcp_stream`/`write_bytes` zero-copy
/// hints because the same `TrafficFlow` is already stamped on the inner conn.
pub struct BillingConn {
    inner: Box<dyn ProxyConn>,
    ctx: Option<BillingContext>,
}

impl std::fmt::Debug for BillingConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BillingConn")
            .field("trace_id", &self.ctx.as_ref().map(|c| &c.trace_id))
            .finish_non_exhaustive()
    }
}

impl BillingConn {
    pub fn new(inner: Box<dyn ProxyConn>, ctx: BillingContext) -> Self {
        Self {
            inner,
            ctx: Some(ctx),
        }
    }

    /// Take the settlement context out of a live connection without dropping
    /// the tunnel; used by tests that want to inspect the stamped trace id.
    pub fn context(&self) -> Option<&BillingContext> {
        self.ctx.as_ref()
    }
}

impl Drop for BillingConn {
    fn drop(&mut self) {
        let Some(ctx) = self.ctx.take() else {
            return;
        };
        let (bytes_out, bytes_in) = ctx.flow.totals();
        let billable_bytes = bytes_out.saturating_add(bytes_in);
        let event = BillingEvent {
            trace_id: ctx.trace_id.clone(),
            start_ts_ms: ctx.start_ts_ms,
            end_ts_ms: now_ms(),
            credential_hash: ctx.credential_hash,
            edge_id: ctx.edge_id,
            outcome: meow_common::BILLABLE_OUTCOME.to_owned(),
            bytes_out,
            bytes_in,
            billable_bytes,
        };
        if let Err(err) = ctx.sink.finalize(event) {
            emit_billing_error(&ctx.trace_id, &err);
        }
    }
}

impl AsyncRead for BillingConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BillingConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl ProxyConn for BillingConn {
    fn remote_destination(&self) -> String {
        self.inner.remote_destination()
    }

    fn set_credential(&mut self, credential: &str) {
        self.inner.set_credential(credential);
    }

    fn set_traffic_flow(&mut self, flow: Arc<TrafficFlow>) {
        if let Some(ctx) = &mut self.ctx {
            ctx.flow = Arc::clone(&flow);
        }
        self.inner.set_traffic_flow(flow);
    }
}

/// RAII guard for an in-flight pre-dial reservation. Dropping it without
/// `disarm()` releases the hold, so every failed dial path (including `?`
/// returns and task cancellation) releases points automatically.
pub(crate) struct ReservationGuard {
    trace_id: String,
    sink: Arc<dyn BillingSink>,
    armed: bool,
}

impl ReservationGuard {
    pub fn new(trace_id: String, sink: Arc<dyn BillingSink>) -> Self {
        Self {
            trace_id,
            sink,
            armed: true,
        }
    }

    /// Transfer settlement responsibility to [`BillingConn`].
    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ReservationGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Err(err) = self.sink.release(&self.trace_id) {
                emit_billing_error(&self.trace_id, &err);
            }
        }
    }
}

enum BillingOp {
    Finalize(BillingEvent),
    Release(String),
}

/// Non-blocking adapter that moves `finalize`/`release` onto a bounded queue
/// drained by a blocking worker (WAL fsync never runs on the Tokio reactor).
/// `reserve` remains synchronous because it authorizes the dial (I6).
pub struct ChannelBillingSink {
    inner: Arc<dyn BillingSink>,
    tx: mpsc::Sender<BillingOp>,
}

impl std::fmt::Debug for ChannelBillingSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelBillingSink")
            .field("capacity", &self.tx.capacity())
            .finish_non_exhaustive()
    }
}

impl ChannelBillingSink {
    /// Spawn the worker and return the sink plus its handle. Callers should
    /// keep the handle alive for the lifetime of the gateway (dropping the
    /// sink closes the channel and lets the worker drain and exit).
    pub fn spawn(inner: Arc<dyn BillingSink>, capacity: usize) -> (Arc<Self>, JoinHandle<()>) {
        let (tx, mut rx) = mpsc::channel(capacity.max(1));
        let worker_inner = Arc::clone(&inner);
        let worker = tokio::task::spawn_blocking(move || {
            while let Some(op) = rx.blocking_recv() {
                let (trace_id, result) = match op {
                    BillingOp::Finalize(event) => {
                        let trace = event.trace_id.clone();
                        (trace, worker_inner.finalize(event))
                    }
                    BillingOp::Release(trace) => {
                        let result = worker_inner.release(&trace);
                        (trace, result)
                    }
                };
                if let Err(err) = result {
                    emit_billing_error(&trace_id, &err);
                }
            }
        });
        (Arc::new(Self { inner, tx }), worker)
    }

    fn enqueue(&self, op: BillingOp, trace_id: &str) -> Result<(), BillingError> {
        match self.tx.try_send(op) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                observability::observability().emit(Alert {
                    ts_ms: now_ms(),
                    trace_id: Some(trace_id.to_owned()),
                    kind: AlertKind::BillingBackpressure {
                        trace_id: trace_id.to_owned(),
                    },
                });
                Err(BillingError::Backpressure)
            }
            Err(TrySendError::Closed(_)) => Err(BillingError::Unavailable),
        }
    }
}

impl BillingSink for ChannelBillingSink {
    fn reserve(
        &self,
        trace_id: &str,
        credential_hash: &str,
        hold: i64,
    ) -> Result<(), BillingError> {
        self.inner.reserve(trace_id, credential_hash, hold)
    }

    fn finalize(&self, event: BillingEvent) -> Result<(), BillingError> {
        let trace = event.trace_id.clone();
        self.enqueue(BillingOp::Finalize(event), &trace)
    }

    fn release(&self, trace_id: &str) -> Result<(), BillingError> {
        self.enqueue(BillingOp::Release(trace_id.to_owned()), trace_id)
    }

    fn fail_closed(&self) -> bool {
        self.inner.fail_closed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_common::BillingSink;

    #[test]
    fn credential_hash_is_opaque_and_stable() {
        let a = credential_hash("tenant-secret");
        let b = credential_hash("tenant-secret");
        assert_eq!(a, b);
        assert!(a.starts_with("cred_"));
        assert_eq!(a.len(), 13);
        assert!(!a.contains("tenant"));
        assert_ne!(a, credential_hash("other"));
    }

    #[test]
    fn edge_id_hex_is_64_lowercase_chars() {
        let id = iroh::SecretKey::from_bytes(&[0xAB; 32]).public();
        let encoded = edge_id_hex(id);
        assert_eq!(encoded.len(), 64);
        assert!(encoded
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)));
        assert_eq!(encoded, id.to_string());
    }

    struct FailingSink(Arc<std::sync::atomic::AtomicUsize>);

    impl BillingSink for FailingSink {
        fn reserve(&self, _: &str, _: &str, _: i64) -> Result<(), BillingError> {
            Err(BillingError::Unavailable)
        }
        fn finalize(&self, _: BillingEvent) -> Result<(), BillingError> {
            Err(BillingError::Unavailable)
        }
        fn release(&self, trace: &str) -> Result<(), BillingError> {
            assert_eq!(trace, "trace-a");
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(BillingError::Unavailable)
        }
    }

    #[test]
    fn reservation_guard_releases_on_drop_and_disarm() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let sink: Arc<dyn BillingSink> = Arc::new(FailingSink(Arc::clone(&calls)));
        let mut rx = observability::observability().subscribe_alerts();
        {
            let _guard = ReservationGuard::new("trace-a".into(), Arc::clone(&sink));
        }
        // The alert bus is shared with other concurrent tests. Check this
        // trace and count releases directly on the test's private sink.
        assert!(
            std::iter::from_fn(|| rx.try_recv().ok()).any(|event| matches!(
                event.kind, AlertKind::BillingUnavailable { trace_id } if trace_id == "trace-a"
            ))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        {
            let mut guard = ReservationGuard::new("trace-b".into(), sink);
            guard.disarm();
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "disarmed guard must not release"
        );
    }
}
