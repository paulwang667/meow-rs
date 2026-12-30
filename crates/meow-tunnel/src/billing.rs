//! Tunnel-level consumer billing.
//!
//! Consumer credentials are authorized by the controller snapshot in
//! `meow-common::consumer_auth`. When a selected outbound does not already
//! reserve/settle billing itself (currently `residential-pool`), the tunnel
//! reserves points before dialing and stamps a [`TunnelBillingConn`] around
//! the established connection so the final byte totals are settled once it
//! closes. Static users and anonymous flows are never billed here.
//!
//! The ledger attributes every settlement to an owned, eligible edge. For
//! outbounds without an iroh edge (DIRECT / VLESS / any other leaf), the
//! operator supplies `MEOW_BILLING_EGRESS_EDGE_ID` — the 64-hex `EndpointId`
//! of the platform-owned egress edge registered with the controller.

use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use meow_common::adapter::ProxyAdapter;
use meow_common::adapter_type::AdapterType;
use meow_common::billing::{
    billing_sink, new_trace_id, BillingError, BillingEvent, BillingReservation, BillingSink,
    BILLABLE_OUTCOME, DEFAULT_RESERVE_POINTS,
};
use meow_common::conn::ProxyConn;
use meow_common::consumer_auth;
use meow_common::{Metadata, TrafficFlow};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::statistics::ConnCounters;

/// 64-hex `EndpointId` of the platform-owned egress edge used to attribute
/// tunnel-level (non-iroh) settlements in the controller ledger.
pub const EGRESS_EDGE_ID_ENV: &str = "MEOW_BILLING_EGRESS_EDGE_ID";

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn normalize_edge_id(raw: Option<&str>) -> String {
    raw.map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or_default()
}

pub fn billing_egress_edge_id() -> String {
    // Explicit operator override wins; otherwise use the platform egress edge
    // synced from the controller's authorized-edge feed (zero local config).
    let env_edge = normalize_edge_id(std::env::var(EGRESS_EDGE_ID_ENV).ok().as_deref());
    if env_edge.is_empty() {
        meow_common::billing::synced_egress_edge_id().unwrap_or_default()
    } else {
        env_edge
    }
}

/// Whether the operator configured an egress edge id for tunnel-level
/// settlements. Without one the ledger cannot attribute provider credit and
/// would release the hold without charging, so consumer flows must not dial.
pub fn billing_egress_configured() -> bool {
    !billing_egress_edge_id().is_empty()
}

/// Whether the dial path already handles consumer billing internally.
/// Walks selection layers so a `Selector`/`Fallback` wrapping a
/// `residential-pool` is never double-billed.
pub fn adapter_bills_internally(proxy: &dyn ProxyAdapter, metadata: &Metadata) -> bool {
    if proxy.adapter_type() == AdapterType::ResidentialPool {
        return true;
    }
    let mut current = proxy.unwrap_proxy(metadata, false);
    for _ in 0..16 {
        let Some(next) = current else { break };
        if next.adapter_type() == AdapterType::ResidentialPool {
            return true;
        }
        current = next.unwrap_proxy(metadata, false);
    }
    false
}

/// Pre-dial billing state for one consumer TCP flow.
pub struct TunnelBilling {
    pub trace_id: String,
    pub credential_hash: String,
    pub edge_id: String,
    pub sink: Arc<dyn BillingSink>,
    pub reservation: BillingReservation,
}

/// Authorize and reserve points for a consumer flow, or return `None` when
/// the flow is unmetered (no sink, static/anonymous user, or the selected
/// adapter bills internally). `reserve` runs on the blocking pool because a
/// remote sink performs a controller round trip.
pub async fn prepare_billing(
    metadata: &Metadata,
    proxy: &dyn ProxyAdapter,
) -> Result<Option<TunnelBilling>, BillingError> {
    let Some(sink) = billing_sink() else {
        return Ok(None);
    };
    let Some(in_user) = metadata.in_user.as_deref() else {
        return Ok(None);
    };
    if matches!(
        proxy.adapter_type(),
        AdapterType::Reject | AdapterType::RejectDrop
    ) {
        return Ok(None);
    }
    let credential_hash = match consumer_auth::resolve_credential_hash(in_user) {
        Some(hash) => hash,
        // A revoked consumer credential must be refused, not silently
        // downgraded to unmetered forwarding. Static users (including VLESS
        // `users:`) never carry the `cred_` namespace and stay unmetered.
        None if consumer_auth::consumer_auth_enabled() && in_user.starts_with("cred_") => {
            return Err(BillingError::RiskRejected(
                "billing authorization rejected: credential revoked".into(),
            ));
        }
        None => return Ok(None),
    };
    if adapter_bills_internally(proxy, metadata) {
        return Ok(None);
    }
    if !billing_egress_configured() {
        tracing::error!(
            env = EGRESS_EDGE_ID_ENV,
            "tunnel billing has no egress edge id: configure {} or bind a platform-datacenter edge in the console",
            EGRESS_EDGE_ID_ENV
        );
        return Err(BillingError::Unavailable);
    }
    let trace_id = new_trace_id();
    let edge_id = billing_egress_edge_id();
    let credential = credential_hash.clone();
    let trace = trace_id.clone();
    let reserve_sink = Arc::clone(&sink);
    let reserved = tokio::task::spawn_blocking(move || {
        reserve_sink.reserve(&trace, &credential, DEFAULT_RESERVE_POINTS)
    })
    .await
    .unwrap_or(Err(BillingError::Unavailable));
    reserved.map(|()| {
        let reservation = BillingReservation::new(trace_id.clone(), Arc::clone(&sink));
        Some(TunnelBilling {
            trace_id,
            credential_hash,
            edge_id,
            sink,
            reservation,
        })
    })
}

struct TunnelBillingContext {
    trace_id: String,
    credential_hash: String,
    edge_id: String,
    start_ts_ms: u64,
    sink: Arc<dyn BillingSink>,
    counters: Arc<ConnCounters>,
}

/// Wraps an established `ProxyConn` and emits one [`BillingEvent`] with the
/// tunnel's final byte counters when dropped. All `ProxyConn` hooks and I/O
/// are forwarded transparently.
pub struct TunnelBillingConn {
    inner: Box<dyn ProxyConn>,
    ctx: Option<TunnelBillingContext>,
}

impl std::fmt::Debug for TunnelBillingConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelBillingConn")
            .field("trace_id", &self.ctx.as_ref().map(|c| &c.trace_id))
            .finish_non_exhaustive()
    }
}

impl TunnelBillingConn {
    pub fn new(
        inner: Box<dyn ProxyConn>,
        mut billing: TunnelBilling,
        counters: Arc<ConnCounters>,
    ) -> Self {
        billing.reservation.disarm();
        Self {
            inner,
            ctx: Some(TunnelBillingContext {
                trace_id: billing.trace_id,
                credential_hash: billing.credential_hash,
                edge_id: billing.edge_id,
                start_ts_ms: now_ms(),
                sink: billing.sink,
                counters,
            }),
        }
    }
}

impl Drop for TunnelBillingConn {
    fn drop(&mut self) {
        let Some(ctx) = self.ctx.take() else {
            return;
        };
        let bytes_out = ctx.counters.upload.load(Ordering::Relaxed).max(0) as u64;
        let bytes_in = ctx.counters.download.load(Ordering::Relaxed).max(0) as u64;
        let event = BillingEvent {
            trace_id: ctx.trace_id.clone(),
            start_ts_ms: ctx.start_ts_ms,
            end_ts_ms: now_ms(),
            credential_hash: ctx.credential_hash,
            edge_id: ctx.edge_id,
            outcome: BILLABLE_OUTCOME.to_owned(),
            bytes_out,
            bytes_in,
            billable_bytes: bytes_out.saturating_add(bytes_in),
        };
        if let Err(err) = ctx.sink.finalize(event) {
            tracing::warn!(
                trace_id = %ctx.trace_id,
                error = %err,
                "tunnel billing finalize error"
            );
        }
    }
}

impl AsyncRead for TunnelBillingConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TunnelBillingConn {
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

impl ProxyConn for TunnelBillingConn {
    fn remote_destination(&self) -> String {
        self.inner.remote_destination()
    }

    fn set_credential(&mut self, credential: &str) {
        self.inner.set_credential(credential);
    }

    fn set_traffic_flow(&mut self, flow: Arc<TrafficFlow>) {
        self.inner.set_traffic_flow(flow);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_common::consumer_auth::{ConsumerAuthEntry, ConsumerAuthSnapshot};
    use meow_common::{MeowError, Proxy, ProxyHealth, ProxyPacketConn};
    use parking_lot::Mutex;
    use std::sync::OnceLock;

    /// The billing sink and consumer auth snapshot are process-global; run
    /// these tests one at a time so they cannot clobber each other.
    static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    #[derive(Default)]
    struct RecordingSink {
        calls: Mutex<Vec<String>>,
        events: Mutex<Vec<BillingEvent>>,
        fail_insufficient: bool,
    }

    impl BillingSink for RecordingSink {
        fn reserve(
            &self,
            trace_id: &str,
            credential_hash: &str,
            hold: i64,
        ) -> Result<(), BillingError> {
            self.calls
                .lock()
                .push(format!("reserve:{trace_id}:{credential_hash}:{hold}"));
            if self.fail_insufficient {
                return Err(BillingError::InsufficientPoints);
            }
            Ok(())
        }

        fn finalize(&self, event: BillingEvent) -> Result<(), BillingError> {
            self.calls
                .lock()
                .push(format!("finalize:{}", event.trace_id));
            self.events.lock().push(event);
            Ok(())
        }

        fn release(&self, trace_id: &str) -> Result<(), BillingError> {
            self.calls.lock().push(format!("release:{trace_id}"));
            Ok(())
        }
    }

    struct StubAdapter {
        ty: AdapterType,
    }

    #[async_trait::async_trait]
    impl ProxyAdapter for StubAdapter {
        fn name(&self) -> &str {
            "stub"
        }
        fn adapter_type(&self) -> AdapterType {
            self.ty
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
            Err(MeowError::NotSupported("stub".into()))
        }
        async fn dial_udp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
            Err(MeowError::NotSupported("stub".into()))
        }
        fn health(&self) -> &ProxyHealth {
            static H: OnceLock<ProxyHealth> = OnceLock::new();
            H.get_or_init(ProxyHealth::new)
        }
    }

    impl Proxy for StubAdapter {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            Vec::new()
        }
    }

    struct StubGroup {
        member: Arc<dyn Proxy>,
    }

    #[async_trait::async_trait]
    impl ProxyAdapter for StubGroup {
        fn name(&self) -> &str {
            "group"
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Selector
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
            Err(MeowError::NotSupported("stub".into()))
        }
        async fn dial_udp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
            Err(MeowError::NotSupported("stub".into()))
        }
        fn health(&self) -> &ProxyHealth {
            static H: OnceLock<ProxyHealth> = OnceLock::new();
            H.get_or_init(ProxyHealth::new)
        }
        fn unwrap_proxy(&self, _metadata: &Metadata, _touch: bool) -> Option<Arc<dyn Proxy>> {
            Some(Arc::clone(&self.member))
        }
    }

    impl Proxy for StubGroup {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            Vec::new()
        }
    }

    struct StubConn;

    impl AsyncRead for StubConn {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for StubConn {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl ProxyConn for StubConn {}

    const TEST_EDGE_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn install_consumer_auth() {
        std::env::set_var(EGRESS_EDGE_ID_ENV, TEST_EDGE_ID);
        consumer_auth::set_consumer_auth(Some(ConsumerAuthSnapshot {
            version: 1,
            issued_ts_ms: 1,
            entries: vec![ConsumerAuthEntry {
                credential_hash: "cred_a9ccda11400d2f6e9cc5d32f2ef9bd775966".into(),
                proxy_user: "cred_a9ccda11400d2f6e9cc5d32f2ef9bd775966".into(),
                inbound_digest: "digest".into(),
                disabled: false,
            }],
        }));
    }

    fn metadata(user: Option<&str>) -> Metadata {
        Metadata {
            in_user: user.map(Into::into),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn consumer_flow_reserves_and_settles_once() {
        let _guard = TEST_LOCK.lock().await;
        install_consumer_auth();
        let sink = Arc::new(RecordingSink::default());
        meow_common::billing::set_billing_sink(Some(Arc::clone(&sink) as Arc<dyn BillingSink>));

        let direct = StubAdapter {
            ty: AdapterType::Direct,
        };
        let billing = prepare_billing(
            &metadata(Some("cred_a9ccda11400d2f6e9cc5d32f2ef9bd775966")),
            &direct,
        )
        .await
        .expect("reserve ok")
        .expect("consumer flow billed at tunnel layer");
        let trace = billing.trace_id.clone();
        assert_eq!(
            sink.calls.lock()[0],
            format!("reserve:{trace}:cred_a9ccda11400d2f6e9cc5d32f2ef9bd775966:{DEFAULT_RESERVE_POINTS}")
        );

        let counters = Arc::new(ConnCounters::default());
        counters.upload.store(120, Ordering::Relaxed);
        counters.download.store(340, Ordering::Relaxed);
        let conn = TunnelBillingConn::new(Box::new(StubConn), billing, Arc::clone(&counters));
        drop(conn);

        let events = sink.events.lock();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].trace_id, trace);
        assert_eq!(events[0].bytes_out, 120);
        assert_eq!(events[0].bytes_in, 340);
        assert_eq!(events[0].billable_bytes, 460);
        assert_eq!(
            events[0].credential_hash,
            "cred_a9ccda11400d2f6e9cc5d32f2ef9bd775966"
        );
        assert_eq!(events[0].edge_id, TEST_EDGE_ID);
        assert!(!sink.calls.lock().iter().any(|c| c.starts_with("release:")));

        meow_common::billing::set_billing_sink(None);
        consumer_auth::set_consumer_auth(None);
    }

    #[tokio::test]
    async fn failed_dial_releases_reservation() {
        let _guard = TEST_LOCK.lock().await;
        install_consumer_auth();
        let sink = Arc::new(RecordingSink::default());
        meow_common::billing::set_billing_sink(Some(Arc::clone(&sink) as Arc<dyn BillingSink>));

        let direct = StubAdapter {
            ty: AdapterType::Direct,
        };
        let billing = prepare_billing(
            &metadata(Some("cred_a9ccda11400d2f6e9cc5d32f2ef9bd775966")),
            &direct,
        )
        .await
        .expect("reserve ok")
        .expect("billed");
        let trace = billing.trace_id.clone();
        drop(billing); // simulates a dial failure
        assert_eq!(sink.calls.lock()[1], format!("release:{trace}"));
        assert!(sink.events.lock().is_empty());

        meow_common::billing::set_billing_sink(None);
        consumer_auth::set_consumer_auth(None);
    }

    #[tokio::test]
    async fn residential_pool_and_static_users_are_not_double_billed() {
        let _guard = TEST_LOCK.lock().await;
        install_consumer_auth();
        let sink = Arc::new(RecordingSink::default());
        meow_common::billing::set_billing_sink(Some(Arc::clone(&sink) as Arc<dyn BillingSink>));

        let pool = StubAdapter {
            ty: AdapterType::ResidentialPool,
        };
        let meta = metadata(Some("cred_a9ccda11400d2f6e9cc5d32f2ef9bd775966"));
        assert!(prepare_billing(&meta, &pool).await.unwrap().is_none());

        let wrapper = StubGroup {
            member: Arc::new(StubAdapter {
                ty: AdapterType::ResidentialPool,
            }) as Arc<dyn Proxy>,
        };
        assert!(prepare_billing(&meta, &wrapper).await.unwrap().is_none());

        let direct = StubAdapter {
            ty: AdapterType::Direct,
        };
        assert!(prepare_billing(&metadata(Some("static-user")), &direct)
            .await
            .unwrap()
            .is_none());
        assert!(prepare_billing(&metadata(None), &direct)
            .await
            .unwrap()
            .is_none());
        assert!(sink.calls.lock().is_empty());

        meow_common::billing::set_billing_sink(None);
        consumer_auth::set_consumer_auth(None);
    }

    #[tokio::test]
    async fn revoked_consumer_credential_is_refused_static_users_unmetered() {
        let _guard = TEST_LOCK.lock().await;
        install_consumer_auth();
        let sink = Arc::new(RecordingSink::default());
        meow_common::billing::set_billing_sink(Some(Arc::clone(&sink) as Arc<dyn BillingSink>));

        let direct = StubAdapter {
            ty: AdapterType::Direct,
        };
        let revoked = prepare_billing(&metadata(Some("cred_deadbeef")), &direct).await;
        assert!(matches!(revoked, Err(BillingError::RiskRejected(_))));
        // Targeting suffix still resolves the active credential.
        let targeted = prepare_billing(
            &metadata(Some("cred_a9ccda11400d2f6e9cc5d32f2ef9bd775966-region-us")),
            &direct,
        )
        .await
        .expect("reserve ok");
        assert!(targeted.is_some());
        assert!(prepare_billing(&metadata(Some("paul")), &direct)
            .await
            .unwrap()
            .is_none());

        meow_common::billing::set_billing_sink(None);
        consumer_auth::set_consumer_auth(None);
    }

    #[tokio::test]
    async fn console_synced_egress_edge_needs_no_local_env() {
        let _guard = TEST_LOCK.lock().await;
        install_consumer_auth();
        std::env::remove_var(EGRESS_EDGE_ID_ENV);
        meow_common::billing::set_synced_egress_edge_id(Some(TEST_EDGE_ID.to_owned()));
        assert_eq!(billing_egress_edge_id(), TEST_EDGE_ID);

        let sink = Arc::new(RecordingSink::default());
        meow_common::billing::set_billing_sink(Some(Arc::clone(&sink) as Arc<dyn BillingSink>));
        let direct = StubAdapter {
            ty: AdapterType::Direct,
        };
        let billing = prepare_billing(
            &metadata(Some("cred_a9ccda11400d2f6e9cc5d32f2ef9bd775966")),
            &direct,
        )
        .await
        .expect("reserve ok")
        .expect("synced egress edge authorizes billing");
        let counters = Arc::new(ConnCounters::default());
        drop(TunnelBillingConn::new(
            Box::new(StubConn),
            billing,
            counters,
        ));

        assert_eq!(sink.events.lock()[0].edge_id, TEST_EDGE_ID);

        meow_common::billing::set_synced_egress_edge_id(None);
        meow_common::billing::set_billing_sink(None);
        consumer_auth::set_consumer_auth(None);
        std::env::set_var(EGRESS_EDGE_ID_ENV, TEST_EDGE_ID);
    }

    #[test]
    fn egress_edge_id_requires_64_hex_chars() {
        assert_eq!(
            normalize_edge_id(Some(
                "  8CDB1E3A8CBFD426F5D221265003D87788BCD15AD6C677C2C53B5DA2F47957C3 "
            )),
            TEST_EDGE_ID
        );
        assert!(normalize_edge_id(None).is_empty());
        assert!(normalize_edge_id(Some("")).is_empty());
        assert!(normalize_edge_id(Some("8cdb1e3a")).is_empty());
        assert!(normalize_edge_id(Some(&"z".repeat(64))).is_empty());
    }

    #[tokio::test]
    async fn insufficient_points_refuses_before_dial() {
        let _guard = TEST_LOCK.lock().await;
        install_consumer_auth();
        let sink = Arc::new(RecordingSink {
            fail_insufficient: true,
            ..Default::default()
        });
        meow_common::billing::set_billing_sink(Some(Arc::clone(&sink) as Arc<dyn BillingSink>));

        let direct = StubAdapter {
            ty: AdapterType::Direct,
        };
        let result = prepare_billing(
            &metadata(Some("cred_a9ccda11400d2f6e9cc5d32f2ef9bd775966")),
            &direct,
        )
        .await;
        assert!(matches!(result, Err(BillingError::InsufficientPoints)));
        assert!(sink.events.lock().is_empty());
        assert!(!sink.calls.lock().iter().any(|c| c.starts_with("release:")));

        meow_common::billing::set_billing_sink(None);
        consumer_auth::set_consumer_auth(None);
    }
}
