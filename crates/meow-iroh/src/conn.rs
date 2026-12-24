//! `IrohStreamConn` — combines an iroh bi-stream's owned `SendStream` /
//! `RecvStream` halves into a single `ProxyConn` for the meow tunnel.
//!
//! iroh 1.7 re-exports owned, `'static + Send + Sync` stream handles (the
//! borrowing `noq_proto` streams are an internal detail). So no duplex bridge
//! or task is needed: the two halves can live directly inside the conn, and
//! tokio's `AsyncRead`/`AsyncWrite` delegate straight to them. `poll_shutdown`
//! on the `SendStream` maps to QUIC `finish()`, which propagates TCP half-close
//! to the edge.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use iroh::endpoint::{RecvStream, SendStream};
use meow_common::{ProxyConn, TrafficFlow};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// One tunneled TCP session over an iroh bidirectional QUIC stream.
pub struct IrohStreamConn {
    pub(crate) send: SendStream,
    pub(crate) recv: RecvStream,
    pub(crate) remote: String,
    /// OBS-02: optional per-credential meter. The pool stamps it on every
    /// successful dial so byte counters cover the whole tunnel lifetime.
    pub(crate) meter: Option<Arc<crate::observability::MeterCounters>>,
    /// OBS-01: optional per-request flow shared with the audit record so its
    /// REST view can report live byte totals without back-filling the ring.
    pub(crate) flow: Option<Arc<TrafficFlow>>,
    /// P1-2: keeps the edge's active-stream counter in sync with this tunnel.
    /// Dropping the conn releases the guard (even when wrapped in a
    /// `BillingConn` or reset by an error/cancellation).
    pub(crate) _active_guard: Option<crate::observability::ActiveStreamGuard>,
}

impl IrohStreamConn {
    pub fn new(send: SendStream, recv: RecvStream, remote: String) -> Self {
        Self {
            send,
            recv,
            remote,
            meter: None,
            flow: None,
            _active_guard: None,
        }
    }

    /// Attach a per-edge active-stream guard (P1-2).
    pub fn with_active_guard(mut self, guard: crate::observability::ActiveStreamGuard) -> Self {
        self._active_guard = Some(guard);
        self
    }

    pub fn with_meter(mut self, meter: Arc<crate::observability::MeterCounters>) -> Self {
        self.meter = Some(meter);
        self
    }

    pub fn with_flow(mut self, flow: Arc<TrafficFlow>) -> Self {
        self.flow = Some(flow);
        self
    }
}

impl AsyncRead for IrohStreamConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.recv).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let n = buf.filled().len().saturating_sub(before);
            if let Some(meter) = &self.meter {
                meter.add_io(0, n);
            }
            if let Some(flow) = &self.flow {
                flow.add_io(0, n);
            }
        }
        poll
    }
}

impl AsyncWrite for IrohStreamConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Fully-qualified: SendStream has an inherent poll_write returning
        // WriteError, which would otherwise shadow the io::Result trait impl.
        let poll = AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            if let Some(meter) = &self.meter {
                meter.add_io(*n, 0);
            }
            if let Some(flow) = &self.flow {
                flow.add_io(*n, 0);
            }
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

impl Unpin for IrohStreamConn {}

impl ProxyConn for IrohStreamConn {
    fn remote_destination(&self) -> String {
        self.remote.clone()
    }

    fn set_credential(&mut self, credential: &str) {
        self.meter = Some(crate::observability::observability().meter(credential));
    }

    fn set_traffic_flow(&mut self, flow: Arc<TrafficFlow>) {
        self.flow = Some(flow);
    }
}
