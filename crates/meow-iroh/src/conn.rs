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
use std::task::{Context, Poll};

use iroh::endpoint::{RecvStream, SendStream};
use meow_common::ProxyConn;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// One tunneled TCP session over an iroh bidirectional QUIC stream.
pub struct IrohStreamConn {
    pub(crate) send: SendStream,
    pub(crate) recv: RecvStream,
    pub(crate) remote: String,
}

impl IrohStreamConn {
    pub fn new(send: SendStream, recv: RecvStream, remote: String) -> Self {
        Self {
            send,
            recv,
            remote,
        }
    }
}

impl AsyncRead for IrohStreamConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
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
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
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
}
