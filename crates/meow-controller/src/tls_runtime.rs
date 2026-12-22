//! BoringSSL transport runtime for the production control plane (SEC-04 /
//! CP-04). ADR-0001 mandates BoringSSL as the single production crypto
//! library; rustls is never linked into this runtime.
//!
//! Provides:
//! - [`HttpsListener`]: an `axum::serve::Listener` that finishes the TLS
//!   handshake before handing streams to axum, with bounded concurrent
//!   handshakes and a per-handshake timeout (slow-loris guard).
//! - [`build_server_acceptor`]: HTTPS or mTLS server context from PEM
//!   material, honoring `min_tls_version` and an optional client CA.
//! - [`connect_mtls`]: outbound mTLS connector for the agent daemon.
//! - [`framed_link`]: length-prefixed JSON framing of `AgentMessage` over any
//!   async stream, producing an [`AgentLink`].

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use boring::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode, SslVersion};
use boring::x509::{store::X509StoreBuilder, X509};
use meow_control_plane::agent::{AgentLink, AgentMessage};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Semaphore};

/// Cap on a PEM file read: a cert chain plus key fits far below this, and the
/// bound prevents a wrong path (FIFO, device) from blocking startup forever.
const MAX_PEM_BYTES: u64 = 1 << 20;
/// Upper bound on a single framed agent message (1 MiB).
const MAX_FRAME_BYTES: usize = 1 << 20;
/// Bounded concurrent TLS handshakes per listener.
const MAX_HANDSHAKES: usize = 64;
/// Per-connection TLS handshake timeout.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Ready handshakes waiting for axum's accept loop.
const READY_QUEUE: usize = 64;

/// Minimum TLS version accepted by a listener.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MinTls {
    #[default]
    Tls12,
    Tls13,
}

impl MinTls {
    fn version(self) -> SslVersion {
        match self {
            Self::Tls12 => SslVersion::TLS1_2,
            Self::Tls13 => SslVersion::TLS1_3,
        }
    }
}

/// Read a PEM file with a size cap. Errors are returned as stable strings and
/// never include key material.
pub fn load_pem(path: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)
        .map_err(|_| format!("cannot open PEM file {}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_PEM_BYTES)
        .read_to_end(&mut buf)
        .map_err(|_| format!("cannot read PEM file {}", path.display()))?;
    if buf.len() as u64 >= MAX_PEM_BYTES {
        return Err(format!("PEM file exceeds size limit: {}", path.display()));
    }
    Ok(buf)
}

/// Build a BoringSSL server acceptor. Passing `client_ca_pem` enables mTLS
/// with mandatory client certificate verification (fail-closed).
pub fn build_server_acceptor(
    cert_pem: &[u8],
    key_pem: &[u8],
    min_tls: MinTls,
    client_ca_pem: Option<&[u8]>,
) -> Result<SslAcceptor, String> {
    let certs = X509::stack_from_pem(cert_pem)
        .map_err(|e| format!("invalid server certificate PEM: {e}"))?;
    let key = boring::pkey::PKey::private_key_from_pem(key_pem)
        .map_err(|e| format!("invalid server private key PEM: {e}"))?;
    let leaf = certs
        .first()
        .ok_or_else(|| "server certificate PEM carries no certificate".to_owned())?;

    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())
        .map_err(|e| format!("TLS acceptor init failed: {e}"))?;
    builder
        .set_min_proto_version(Some(min_tls.version()))
        .map_err(|e| format!("TLS min version failed: {e}"))?;
    builder
        .set_certificate(leaf)
        .map_err(|e| format!("server certificate rejected: {e}"))?;
    for extra in &certs[1..] {
        builder
            .add_extra_chain_cert(extra.clone())
            .map_err(|e| format!("server certificate chain rejected: {e}"))?;
    }
    builder
        .set_private_key(&key)
        .map_err(|e| format!("server private key rejected: {e}"))?;
    builder
        .check_private_key()
        .map_err(|e| format!("server certificate and key do not match: {e}"))?;

    if let Some(ca_pem) = client_ca_pem {
        let mut store =
            X509StoreBuilder::new().map_err(|e| format!("client CA store init failed: {e}"))?;
        let ca = X509::from_pem(ca_pem).map_err(|e| format!("invalid client CA PEM: {e}"))?;
        store
            .add_cert(ca)
            .map_err(|e| format!("client CA rejected: {e}"))?;
        builder.set_cert_store(store.build());
        builder.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
    } else {
        // HTTP/1.1 only: axum 0.8 is built without the http2 feature here.
        builder.set_alpn_select_callback(|_, client| {
            boring::ssl::select_next_proto(b"\x08http/1.1", client)
                .ok_or(boring::ssl::AlpnError::NOACK)
        });
    }
    Ok(builder.build())
}

/// Build an outbound mTLS connector that verifies the server against `ca_pem`
/// and presents the client's certificate/key.
pub fn build_client_connector(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<SslConnector, String> {
    let ca = X509::from_pem(ca_pem).map_err(|e| format!("invalid CA PEM: {e}"))?;
    let mut store = X509StoreBuilder::new().map_err(|e| format!("CA store init failed: {e}"))?;
    store
        .add_cert(ca)
        .map_err(|e| format!("CA certificate rejected: {e}"))?;
    let mut builder = SslConnector::builder(SslMethod::tls())
        .map_err(|e| format!("TLS connector init failed: {e}"))?;
    builder.set_cert_store(store.build());
    builder.set_verify(SslVerifyMode::PEER);

    let certs = X509::stack_from_pem(cert_pem)
        .map_err(|e| format!("invalid client certificate PEM: {e}"))?;
    let leaf = certs
        .first()
        .ok_or_else(|| "client certificate PEM carries no certificate".to_owned())?;
    let key = boring::pkey::PKey::private_key_from_pem(key_pem)
        .map_err(|e| format!("invalid client private key PEM: {e}"))?;
    builder
        .set_certificate(leaf)
        .map_err(|e| format!("client certificate rejected: {e}"))?;
    for extra in &certs[1..] {
        builder
            .add_extra_chain_cert(extra.clone())
            .map_err(|e| format!("client certificate chain rejected: {e}"))?;
    }
    builder
        .set_private_key(&key)
        .map_err(|e| format!("client private key rejected: {e}"))?;
    builder
        .check_private_key()
        .map_err(|e| format!("client certificate and key do not match: {e}"))?;
    Ok(builder.build())
}

/// Perform an outbound mTLS handshake, verifying `server_name` against the
/// server certificate.
pub async fn connect_mtls(
    connector: &SslConnector,
    server_name: &str,
    stream: TcpStream,
) -> Result<tokio_boring::SslStream<TcpStream>, String> {
    let config = connector
        .configure()
        .map_err(|e| format!("TLS client configuration failed: {e}"))?;
    tokio_boring::connect(config, server_name, stream)
        .await
        .map_err(|e| format!("mTLS handshake with {server_name} failed: {e}"))
}

/// A bound BoringSSL listener implementing `axum::serve::Listener`.
pub struct HttpsListener {
    local_addr: SocketAddr,
    rx: mpsc::Receiver<(tokio_boring::SslStream<TcpStream>, SocketAddr)>,
    driver: tokio::task::JoinHandle<()>,
}

impl HttpsListener {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Drop for HttpsListener {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl axum::serve::Listener for HttpsListener {
    type Io = tokio_boring::SslStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(conn) => conn,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }
}

/// Bind a TLS listener (HTTPS or mTLS) and spawn the handshake driver.
pub async fn bind_tls(addr: &str, acceptor: SslAcceptor) -> Result<HttpsListener, String> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("cannot bind {addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("cannot read bound address of {addr}: {e}"))?;
    let (tx, rx) = mpsc::channel(READY_QUEUE);
    let driver = tokio::spawn(drive_tls(listener, Arc::new(acceptor), tx));
    Ok(HttpsListener {
        local_addr,
        rx,
        driver,
    })
}

async fn drive_tls(
    listener: tokio::net::TcpListener,
    acceptor: Arc<SslAcceptor>,
    tx: mpsc::Sender<(tokio_boring::SslStream<TcpStream>, SocketAddr)>,
) {
    let permits = Arc::new(Semaphore::new(MAX_HANDSHAKES));
    loop {
        if tx.is_closed() {
            return;
        }
        match listener.accept().await {
            Ok((stream, peer)) => {
                let Ok(permit) = Arc::clone(&permits).acquire_owned().await else {
                    return;
                };
                let acceptor = Arc::clone(&acceptor);
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    match tokio::time::timeout(
                        HANDSHAKE_TIMEOUT,
                        tokio_boring::accept(&acceptor, stream),
                    )
                    .await
                    {
                        Ok(Ok(tls)) => {
                            let _ = tx.send((tls, peer)).await;
                        }
                        Ok(Err(e)) => {
                            tracing::debug!("TLS handshake from {peer} failed: {e}");
                        }
                        Err(_) => {
                            tracing::debug!("TLS handshake from {peer} timed out");
                        }
                    }
                });
            }
            Err(e) => {
                tracing::warn!("TLS listener accept error: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

/// Frame `AgentMessage` as `[u32 BE length][JSON]` over an async stream.
/// Returns an [`AgentLink`] whose reader/writer tasks own the two halves.
pub fn framed_link<S>(stream: S) -> AgentLink
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (read_half, write_half) = tokio::io::split(stream);
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<AgentMessage>();
    let (in_tx, in_rx) = mpsc::unbounded_channel::<AgentMessage>();

    tokio::spawn(async move {
        let mut read = read_half;
        let mut len_buf = [0u8; 4];
        loop {
            if read.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            if len == 0 || len > MAX_FRAME_BYTES {
                break;
            }
            let mut body = vec![0u8; len];
            if read.read_exact(&mut body).await.is_err() {
                break;
            }
            let Ok(msg) = serde_json::from_slice::<AgentMessage>(&body) else {
                break;
            };
            if in_tx.send(msg).is_err() {
                break;
            }
        }
    });

    tokio::spawn(async move {
        let mut write = write_half;
        while let Some(msg) = out_rx.recv().await {
            let Ok(body) = serde_json::to_vec(&msg) else {
                break;
            };
            if body.len() > MAX_FRAME_BYTES {
                break;
            }
            let len = (body.len() as u32).to_be_bytes();
            if write.write_all(&len).await.is_err() || write.write_all(&body).await.is_err() {
                break;
            }
            if write.flush().await.is_err() {
                break;
            }
        }
    });

    AgentLink::from_channels(out_tx, in_rx)
}
