//! Native file and thumbnail requests over a dedicated direct iroh endpoint.
//! Callers supply a local secret and the explicitly trusted receiver identity.
//! No discovery, gateway, shared account, or WebRTC dependency is required.
pub mod wire;
use anyhow::{bail, ensure, Context, Result};
use iroh::{endpoint::presets::Minimal, Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};
use std::sync::atomic::AtomicUsize;
use std::{
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::time::timeout;
use wire::{Blob, Request};
pub use wire::{Reply, State};

fn check_addr(addr: SocketAddr) -> Result<()> {
    ensure!(
        matches!(addr.ip(),std::net::IpAddr::V4(ip) if ip.is_loopback()||ip.is_private()),
        "use a loopback or private IPv4 address"
    );
    Ok(())
}
async fn endpoint(key: SecretKey, bind: SocketAddr, listen: bool) -> Result<Endpoint> {
    check_addr(bind)?;
    let mut builder = Endpoint::builder(Minimal)
        .secret_key(key)
        .relay_mode(RelayMode::Disabled)
        .transport_config(meow_iroh::transport_config(1))
        .clear_ip_transports()
        .bind_addr(bind)?;
    if listen {
        builder = builder.alpns(vec![wire::ALPN.to_vec()]);
    }
    Ok(builder.bind().await?)
}

pub async fn listen(key: SecretKey, bind: SocketAddr) -> Result<Endpoint> {
    endpoint(key, bind, true).await
}

#[derive(Debug)]
struct Interrupted;
impl std::fmt::Display for Interrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("设备连接中断")
    }
}

pub struct Client {
    ep: Endpoint,
    peer: EndpointId,
    destination: EndpointAddr,
    relay: bool,
    verified: AtomicBool,
    retries: AtomicUsize,
}
impl Client {
    pub async fn bind(
        key: SecretKey,
        bind: SocketAddr,
        peer: EndpointId,
        addr: SocketAddr,
    ) -> Result<Self> {
        check_addr(addr)?;
        ensure!(
            addr.port() != 0 && bind.ip().is_loopback() == addr.ip().is_loopback(),
            "choose matching loopback or LAN addresses and a nonzero destination port"
        );
        ensure!(peer != key.public(), "use distinct device keys");
        Ok(Self {
            ep: endpoint(key, bind, false).await?,
            peer,
            destination: EndpointAddr::new(peer).with_ip_addr(addr),
            relay: false,
            verified: AtomicBool::new(false),
            retries: AtomicUsize::new(0),
        })
    }

    // Opt-in only. A fixed relay avoids allowing arbitrary URLs from peer metadata.
    async fn relay(key: SecretKey, peer: EndpointId) -> Result<Self> {
        ensure!(peer != key.public(), "use distinct device keys");
        let url: iroh::RelayUrl = "https://aps1-1.relay.n0.iroh.link/".parse()?;
        let ep = Endpoint::builder(Minimal)
            .secret_key(key)
            .alpns(vec![wire::ALPN.to_vec()])
            .relay_mode(RelayMode::custom([url.clone()]))
            .clear_ip_transports()
            .transport_config(meow_iroh::transport_config(1))
            .bind()
            .await?;
        ensure!(ep.bound_sockets().is_empty(), "unexpected direct socket");
        Ok(Self {
            ep,
            peer,
            destination: EndpointAddr::new(peer).with_relay_url(url),
            relay: true,
            verified: AtomicBool::new(false),
            retries: AtomicUsize::new(0),
        })
    }
    fn relay_verified(&self) -> bool {
        self.verified.load(Ordering::Relaxed)
    }

    pub async fn close(self) {
        self.ep.close().await;
    }

    pub async fn send(&self, file: &[u8]) -> Result<Reply> {
        ensure!(file.len() <= wire::FILE, "file too large");
        Ok(self
            .call(
                Request::Send {
                    file: Blob::new(file),
                },
                file,
            )
            .await?
            .0)
    }

    pub async fn transfer(&self, file: Blob, offset: Option<usize>, bytes: &[u8]) -> Result<Reply> {
        ensure!(
            file.bytes <= wire::FILE && bytes.len() <= wire::CHUNK,
            "file too large"
        );
        ensure!(offset.is_some() || bytes.is_empty(), "unexpected payload");
        if let Some(at) = offset {
            ensure!(
                at <= file.bytes && !bytes.is_empty() && bytes.len() <= file.bytes - at,
                "invalid chunk"
            );
        }
        // A failed append can already be committed. Re-query the receiver
        // before replaying any data. Never replay task creation or cancellation.
        let mut query = offset.is_none();
        let mut attempts = 0;
        loop {
            let req = if query {
                Request::Resume { file: file.clone() }
            } else {
                Request::Append {
                    file: file.clone(),
                    offset: offset.unwrap(),
                    chunk: Blob::new(bytes),
                }
            };
            let result = timeout(
                Duration::from_secs(20),
                self.exchange(req, if query { &[] } else { bytes }),
            )
            .await;
            match result {
                Ok(Ok((reply, _))) => {
                    if let (Some(at), Reply::Progress { offset: ack, .. }) = (offset, &reply) {
                        if query && *ack == at {
                            query = false;
                            continue;
                        }
                        ensure!(*ack == at + bytes.len(), "inconsistent resume offset");
                    }
                    return Ok(reply);
                }
                Ok(Err(e)) if !e.is::<Interrupted>() => return Err(e),
                _ if attempts >= 3 => bail!("连接中断，进度已保留，请稍后继续"),
                _ => {
                    self.retries.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(400 << attempts)).await;
                    attempts += 1;
                    query = true;
                }
            }
        }
    }

    pub async fn submit(&self, image: &[u8]) -> Result<Reply> {
        ensure!(image.len() <= wire::INPUT, "image too large");
        Ok(self
            .call(
                Request::Thumbnail {
                    image: Blob::new(image),
                },
                image,
            )
            .await?
            .0)
    }

    pub async fn status(&self, id: String) -> Result<Reply> {
        Ok(self.call(Request::Status { id }, &[]).await?.0)
    }

    pub async fn cancel(&self, id: String) -> Result<Reply> {
        Ok(self.call(Request::Cancel { id }, &[]).await?.0)
    }

    /// Returns the receipt and verified JPEG bytes without touching local storage.
    pub async fn fetch(&self, id: String) -> Result<(Reply, Vec<u8>)> {
        self.call(Request::Fetch { id }, &[]).await
    }

    async fn call(&self, req: Request, data: &[u8]) -> Result<(Reply, Vec<u8>)> {
        timeout(Duration::from_secs(45), self.exchange(req, data))
            .await
            .context("request timed out")?
    }

    async fn exchange(&self, req: Request, data: &[u8]) -> Result<(Reply, Vec<u8>)> {
        let conn = self
            .ep
            .connect(self.destination.clone(), wire::ALPN)
            .await
            .context(Interrupted)?;
        ensure!(conn.remote_id() == self.peer, "unexpected endpoint");
        if self.relay {
            let paths = conn.paths();
            ensure!(
                paths.iter().any(|p| p.is_relay()) && !paths.iter().any(|p| p.is_ip()),
                "expected only a relay path"
            );
        }
        let (mut tx, mut rx) = conn.open_bi().await.context(Interrupted)?;
        #[cfg(feature = "trial-interruption")]
        if matches!(&req, Request::Append{offset,file,..} if *offset==wire::CHUNK && file.bytes==2097187)
            && self.retries.load(Ordering::Relaxed) == 0
            && std::env::var("COLLAB_DROP_ONCE").as_deref() == Ok("yes")
        {
            wire::write(&mut tx, &req, &data[..data.len() / 2])
                .await
                .context(Interrupted)?;
            conn.close(0u32.into(), b"trial interruption");
            eprintln!("trial: interrupted QUIC append at {}", wire::CHUNK);
            return Err(anyhow::anyhow!(Interrupted));
        }
        wire::write(&mut tx, &req, data)
            .await
            .context(Interrupted)?;
        let reply: Reply = wire::header(&mut rx).await?;
        if self.relay {
            self.verified.store(true, Ordering::Relaxed);
        }
        let mut result = None;
        match (&req, &reply) {
            (_, Reply::Error { reason }) => bail!("peer rejected request: {reason}"),
            (
                Request::Resume { file } | Request::Append { file, .. },
                Reply::Progress {
                    file: ack, offset, ..
                },
            ) if file == ack && *offset < file.bytes => {}
            (
                Request::Resume { file } | Request::Append { file, .. },
                Reply::Saved { file: ack, .. },
            ) if file == ack => {}
            (Request::Send { file }, Reply::Saved { file: ack, .. }) if file == ack => {}
            (Request::Probe, Reply::Ready) | (Request::Thumbnail { .. }, Reply::Task { .. }) => {}
            (Request::Status { id } | Request::Cancel { id }, Reply::Task { id: ack, .. })
                if id == ack => {}
            (Request::Fetch { id }, Reply::Result { id: ack, jpeg }) if id == ack => {
                result = Some(jpeg);
            }
            _ => bail!("unexpected response"),
        }
        let bytes = wire::payload(&mut rx, result, wire::OUTPUT).await?;

        Ok((reply, bytes))
    }
}

mod directory;
mod durable;
pub mod jobs;
pub mod panel;
pub mod receiver;
mod transfer;

#[cfg(test)]
mod relay_tests {
    use super::*;
    #[tokio::test]
    #[ignore = "explicit public relay test with synthetic payload only"]
    async fn relay_only_roundtrip() -> Result<()> {
        let a = SecretKey::generate();
        let b = SecretKey::generate();
        let client = Client::relay(a.clone(), b.public()).await?;
        let other = Client::relay(b, a.public()).await?;
        let dir = tempfile::tempdir()?;
        let service = receiver::Receiver::new(Some(dir.path().to_owned()), false)?;
        let ep = other.ep.clone();
        let task = tokio::spawn(async move {
            receiver::accept(&ep, || Some((a.public(), std::sync::Arc::clone(&service)))).await;
        });
        let reverse = other.ep.clone();
        let dest = other.destination.clone();
        let prime = tokio::spawn(async move {
            let _ = reverse.connect(dest, wire::ALPN).await;
        });
        let res = client.send(b"synthetic relay verification").await?;
        assert!(matches!(res, Reply::Saved { .. }));
        assert!(client.relay_verified());
        assert!(client.ep.bound_sockets().is_empty());
        assert!(other.ep.bound_sockets().is_empty());
        prime.abort();
        task.abort();
        Ok(())
    }
}
