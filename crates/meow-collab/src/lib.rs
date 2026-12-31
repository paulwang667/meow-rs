//! Native file and thumbnail requests over a dedicated direct iroh endpoint.
//! Callers supply a local secret and the explicitly trusted receiver identity.
//! No discovery, gateway, shared account, or WebRTC dependency is required.
pub mod wire;
use anyhow::{bail, ensure, Context, Result};
use iroh::{endpoint::presets::Minimal, Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};
use std::{net::SocketAddr, time::Duration};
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

pub struct Client {
    ep: Endpoint,
    peer: EndpointId,
    addr: SocketAddr,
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
            addr,
        })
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
        let request = if let Some(offset) = offset {
            Request::Append {
                file,
                offset,
                chunk: Blob::new(bytes),
            }
        } else {
            ensure!(bytes.is_empty(), "unexpected payload");
            Request::Resume { file }
        };
        Ok(self.call(request, bytes).await?.0)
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
            .connect(
                EndpointAddr::new(self.peer).with_ip_addr(self.addr),
                wire::ALPN,
            )
            .await?;
        let (mut tx, mut rx) = conn.open_bi().await?;
        wire::write(&mut tx, &req, data).await?;
        let reply: Reply = wire::header(&mut rx).await?;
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
            (Request::Thumbnail { .. }, Reply::Task { .. }) => {}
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
