//! Explicit, bounded pilot entry point. No ambient proxy routing, fallback,
//! reservation, billing sink or unrestricted dial handle.
use crate::{observability_now_ms, wire::Target, IrohGateway};
use iroh::EndpointId;
use meow_common::{
    consumer_auth::{hash_inbound_proxy_pass, verify_consumer_auth},
    geo::{credential_tag, GeoLease, GeoSnapshot, POLICY, TTL_MS, V2_PATH},
};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::{sleep, sleep_until, Instant},
};

#[derive(Clone)]
pub struct GeoDispatcher {
    gateway: Arc<IrohGateway>,
    client: reqwest::Client,
    url: reqwest::Url,
    token: Arc<str>,
}

#[derive(Clone, Copy)]
pub struct GeoRequest<'a> {
    pub country: &'a str,
    /// An exact socket address, never a hostname that can resolve differently at the edge.
    pub target: SocketAddr,
    pub residential: bool,
    pub strict_edge: Option<EndpointId>,
}

#[derive(thiserror::Error, Debug)]
pub enum GeoError {
    #[error("geo_configuration")]
    Configuration,
    #[error("geo_unauthorized")]
    Unauthorized,
    #[error("geo_snapshot_unavailable")]
    Unavailable,
    #[error("no_matching_egress")]
    NoMatch,
    #[error("geo_revoked")]
    Revoked,
    #[error("geo_transport_failure")]
    Transport,
}

type Result<T> = std::result::Result<T, GeoError>;

struct Selection {
    id: EndpointId,
    generation: usize,
    lease: GeoLease,
    deadline: Instant,
}

impl GeoDispatcher {
    pub fn new(gateway: Arc<IrohGateway>, origin: &str, token: &str) -> Result<Self> {
        Self::build(gateway, origin, token, None)
    }

    pub fn from_remote(
        gateway: Arc<IrohGateway>,
        cfg: &crate::RemoteBillingConfig,
    ) -> Result<Self> {
        Self::build(
            gateway,
            &cfg.endpoint,
            &cfg.token,
            cfg.ca_cert_pem.as_deref(),
        )
    }

    fn build(
        gateway: Arc<IrohGateway>,
        origin: &str,
        token: &str,
        ca: Option<&[u8]>,
    ) -> Result<Self> {
        let mut url = reqwest::Url::parse(origin).map_err(|_| GeoError::Configuration)?;
        let local = url
            .host_str()
            .is_some_and(|h| h == "127.0.0.1" || h == "[::1]");
        if !(url.scheme() == "https" || (url.scheme() == "http" && local))
            || url.path() != "/"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || token.trim().is_empty()
            || !gateway.admission_enabled()
        {
            return Err(GeoError::Configuration);
        }
        url.set_path(V2_PATH);
        let mut builder = reqwest::Client::builder();
        if let Some(ca) = ca {
            builder = builder.add_root_certificate(
                reqwest::Certificate::from_pem(ca).map_err(|_| GeoError::Configuration)?,
            );
        }
        let client = builder
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(2))
            .build()
            .map_err(|_| GeoError::Configuration)?;
        Ok(Self {
            gateway,
            client,
            url,
            token: Arc::from(token),
        })
    }

    /// Public probe sends exactly 32 random bytes. No caller payload or
    /// upstream data crosses the diagnostic API.
    pub async fn check_echo(
        &self,
        req: GeoRequest<'_>,
        user: &str,
        password: &str,
    ) -> Result<EndpointId> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, pipe) = tokio::io::duplex(64);
        let probe = async move {
            let data = rand::random::<[u8; 32]>();
            client
                .write_all(&data)
                .await
                .map_err(|_| GeoError::Transport)?;
            client.shutdown().await.map_err(|_| GeoError::Transport)?;
            let mut echo = [0; 32];
            client
                .read_exact(&mut echo)
                .await
                .map_err(|_| GeoError::Transport)?;
            if echo != data
                || client
                    .read(&mut echo)
                    .await
                    .map_err(|_| GeoError::Transport)?
                    != 0
            {
                return Err(GeoError::Transport);
            }
            Ok(())
        };
        let (id, ()) = tokio::try_join!(self.forward(req, user, password, pipe), probe)?;
        Ok(id)
    }

    async fn select(
        &self,
        req: GeoRequest<'_>,
        credential: &str,
        digest: &str,
    ) -> Result<Selection> {
        let gateway = self.gateway.endpoint_id().to_string();
        let nonce = hex::encode(rand::random::<[u8; 16]>());
        let mut url = self.url.clone();
        url.query_pairs_mut()
            .append_pair("version", "2")
            .append_pair("gateway_id", &gateway)
            .append_pair("nonce", &nonce)
            .append_pair("credential_hash", credential);
        let sent = Instant::now();
        let mut response = self
            .client
            .get(url)
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|_| GeoError::Unavailable)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(GeoError::Unavailable);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| GeoError::Unavailable)? {
            if bytes.len() + chunk.len() > 262144 {
                return Err(GeoError::Unavailable);
            }
            bytes.extend_from_slice(&chunk);
        }
        let s: GeoSnapshot = serde_json::from_slice(&bytes).map_err(|_| GeoError::Unavailable)?;
        let now = observability_now_ms();
        if s.version != 2
            || s.policy_version != POLICY
            || s.credit_enabled
            || s.nonce != nonce
            || s.credential_hash != credential
            || s.credential_tag != credential_tag(&nonce, digest)
            || s.gateway_id != gateway
            || s.issued_ms > now
            || s.expires_ms <= now
            || s.expires_ms - s.issued_ms > TTL_MS
        {
            return Err(GeoError::Unavailable);
        }
        if !s.targets.contains(&req.target) {
            return Err(GeoError::NoMatch);
        }
        let family = if req.target.is_ipv4() { 4 } else { 6 };
        let mut choices = Vec::new();
        let mut ids = std::collections::HashSet::new();
        let mut ips = std::collections::HashSet::new();
        for lease in s.edges {
            if !ids.insert(lease.edge_id.clone()) || !ips.insert(lease.ip_digest.clone()) {
                return Err(GeoError::Unavailable);
            }
            if lease.country != req.country
                || lease.family != family
                || (req.residential && lease.kind != "residential")
                || !matches!(
                    lease.kind.as_str(),
                    "residential" | "datacenter" | "business" | "unknown"
                )
                || lease.evidence_id.is_empty()
                || lease.egress_epoch.is_empty()
                || lease.binding_version == 0
                || lease.expires_ms <= now
                || lease.expires_ms > s.expires_ms
            {
                continue;
            }
            let id = lease.edge_id.parse().map_err(|_| GeoError::Unavailable)?;
            if req.strict_edge.is_some_and(|edge| edge != id) {
                continue;
            }
            let Some(generation) = self.gateway.geo_connection(&id, &lease.ip_digest) else {
                continue;
            };
            let deadline = (sent + Duration::from_millis(lease.expires_ms - s.issued_ms))
                .min(Instant::now() + Duration::from_millis(lease.expires_ms - now));
            if deadline > Instant::now() {
                choices.push(Selection {
                    id,
                    generation,
                    lease,
                    deadline,
                });
            }
        }
        choices
            .into_iter()
            .min_by_key(|s| crate::observability().edge_active_streams(&s.id))
            .ok_or(GeoError::NoMatch)
    }

    /// The dispatcher owns both ends for the entire lifetime. Each session is
    /// bounded by the ORIGINAL lease, even if subsequent polls are successful.
    pub async fn forward<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        req: GeoRequest<'_>,
        user: &str,
        password: &str,
        mut client: S,
    ) -> Result<EndpointId> {
        if req.target.ip() != req.target.ip().to_canonical()
            || req.country.len() != 2
            || !req.country.bytes().all(|x| x.is_ascii_uppercase())
        {
            return Err(GeoError::NoMatch);
        }
        let credential = verify_consumer_auth(user, password)
            .filter(|c| c == user)
            .ok_or(GeoError::Unauthorized)?;
        let digest = hash_inbound_proxy_pass(password);
        let chosen = self.select(req, &credential, &digest).await?;
        let id = chosen.id;
        let watch = async {
            loop {
                sleep(Duration::from_millis(500)).await;
                if self.gateway.geo_connection(&id, &chosen.lease.ip_digest)
                    != Some(chosen.generation)
                {
                    break;
                }
                let Ok(next) = self
                    .select(
                        GeoRequest {
                            strict_edge: Some(id),
                            ..req
                        },
                        &credential,
                        &digest,
                    )
                    .await
                else {
                    break;
                };
                let mut current = next.lease;
                if next.generation != chosen.generation
                    || current.expires_ms < chosen.lease.expires_ms
                {
                    break;
                }
                current.expires_ms = chosen.lease.expires_ms;
                if current != chosen.lease {
                    break;
                }
            }
        };
        let cancel = async {
            tokio::select! { _=sleep_until(chosen.deadline)=>(), _=watch=>() }
        };
        tokio::pin!(cancel);
        let target = match req.target.ip() {
            IpAddr::V4(v) => Target::Ipv4(v.octets()),
            IpAddr::V6(v) => Target::Ipv6(v.octets()),
        };
        let trace = rand::random::<[u8; 16]>();
        let mut stream = tokio::select! {
            biased;
            _=&mut cancel=>return Err(GeoError::Revoked),
            r=self.gateway.dial_geo(&id,target,req.target.port(),trace,chosen.generation,&chosen.lease.ip_digest)=>r.map_err(|_|GeoError::Transport)?,
        };
        let result = tokio::select! {
            biased;
            _=&mut cancel=>Err(GeoError::Revoked),
            r=tokio::io::copy_bidirectional(&mut client,&mut stream)=>r.map_err(|_|GeoError::Transport),
        };
        if result.is_err() {
            let _ = stream.send.reset(0u32.into());
            let _ = stream.recv.stop(0u32.into());
        }
        tracing::info!(trace=%hex::encode(trace),country=req.country,success=result.is_ok(),credit=false,"geo pilot completed");
        result.map(|_| id)
    }
}
