//! Gateway-side `iroh` outbound adapter — the meow kernel extension point.
//!
//! A `proxies:` entry of `type: iroh` represents one residential edge. Its
//! `dial_tcp` opens a bi stream on that edge's long-lived connection and
//! returns the stream as the proxy connection, so the tunnel's target bytes
//! flow to the edge, which dials the real destination from its own network.
//! UDP is unsupported in v1 (typed error), matching spec §6.4.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use iroh::EndpointId;
use meow_common::{
    AdapterType, DelayHistory, MeowError, Metadata, Proxy, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn, Result,
};

use crate::gateway::IrohGateway;
use crate::targeting::EdgeTags;
use crate::wire::Target;

/// Configuration of one edge, as parsed from a `proxies:` entry.
#[derive(Debug, Clone)]
pub struct IrohAdapterConfig {
    pub name: String,
    pub endpoint_id: EndpointId,
    /// Optional per-node timeout for `open_bi`; falls back to gateway default.
    pub open_timeout: Option<Duration>,
    /// Declared geo tags for targeting (spec §6.3). Empty when the edge is
    /// used standalone (no `residential-pool` group).
    pub tags: EdgeTags,
}

pub struct IrohAdapter {
    config: IrohAdapterConfig,
    gateway: Arc<IrohGateway>,
    health: ProxyHealth,
    /// Optional override for edge online state. 0 = consult gateway registry
    /// (default), 1 = forced offline, 2 = forced online.
    online_override: AtomicU8,
}

impl IrohAdapter {
    pub fn new(config: IrohAdapterConfig, gateway: Arc<IrohGateway>) -> Self {
        Self {
            config,
            gateway,
            health: ProxyHealth::new(),
            online_override: AtomicU8::new(0),
        }
    }

    /// OBS-02: stamp a tunneled connection with the credential meter so all
    /// bytes flowing through it are counted for that credential.
    pub fn connection_for(
        &self,
        conn: crate::conn::IrohStreamConn,
        credential: &str,
    ) -> crate::conn::IrohStreamConn {
        let meter = crate::observability::observability().meter(credential);
        conn.with_meter(meter)
    }

    /// Force this adapter's reported online state (tests/advanced callers).
    /// `None` restores the default registry-backed check.
    pub fn set_online_override(&self, online: Option<bool>) {
        self.online_override.store(
            match online {
                None => 0,
                Some(false) => 1,
                Some(true) => 2,
            },
            Ordering::Relaxed,
        );
    }

    /// Whether this edge is currently reachable.
    pub fn is_online(&self) -> bool {
        match self.online_override.load(Ordering::Relaxed) {
            1 => false,
            2 => true,
            _ => self.gateway.has_edge(&self.config.endpoint_id),
        }
    }

    /// Build an adapter against the process-global gateway runtime.
    pub fn with_global(config: IrohAdapterConfig) -> Result<Self> {
        let gateway = crate::gateway::gateway_global().ok_or_else(|| {
            MeowError::Config(
                "iroh gateway is not configured; set MEOW_IROH_GATEWAY_KEY to a 64-char hex secret"
                    .into(),
            )
        })?;
        Ok(Self::new(config, Arc::clone(gateway)))
    }

    pub fn gateway(&self) -> &Arc<IrohGateway> {
        &self.gateway
    }

    /// Stable edge identity — the key used by the gateway registry and sticky
    /// bindings.
    pub fn endpoint_id(&self) -> EndpointId {
        self.config.endpoint_id
    }

    /// Declared geo tags for targeting.
    pub fn tags(&self) -> &EdgeTags {
        &self.config.tags
    }

    /// P1-2: live tunneled streams currently open through this edge. The count
    /// is maintained by the RAII guard attached to every `.dial` result, so it
    /// returns to zero when conns close, error or are cancelled.
    pub fn active_streams(&self) -> usize {
        crate::observability::observability().edge_active_streams(&self.config.endpoint_id)
    }
}

/// Extract a wire `Target` and port from flow metadata. Prefers the domain
/// (`host`) so the edge resolves from its own DNS view and the destination
/// sees the residential IP; falls back to a resolved IP literal.
fn target_from_metadata(metadata: &Metadata) -> Result<(Target, u16)> {
    let host = metadata.host.trim();
    let port = metadata.dst_port;
    if port == 0 {
        return Err(MeowError::Proxy("iroh: destination port is zero".into()));
    }

    if !host.is_empty() {
        // Strip a trailing dot first, then IPv6 brackets that HTTP listeners
        // keep — `[2001:db8::1].` must shed the dot before the closing bracket.
        let bare = host.trim_end_matches('.');
        let bare = bare
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(bare);
        if let Ok(ip) = bare.parse::<IpAddr>() {
            let target = match ip {
                IpAddr::V4(v4) => Target::Ipv4(v4.octets()),
                IpAddr::V6(v6) => Target::Ipv6(v6.octets()),
            };
            return Ok((target, port));
        }
        if bare.len() > 255 {
            return Err(MeowError::Proxy("iroh: hostname too long".into()));
        }
        return Ok((Target::Domain(bare.to_owned()), port));
    }

    if let Some(ip) = metadata.dst_ip {
        let target = match ip {
            IpAddr::V4(v4) => Target::Ipv4(v4.octets()),
            IpAddr::V6(v6) => Target::Ipv6(v6.octets()),
        };
        return Ok((target, port));
    }

    Err(MeowError::Proxy("iroh: metadata has no destination".into()))
}

fn fresh_trace_id() -> [u8; 16] {
    rand::random::<[u8; 16]>()
}

#[async_trait]
impl ProxyAdapter for IrohAdapter {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Iroh
    }

    fn addr(&self) -> &str {
        "iroh"
    }

    fn support_udp(&self) -> bool {
        false
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let (target, port) = target_from_metadata(metadata)?;
        let trace = fresh_trace_id();
        let conn = self
            .gateway
            .dial(&self.config.endpoint_id, target, port, trace)
            .await?;
        self.health().set_alive(true);
        let credential = metadata
            .in_user
            .as_deref()
            .map(crate::targeting::parse_username)
            .map(|t| t.credential)
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| "anonymous".into());
        Ok(Box::new(self.connection_for(conn, &credential)))
    }

    async fn dial_udp(&self, _metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        Err(MeowError::NotSupported(
            "iroh outbound does not support UDP in v1".into(),
        ))
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

// ─── Process-global adapter registry ───────────────────────────────────────
//
// `residential-pool` groups need strong-typed `Arc<IrohAdapter>` members (to
// read geo tags and live online state), but config stores leaves as
// `Arc<dyn Proxy>` (WrappedProxy). The config parser registers each parsed
// iroh edge here by name; the group constructor looks its members up. Same
// lifecycle as the gateway global — populated during the synchronous config
// walk, read at build time.

use std::collections::HashMap;
static ADAPTERS: std::sync::OnceLock<dashmap::DashMap<String, Arc<IrohAdapter>>> =
    std::sync::OnceLock::new();

fn adapters() -> &'static dashmap::DashMap<String, Arc<IrohAdapter>> {
    ADAPTERS.get_or_init(dashmap::DashMap::new)
}

/// Register a parsed edge adapter by its proxy name. Returns the `Arc` stored
/// (a re-register with the same name replaces the entry).
pub fn register_adapter(adapter: Arc<IrohAdapter>) -> Arc<IrohAdapter> {
    let name = adapter.name().to_owned();
    adapters().insert(name, Arc::clone(&adapter));
    adapter
}

/// Look up a registered edge adapter by proxy name.
pub fn adapter_by_name(name: &str) -> Option<Arc<IrohAdapter>> {
    adapters().get(name).map(|e| Arc::clone(e.value()))
}

/// Snapshot of all registered edge adapters (name → adapter).
pub fn all_adapters() -> HashMap<String, Arc<IrohAdapter>> {
    adapters()
        .iter()
        .map(|e| (e.key().clone(), Arc::clone(e.value())))
        .collect()
}

/// An `Arc`-backed proxy adapter: registers the edge and forwards
/// `ProxyAdapter` so the same `Arc` can be both a config leaf (wrapped by
/// `WrappedProxy`) and a typed member of a `ResidentialPoolGroup`.
pub struct SharedAdapter(pub Arc<IrohAdapter>);

#[async_trait]
impl ProxyAdapter for SharedAdapter {
    fn name(&self) -> &str {
        self.0.name()
    }
    fn adapter_type(&self) -> AdapterType {
        self.0.adapter_type()
    }
    fn addr(&self) -> &str {
        self.0.addr()
    }
    fn support_udp(&self) -> bool {
        self.0.support_udp()
    }
    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        self.0.dial_tcp(metadata).await
    }
    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        self.0.dial_udp(metadata).await
    }
    fn health(&self) -> &ProxyHealth {
        self.0.health()
    }
}

/// Parse, register and return a shareable edge adapter. The returned handle
/// wraps the same `Arc` the pool group looks up by name.
pub fn shared_adapter(config: IrohAdapterConfig) -> Result<SharedAdapter> {
    let arc = Arc::new(IrohAdapter::with_global(config)?);
    Ok(SharedAdapter(register_adapter(arc)))
}

/// Leaf `Proxy` impl so an edge can also be typed member of a pool group.
impl Proxy for IrohAdapter {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn alive(&self) -> bool {
        self.health.alive() && self.is_online()
    }
    fn alive_for_url(&self, _url: &str) -> bool {
        self.alive()
    }
    fn last_delay(&self) -> u16 {
        self.health.last_delay()
    }
    fn last_delay_for_url(&self, _url: &str) -> u16 {
        self.health.last_delay()
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.health.delay_history()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_common::{ConnType, DnsMode};

    fn meta(host: &str, ip: Option<IpAddr>, port: u16) -> Metadata {
        Metadata {
            host: host.into(),
            dst_ip: ip,
            dst_port: port,
            conn_type: ConnType::Http,
            dns_mode: DnsMode::Normal,
            ..Default::default()
        }
    }

    #[test]
    fn prefers_domain_over_ip() {
        let m = meta("example.com", Some("1.2.3.4".parse().unwrap()), 443);
        let (target, port) = target_from_metadata(&m).unwrap();
        assert_eq!(target, Target::Domain("example.com".into()));
        assert_eq!(port, 443);
    }

    #[test]
    fn strips_ipv6_brackets_and_trailing_dot() {
        let m = meta("[2001:db8::1].", None, 443);
        let (target, _) = target_from_metadata(&m).unwrap();
        let v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(target, Target::Ipv6(v6.octets()));
    }

    #[test]
    fn falls_back_to_ip_when_no_host() {
        let m = meta("", Some("8.8.8.8".parse().unwrap()), 53);
        let (target, port) = target_from_metadata(&m).unwrap();
        assert_eq!(target, Target::Ipv4([8, 8, 8, 8]));
        assert_eq!(port, 53);
    }

    #[test]
    fn rejects_zero_port_and_missing_destination() {
        let m = meta("example.com", None, 0);
        assert!(target_from_metadata(&m).is_err());
        let m = meta("", None, 443);
        assert!(target_from_metadata(&m).is_err());
    }
}
