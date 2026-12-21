//! Read-only REST views of the iroh residential edge pool.
//!
//! Both handlers are feature-gated (`meow-api/iroh`, forwarded by
//! `meow-app/iroh`) and mounted under `/api/iroh/...` in
//! [`crate::routes::create_router`]. They are ordinary REST routes: the
//! controller's Bearer secret / CORS policy applies to them like every other
//! endpoint.
//!
//! These views are diagnostics, not control surface: taking a snapshot never
//! refreshes a sticky TTL, reaps an expired binding, or re-picks an edge.

use std::sync::Arc;

use axum::{extract::State, response::Json};
use serde::Serialize;

use crate::routes::AppState;

/// One connected edge, as seen by the gateway registry.
#[derive(Debug, Serialize)]
pub struct EdgeState {
    pub endpoint_id: String,
    /// Edge's self-observed public IP (empty when its probe failed).
    pub egress_ip: String,
    /// Whole seconds since this connection was registered.
    pub connected_secs: u64,
}

#[derive(Debug, Serialize)]
pub struct EdgeRegistryResponse {
    /// `true` when a process-global iroh gateway has been configured. With
    /// `false`, `edges` is empty and no edge can dial in.
    pub enabled: bool,
    pub gateway_id: Option<String>,
    pub admission_enabled: bool,
    /// UP-02/03: configured relay URLs (empty = n0 default preset).
    pub relay_urls: Vec<String>,
    pub edge_count: usize,
    pub edges: Vec<EdgeState>,
}

/// `GET /api/iroh/edges` — snapshot of the gateway's live edge registry.
///
/// The endpoint exists only in builds with the `iroh` feature. A gateway that
/// has not been configured yet (no `type: iroh` proxy in the config) answers
/// with `enabled: false` instead of an error.
pub async fn get_edges(State(_state): State<Arc<AppState>>) -> Json<EdgeRegistryResponse> {
    let Some(gateway) = meow_iroh::gateway_global() else {
        return Json(EdgeRegistryResponse {
            enabled: false,
            gateway_id: None,
            admission_enabled: false,
            relay_urls: Vec::new(),
            edge_count: 0,
            edges: Vec::new(),
        });
    };

    let now = std::time::Instant::now();
    let mut edges: Vec<EdgeState> = gateway
        .edge_snapshot()
        .into_iter()
        .map(|edge| EdgeState {
            endpoint_id: edge.endpoint_id.to_string(),
            egress_ip: edge.egress_ip,
            connected_secs: now.saturating_duration_since(edge.connected_at).as_secs(),
        })
        .collect();
    edges.sort_by(|a, b| a.endpoint_id.cmp(&b.endpoint_id));

    Json(EdgeRegistryResponse {
        enabled: true,
        gateway_id: Some(gateway.endpoint_id().to_string()),
        admission_enabled: gateway.admission_enabled(),
        relay_urls: gateway.relay_urls().to_vec(),
        edge_count: edges.len(),
        edges,
    })
}

/// One `(credential, session)` sticky binding.
#[derive(Debug, Serialize)]
pub struct StickyBindingState {
    pub credential: String,
    pub session: String,
    pub edge: String,
    /// Remaining sliding TTL in milliseconds at snapshot time.
    pub expires_in_ms: u64,
}

/// One edge's circuit-breaker state.
#[derive(Debug, Serialize)]
pub struct BreakerState {
    pub endpoint_id: String,
    /// `closed`, `open`, or `half_open`.
    pub phase: String,
    pub failures: u32,
    /// Remaining cooldown in ms when open (zero otherwise).
    pub retry_in_ms: u64,
}

#[derive(Debug, Serialize)]
pub struct StickyGroupState {
    pub name: String,
    pub targeting: bool,
    pub ttl_secs: u64,
    pub retry_max: usize,
    pub bindings: Vec<StickyBindingState>,
    pub breakers: Vec<BreakerState>,
}

#[derive(Debug, Serialize)]
pub struct StickyResponse {
    /// `true` when at least one `residential-pool` group is in the live route.
    pub enabled: bool,
    pub groups: Vec<StickyGroupState>,
}

/// `GET /api/iroh/sticky` — sticky bindings of every live `residential-pool`
/// group, read from the tunnel's current route table.
///
/// Reading from the route table (rather than a process-global pool registry)
/// means a config reload that removes a pool drops it from this view with the
/// same generation swap that removes it from routing.
pub async fn get_sticky(State(state): State<Arc<AppState>>) -> Json<StickyResponse> {
    let route = state.tunnel.route_snapshot();
    let mut groups: Vec<StickyGroupState> = route
        .proxies
        .iter()
        .filter_map(|(name, proxy)| {
            let any = proxy.as_any()?;
            let pool = any.downcast_ref::<meow_iroh::ResidentialPoolGroup>()?;
            let snapshot = pool.sticky_snapshot();
            let breakers = pool
                .breaker_snapshot()
                .circuits
                .into_iter()
                .map(|c| BreakerState {
                    endpoint_id: c.endpoint_id.to_string(),
                    phase: match c.phase {
                        meow_iroh::BreakerPhase::Closed => "closed",
                        meow_iroh::BreakerPhase::Open => "open",
                        meow_iroh::BreakerPhase::HalfOpen => "half_open",
                    }
                    .to_string(),
                    failures: c.failures,
                    retry_in_ms: u64::try_from(c.retry_in.as_millis()).unwrap_or(u64::MAX),
                })
                .collect();
            Some(StickyGroupState {
                name: name.to_string(),
                targeting: snapshot.targeting,
                ttl_secs: snapshot.sticky_ttl.as_secs(),
                retry_max: snapshot.retry_max,
                bindings: snapshot
                    .bindings
                    .into_iter()
                    .map(|binding| StickyBindingState {
                        credential: binding.credential.to_string(),
                        session: binding.session.to_string(),
                        edge: binding.edge.to_string(),
                        expires_in_ms: u64::try_from(binding.expires_in.as_millis())
                            .unwrap_or(u64::MAX),
                    })
                    .collect(),
                breakers,
            })
        })
        .collect();
    groups.sort_by(|a, b| a.name.cmp(&b.name));

    Json(StickyResponse {
        enabled: !groups.is_empty(),
        groups,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashMap;
    use std::time::Duration;

    use axum::body::Body;
    use axum::extract::Request;
    use dashmap::DashMap;
    use http_body_util::BodyExt;
    use meow_common::DnsMode;
    use parking_lot::RwLock;
    use smol_str::SmolStr;
    use tokio::sync::broadcast;
    use tower::ServiceExt as _;

    use meow_iroh::{PoolConfig, ResidentialPoolGroup};
    use meow_tunnel::Tunnel;

    use crate::routes::{create_router, AppState, TrafficFeed};

    fn state_with_pool() -> Arc<AppState> {
        let resolver = Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let tunnel = Tunnel::new(resolver);

        // Empty member list is fine: the REST view only reads the sticky
        // table, and binding a key needs no live adapter.
        let pool = Arc::new(ResidentialPoolGroup::new(
            PoolConfig {
                name: "residential".into(),
                targeting: true,
                sticky_ttl: Duration::from_secs(600),
                ..PoolConfig::default()
            },
            vec![],
        ));
        let edge = meow_iroh::parse_endpoint_id(
            "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
        )
        .unwrap();
        pool.sticky_store()
            .bind((SmolStr::from("acme"), SmolStr::from("s123")), edge);

        let mut proxies: HashMap<SmolStr, Arc<dyn meow_common::Proxy>> = HashMap::new();
        proxies.insert(SmolStr::from("residential"), pool);
        tunnel.update_routing(proxies, vec![], HashMap::new(), Default::default());

        let raw =
            meow_config::parse_raw_yaml("mode: rule\nrules:\n  - MATCH,DIRECT\n").unwrap();
        Arc::new(AppState {
            tunnel,
            secret: None,
            config_path: None,
            raw_config: Arc::new(RwLock::new(raw)),
            log_tx: broadcast::channel(16).0,
            proxy_providers: Arc::new(DashMap::new()),
            provider_dialer_registry: Default::default(),
            ntp_reconcile: None,
            rule_providers: Arc::new(RwLock::new(HashMap::new())),
            rule_provider_refresh: Default::default(),
            proxy_provider_refresh: Default::default(),
            listeners: vec![],
            external_ui: None,
            traffic_feed: TrafficFeed::default(),
            dns_server: Default::default(),
            ui_storage: Default::default(),
            listener_gate: None,
            cors: Default::default(),
        })
    }

    async fn get_json(state: &Arc<AppState>, uri: &str) -> serde_json::Value {
        let response = create_router(Arc::clone(state))
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "GET {uri} must succeed");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn edges_endpoint_reports_registry_shape() {
        let state = state_with_pool();
        let body = get_json(&state, "/api/iroh/edges").await;
        assert!(body
            .get("edges")
            .and_then(serde_json::Value::as_array)
            .is_some());
        assert_eq!(
            body["edge_count"].as_u64().unwrap() as usize,
            body["edges"].as_array().unwrap().len()
        );
        assert!(body
            .get("enabled")
            .and_then(serde_json::Value::as_bool)
            .is_some());
    }

    #[tokio::test]
    async fn sticky_endpoint_reports_live_pools_and_bindings() {
        let state = state_with_pool();
        let body = get_json(&state, "/api/iroh/sticky").await;
        assert_eq!(body["enabled"], true);
        let groups = body["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["name"], "residential");
        assert_eq!(groups[0]["targeting"], true);
        assert_eq!(groups[0]["ttl_secs"], 600);
        assert_eq!(groups[0]["retry_max"], 1);
        assert!(groups[0]["breakers"].as_array().unwrap().is_empty());
        let bindings = groups[0]["bindings"].as_array().unwrap();
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0]["credential"], "acme");
        assert_eq!(bindings[0]["session"], "s123");
        assert_eq!(
            bindings[0]["edge"],
            "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0"
        );
        assert!(bindings[0]["expires_in_ms"].as_u64().unwrap() > 0);
    }
}
