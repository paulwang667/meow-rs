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

use std::fmt::Write as _;
use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use serde::{Deserialize, Serialize};

use crate::routes::AppState;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoCheck {
    country: String,
    target: std::net::SocketAddr,
    user: String,
    password: String,
    #[serde(default)]
    residential: bool,
}

/// The only P2 ingress. Require admin auth even on a loopback-only controller.
/// Both test credentials and the operator's switch are independent of v1.
pub async fn geo_check(State(state): State<Arc<AppState>>, Json(req): Json<GeoCheck>) -> Response {
    use meow_iroh::geo::{GeoDispatcher, GeoRequest};
    static LIMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    if state.secret.as_deref().is_none_or(|s| s.trim().is_empty()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if std::env::var("MEOW_GEO_CHECK").as_deref() != Ok("1") {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Ok(_permit) = LIMIT.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    if req.user.len() > 80
        || req.password.len() > 128
        || !meow_iroh::acl::check_ip(req.target.ip(), req.target.port()).is_allowed()
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(gateway) = meow_iroh::gateway_global() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(Ok(Some(cfg))) =
        tokio::task::spawn_blocking(meow_iroh::RemoteBillingConfig::from_env).await
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(dispatcher) = GeoDispatcher::from_remote(Arc::clone(gateway), &cfg) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let request = GeoRequest {
        country: &req.country,
        target: req.target,
        residential: req.residential,
        strict_edge: None,
    };
    let audit_dir = std::env::var_os("MEOW_GEO_AUDIT_DIR").map(std::path::PathBuf::from);
    match dispatcher
        .check_echo_traced(request, &req.user, &req.password, audit_dir.as_deref())
        .await
    {
        Ok((_, trace)) => Json(serde_json::json!({
            "country": req.country,
            "echo_bytes": 32,
            "credit_enabled": false,
            "trace": trace,
        }))
        .into_response(),
        Err(err) => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error":err.to_string()})),
        )
            .into_response(),
    }
}

/// One connected edge, as seen by the gateway registry.
#[derive(Debug, Serialize)]
pub struct EdgeState {
    pub endpoint_id: String,
    /// Edge's self-observed public IP (empty when its probe failed).
    pub egress_ip: String,
    /// Whole seconds since this connection was registered.
    pub connected_secs: u64,
    /// P1-2: live tunneled streams currently open through this edge.
    pub active_streams: usize,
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
            active_streams: edge.active_streams,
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

/// One admission-list entry, connected or not.
#[derive(Debug, Serialize)]
pub struct AdmissionEntryState {
    pub endpoint_id: String,
    pub label: String,
    /// True when HELLO token verification is mandatory for this edge.
    pub token_required: bool,
    /// True when an authenticated connection from this edge is live now.
    pub connected: bool,
}

#[derive(Debug, Serialize)]
pub struct AdmissionResponse {
    /// `true` when a process-global iroh gateway has been configured.
    pub enabled: bool,
    /// `false` in accept-any mode (no allow-list); `entries` is then empty.
    pub admission_enabled: bool,
    pub entries: Vec<AdmissionEntryState>,
}

/// `GET /api/iroh/admission` — full admission list, including registered
/// edges that are currently offline. `GET /api/iroh/edges` only reports live
/// connections.
pub async fn get_admission(State(_state): State<Arc<AppState>>) -> Json<AdmissionResponse> {
    let Some(gateway) = meow_iroh::gateway_global() else {
        return Json(AdmissionResponse {
            enabled: false,
            admission_enabled: false,
            entries: Vec::new(),
        });
    };
    let entries = gateway
        .admission_snapshot()
        .into_iter()
        .map(|entry| AdmissionEntryState {
            endpoint_id: entry.endpoint_id.to_string(),
            label: entry.label.to_string(),
            token_required: entry.token_required,
            connected: entry.connected,
        })
        .collect();
    Json(AdmissionResponse {
        enabled: true,
        admission_enabled: gateway.admission_enabled(),
        entries,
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
    pub sticky_strict: bool,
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
                sticky_strict: snapshot.sticky_strict,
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

// ─── OBS-01/02/03/04: observability snapshots ───────────────────────────────
//
// These views are process-global (not per-pool): one gateway process owns
// every edge connection and every credential's audit/meter counters. They
// stay available even when no iroh proxy is configured, so an operator can
// confirm the module is live with an empty snapshot.

/// `GET /api/iroh/audit` — recent dial attempts, oldest first.
#[derive(Debug, Serialize)]
pub struct AuditEventState {
    pub ts_ms: u64,
    pub trace_id: String,
    pub credential: String,
    pub session: Option<String>,
    pub target: String,
    pub edge: Option<String>,
    pub outcome: &'static str,
    pub error: Option<String>,
    pub bytes_out: u64,
    pub bytes_in: u64,
}

#[derive(Debug, Serialize)]
pub struct AuditResponse {
    pub enabled: bool,
    pub events: Vec<AuditEventState>,
}

pub async fn get_audit(State(_state): State<Arc<AppState>>) -> Json<AuditResponse> {
    let events = meow_iroh::observability()
        .audit_snapshot()
        .into_iter()
        .map(|e| AuditEventState {
            ts_ms: e.ts_ms,
            trace_id: e.trace_id,
            credential: e.credential,
            session: e.session,
            target: e.target,
            edge: e.edge.map(|id| id.to_string()),
            outcome: e.outcome.as_str(),
            error: e.error,
            bytes_out: e.bytes_out,
            bytes_in: e.bytes_in,
        })
        .collect();
    Json(AuditResponse {
        enabled: true,
        events,
    })
}

/// `GET /api/iroh/meters` — per-credential byte/request counters.
#[derive(Debug, Serialize)]
pub struct MeterState {
    pub credential: String,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub requests: u64,
}

#[derive(Debug, Serialize)]
pub struct MeterResponse {
    pub enabled: bool,
    pub meters: Vec<MeterState>,
}

pub async fn get_meters(State(_state): State<Arc<AppState>>) -> Json<MeterResponse> {
    let meters = meow_iroh::observability()
        .meter_snapshot()
        .into_iter()
        .map(|m| MeterState {
            credential: m.credential,
            bytes_out: m.bytes_out,
            bytes_in: m.bytes_in,
            requests: m.requests,
        })
        .collect();
    Json(MeterResponse {
        enabled: true,
        meters,
    })
}

/// `GET /api/iroh/meters/export?format=csv|json` — export per-credential
/// byte totals with the effective quota for billing/capacity analysis.
#[derive(Debug, Deserialize)]
pub struct ExportQuery {
    pub format: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ExportRow {
    pub credential: String,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub requests: u64,
    pub used: u64,
    pub limit: Option<u64>,
}

fn export_rows() -> Vec<ExportRow> {
    let obs = meow_iroh::observability();
    let quota = obs.quota_snapshot();
    obs.meter_snapshot()
        .into_iter()
        .map(|m| {
            let limit = quota
                .per_credential
                .get(&m.credential)
                .copied()
                .or(quota.default_limit);
            let used = m.bytes_out.saturating_add(m.bytes_in);
            ExportRow {
                credential: m.credential,
                bytes_out: m.bytes_out,
                bytes_in: m.bytes_in,
                requests: m.requests,
                used,
                limit,
            }
        })
        .collect()
}

pub async fn export_meters(Query(query): Query<ExportQuery>) -> Response {
    let rows = export_rows();
    if query.format.as_deref() == Some("csv") {
        let mut csv = String::from("credential,bytes_out,bytes_in,requests,used,limit\n");
        for r in rows {
            // Credentials are sanitized usernames (no commas/newlines by the
            // targeting parser); quote defensively anyway.
            let cred = r.credential.replace('"', "\"\"");
            let limit = r.limit.map_or_else(String::new, |v| v.to_string());
            let _ = writeln!(
                csv,
                "\"{cred}\",{},{},{},{},{}",
                r.bytes_out, r.bytes_in, r.requests, r.used, limit
            );
        }
        (
            StatusCode::OK,
            [("content-type", "text/csv; charset=utf-8")],
            csv,
        )
            .into_response()
    } else {
        Json(rows).into_response()
    }
}

/// `GET /api/iroh/egress` — self-observed public IP per edge, with drift and
/// duplicate-exit metadata.
#[derive(Debug, Serialize)]
pub struct EgressState {
    pub endpoint_id: String,
    pub ip: String,
    pub observed_at_ms: u64,
    pub changed_at_ms: u64,
    pub changes: u64,
    pub duplicate_of: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct EgressResponse {
    pub enabled: bool,
    pub egress: Vec<EgressState>,
}

pub async fn get_egress(State(_state): State<Arc<AppState>>) -> Json<EgressResponse> {
    let egress = meow_iroh::observability()
        .egress_snapshot()
        .into_iter()
        .map(|(id, obs)| EgressState {
            endpoint_id: id.to_string(),
            ip: obs.ip,
            observed_at_ms: obs.observed_at_ms,
            changed_at_ms: obs.changed_at_ms,
            changes: obs.changes,
            duplicate_of: obs
                .duplicate_of
                .into_iter()
                .map(|id| id.to_string())
                .collect(),
        })
        .collect();
    Json(EgressResponse {
        enabled: true,
        egress,
    })
}

/// `GET /api/iroh/alerts` — recent operational alerts, oldest first.
fn alert_kind_json(kind: &meow_iroh::AlertKind) -> serde_json::Value {
    use meow_iroh::AlertKind::*;
    match kind {
        EdgeOffline { edge } => {
            serde_json::json!({"kind": "edge_offline", "edge": edge.to_string()})
        }
        ExitDrift { edge, from, to } => serde_json::json!({
            "kind": "exit_drift", "edge": edge.to_string(), "from": from, "to": to
        }),
        DuplicateExit { edges, ip } => serde_json::json!({
            "kind": "duplicate_exit",
            "edges": edges.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "ip": ip
        }),
        BreakerOpen { edge } => {
            serde_json::json!({"kind": "breaker_open", "edge": edge.to_string()})
        }
        HighRelayRatio { edge, ratio } => serde_json::json!({
            "kind": "high_relay_ratio", "edge": edge.to_string(), "ratio": ratio
        }),
        StickyFailClosed { edge, credential } => serde_json::json!({
            "kind": "sticky_fail_closed",
            "edge": edge.to_string(),
            "credential": credential
        }),
        QuotaExceeded {
            credential,
            used,
            limit,
        } => serde_json::json!({
            "kind": "quota_exceeded",
            "credential": credential,
            "used": used,
            "limit": limit
        }),
        AuthBanned { source, ban_secs } => serde_json::json!({
            "kind": "auth_banned",
            "source": source,
            "ban_secs": ban_secs
        }),
        BillingBackpressure { trace_id } => serde_json::json!({
            "kind": "billing_backpressure",
            "trace_id": trace_id
        }),
        BillingUnavailable { trace_id } => serde_json::json!({
            "kind": "billing_unavailable",
            "trace_id": trace_id
        }),
    }
}

#[derive(Debug, Serialize)]
pub struct AlertState {
    /// Process-stable id used to acknowledge this alert.
    pub id: u64,
    pub ts_ms: u64,
    /// OBS-08: request trace that triggered this alert, when available.
    pub trace_id: Option<String>,
    /// Operator acknowledgement flag; in-memory only (resets on restart).
    pub acked: bool,
    pub kind: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct AlertResponse {
    pub enabled: bool,
    pub alerts: Vec<AlertState>,
}

pub async fn get_alerts(State(_state): State<Arc<AppState>>) -> Json<AlertResponse> {
    let alerts = meow_iroh::observability()
        .alert_records()
        .into_iter()
        .map(|record| AlertState {
            id: record.id,
            ts_ms: record.alert.ts_ms,
            trace_id: record.alert.trace_id,
            acked: record.acked,
            kind: alert_kind_json(&record.alert.kind),
        })
        .collect();
    Json(AlertResponse {
        enabled: true,
        alerts,
    })
}

/// `POST /api/iroh/alerts/{id}/ack` — acknowledge one buffered alert.
pub async fn ack_alert(
    State(_state): State<Arc<AppState>>,
    Path(id): Path<u64>,
) -> (StatusCode, Json<MutationResult>) {
    if meow_iroh::observability().ack_alert(id) {
        mutation(true, format!("alert {id} acknowledged"))
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(MutationResult {
                ok: false,
                message: format!("alert {id} not found or no longer buffered"),
            }),
        )
    }
}

/// OBS-07: `GET /api/iroh/metrics/prometheus` — Prometheus text exposition of
/// the data-plane diagnostic surface. Credentials are hashed and edge ids
/// shortened; no token, username, or full endpoint id is exposed.
pub async fn get_prometheus_metrics(State(_state): State<Arc<AppState>>) -> Response {
    let body = meow_iroh::observability().prometheus_text();
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
        .into_response()
}

// ─── ROUTE-01: write / invalidation endpoints ───────────────────────────────
//
// These mutate gateway admission and live sticky bindings. They are ordinary
// controller routes, so the Bearer secret / CORS policy applies exactly as for
// the read-only views. Admission add/revoke is persisted to the runtime
// admission state file when one is attached (it never rewrites the YAML
// config); kick and sticky invalidation are process-only.

#[derive(Debug, Deserialize)]
pub struct AllowEdgeRequest {
    /// Stable endpoint id to admit.
    pub endpoint_id: String,
    /// Optional label for diagnostics; defaults to `api:<id-prefix>`.
    pub label: Option<String>,
    /// Optional per-edge token (SEC-01). The gateway stores only its digest.
    pub token: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct MutationResult {
    pub ok: bool,
    pub message: String,
}

fn mutation(ok: bool, message: impl Into<String>) -> (StatusCode, Json<MutationResult>) {
    let code = if ok {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (
        code,
        Json(MutationResult {
            ok,
            message: message.into(),
        }),
    )
}

/// `POST /api/iroh/edges/allow` — admit an edge id at runtime.
pub async fn allow_edge(
    State(_state): State<Arc<AppState>>,
    Json(req): Json<AllowEdgeRequest>,
) -> (StatusCode, Json<MutationResult>) {
    let Some(gateway) = meow_iroh::gateway_global() else {
        return mutation(false, "iroh gateway is not configured");
    };
    let id = match meow_iroh::parse_endpoint_id(&req.endpoint_id) {
        Ok(id) => id,
        Err(e) => return mutation(false, format!("invalid endpoint-id: {e}")),
    };
    let label = req
        .label
        .unwrap_or_else(|| format!("api:{}", id.fmt_short()));
    let token_hash = req.token.as_deref().map(meow_iroh::hash_token);
    match gateway.admit_edge_persisted(id, Arc::from(label.as_str()), token_hash) {
        Ok(true) => mutation(true, format!("edge {id} admitted")),
        Ok(false) => mutation(false, "edge id already registered under a different label"),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(MutationResult {
                ok: false,
                message: format!("edge not admitted: persist admission state failed: {e}"),
            }),
        ),
    }
}

/// `POST /api/iroh/edges/{id}/kick` — close a live edge connection without
/// revoking admission (it may reconnect).
pub async fn kick_edge(
    State(_state): State<Arc<AppState>>,
    Path(id_text): Path<String>,
) -> (StatusCode, Json<MutationResult>) {
    let Some(gateway) = meow_iroh::gateway_global() else {
        return mutation(false, "iroh gateway is not configured");
    };
    let id = match meow_iroh::parse_endpoint_id(&id_text) {
        Ok(id) => id,
        Err(e) => return mutation(false, format!("invalid endpoint-id: {e}")),
    };
    if gateway.kick_edge(&id) {
        mutation(true, format!("edge {id} kicked"))
    } else {
        mutation(false, "edge was not connected")
    }
}

/// `DELETE /api/iroh/edges/{id}` — revoke an edge's admission and close its
/// live connection.
pub async fn revoke_edge(
    State(_state): State<Arc<AppState>>,
    Path(id_text): Path<String>,
) -> (StatusCode, Json<MutationResult>) {
    let Some(gateway) = meow_iroh::gateway_global() else {
        return mutation(false, "iroh gateway is not configured");
    };
    let id = match meow_iroh::parse_endpoint_id(&id_text) {
        Ok(id) => id,
        Err(e) => return mutation(false, format!("invalid endpoint-id: {e}")),
    };
    let removed = gateway.revoke_edge(&id);
    mutation(
        true,
        format!("edge {id} revoked (was_registered={removed})"),
    )
}

/// `DELETE /api/iroh/sticky/{group}/{credential}/{session}` — invalidate one
/// sticky binding so the next dial re-picks an edge.
pub async fn invalidate_sticky(
    State(state): State<Arc<AppState>>,
    Path((group, credential, session)): Path<(String, String, String)>,
) -> (StatusCode, Json<MutationResult>) {
    let route = state.tunnel.route_snapshot();
    let found = route.proxies.iter().find_map(|(name, proxy)| {
        if name.as_str() != group {
            return None;
        }
        proxy
            .as_any()?
            .downcast_ref::<meow_iroh::ResidentialPoolGroup>()
    });
    let Some(pool) = found else {
        return mutation(false, format!("residential-pool '{group}' not found"));
    };
    if pool.invalidate_sticky(&credential, &session) {
        mutation(true, format!("binding {credential}/{session} invalidated"))
    } else {
        mutation(false, "binding not found")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashMap;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use axum::body::Body;
    use axum::extract::Request;
    use axum::http::StatusCode;
    use dashmap::DashMap;
    use http_body_util::BodyExt;
    use meow_common::{DnsMode, TrafficFlow};
    use parking_lot::RwLock;
    use smol_str::SmolStr;
    use tokio::sync::broadcast;
    use tower::ServiceExt as _;

    use meow_iroh::{Alert, AlertKind, AuditEvent, DialOutcome, PoolConfig, ResidentialPoolGroup};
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

        let raw = meow_config::parse_raw_yaml("mode: rule\nrules:\n  - MATCH,DIRECT\n").unwrap();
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

    async fn send_delete(state: &Arc<AppState>, uri: &str) -> (StatusCode, serde_json::Value) {
        let response = create_router(Arc::clone(state))
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    async fn send_post_json(
        state: &Arc<AppState>,
        uri: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let response = create_router(Arc::clone(state))
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[tokio::test]
    async fn geo_check_refuses_a_gateway_without_admin_auth() {
        let state = state_with_pool();
        let (status, _) = send_post_json(
            &state,
            "/api/iroh/geo/check",
            serde_json::json!({"country":"SG","target":"127.0.0.1:9999",
            "user":"cred_fixture","password":"fixture"}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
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
        assert!(body
            .get("relay_urls")
            .and_then(serde_json::Value::as_array)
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
        assert_eq!(groups[0]["sticky_strict"], false);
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

    #[tokio::test]
    async fn observability_endpoints_report_audit_meter_egress_and_alerts() {
        let state = state_with_pool();
        let obs = meow_iroh::observability();
        let marker = "obs-rest-marker";
        obs.record_audit(AuditEvent {
            ts_ms: 1,
            trace_id: "test-1".into(),
            credential: marker.into(),
            session: Some("s1".into()),
            target: "example.com:443".into(),
            edge: None,
            outcome: DialOutcome::Established,
            error: None,
            flow: Arc::new(TrafficFlow::default()),
        });
        obs.meter(marker).requests.fetch_add(1, Ordering::Relaxed);
        obs.meter(marker).bytes_out.fetch_add(12, Ordering::Relaxed);
        obs.meter(marker).bytes_in.fetch_add(34, Ordering::Relaxed);
        let edge = meow_iroh::parse_endpoint_id(
            "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
        )
        .unwrap();
        obs.observe_egress(edge, "203.0.113.7");
        obs.emit(Alert::new(AlertKind::EdgeOffline { edge }).with_trace("obs08-trace-1"));

        let audit = get_json(&state, "/api/iroh/audit").await;
        assert_eq!(audit["enabled"], true);
        assert!(audit["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["credential"] == marker
                && e["outcome"] == "established"
                && e["trace_id"] == "test-1"
                && e["bytes_out"] == 0
                && e["bytes_in"] == 0));

        let meters = get_json(&state, "/api/iroh/meters").await;
        assert_eq!(meters["enabled"], true);
        let meter = meters["meters"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["credential"] == marker)
            .expect("marker meter must be present");
        assert_eq!(meter["requests"], 1);
        assert_eq!(meter["bytes_out"], 12);
        assert_eq!(meter["bytes_in"], 34);

        // OBS-02: CSV export carries the credential and its byte totals.
        let csv_resp = export_meters(Query(ExportQuery {
            format: Some("csv".into()),
        }))
        .await;
        assert_eq!(csv_resp.status(), StatusCode::OK);
        let csv_body = csv_resp.into_body().collect().await.unwrap().to_bytes();
        let csv = String::from_utf8(csv_body.to_vec()).unwrap();
        assert!(csv.starts_with("credential,bytes_out,bytes_in,requests,used,limit"));
        assert!(csv.contains(&format!("\"{marker}\",12,34,1,46,")));

        // OBS-07: Prometheus text endpoint is scrapeable and redacted.
        let prom_resp = create_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .uri("/api/iroh/metrics/prometheus")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(prom_resp.status(), StatusCode::OK);
        assert_eq!(
            prom_resp.headers()["content-type"],
            "text/plain; version=0.0.4; charset=utf-8"
        );
        let prom_body = prom_resp.into_body().collect().await.unwrap().to_bytes();
        let prom = String::from_utf8(prom_body.to_vec()).unwrap();
        assert!(prom.contains("# TYPE meow_credential_bytes_out counter"));
        assert!(
            !prom.contains(marker),
            "credential must not leak via metrics"
        );

        let egress = get_json(&state, "/api/iroh/egress").await;
        assert_eq!(egress["enabled"], true);
        assert!(egress["egress"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["endpoint_id"] == edge.to_string() && e["ip"] == "203.0.113.7"));

        let alerts = get_json(&state, "/api/iroh/alerts").await;
        assert_eq!(alerts["enabled"], true);
        assert!(alerts["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["kind"]["kind"] == "edge_offline" && a["kind"]["edge"] == edge.to_string()));
        // OBS-08: the alert carries the request trace for audit correlation.
        assert!(alerts["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["trace_id"] == "obs08-trace-1"));
    }

    #[tokio::test]
    async fn invalidate_sticky_endpoint_removes_binding() {
        let state = state_with_pool();
        // The fixture binds acme/s123. Deleting it must succeed and a follow-up
        // GET must show no bindings.
        let (status, body) = send_delete(&state, "/api/iroh/sticky/residential/acme/s123").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);

        let after = get_json(&state, "/api/iroh/sticky").await;
        assert_eq!(
            after["groups"][0]["bindings"].as_array().unwrap().len(),
            0,
            "invalidated binding must be gone"
        );

        // A second delete is a clean no-op (404-style BAD_REQUEST) — no panic.
        let (status2, body2) = send_delete(&state, "/api/iroh/sticky/residential/acme/s123").await;
        assert_eq!(status2, StatusCode::BAD_REQUEST);
        assert_eq!(body2["ok"], false);
    }

    #[tokio::test]
    async fn invalidate_sticky_rejects_unknown_group() {
        let state = state_with_pool();
        let (status, body) = send_delete(&state, "/api/iroh/sticky/no-such-group/acme/s123").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["ok"], false);
    }

    #[tokio::test]
    async fn admission_endpoint_reports_full_list_and_console_mutations_persist() {
        let state = state_with_pool();
        let id = "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0";
        let dir = std::env::temp_dir().join(format!(
            "meow-api-admission-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("admission.json");
        // The process-global gateway is installed once for this test binary;
        // no other test in this module sets it.
        let gateway =
            meow_iroh::IrohGateway::new([0x5a; 32], Some(HashMap::new()), Duration::from_secs(1));
        gateway.attach_admission_store(path.clone()).unwrap();
        assert!(meow_iroh::set_global_gateway(gateway));

        // Initially the admission list is empty (gateway enabled).
        let admission = get_json(&state, "/api/iroh/admission").await;
        assert_eq!(admission["enabled"], true);
        assert_eq!(admission["admission_enabled"], true);
        assert!(admission["entries"].as_array().unwrap().is_empty());

        // Console admit (with a token) shows up even though no edge is online.
        let (status, body) = send_post_json(
            &state,
            "/api/iroh/edges/allow",
            serde_json::json!({ "endpoint_id": id, "label": "console-edge", "token": "secret-token" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        let admission = get_json(&state, "/api/iroh/admission").await;
        let entries = admission["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["endpoint_id"], id);
        assert_eq!(entries[0]["label"], "console-edge");
        assert_eq!(entries[0]["token_required"], true);
        assert_eq!(entries[0]["connected"], false);
        let persisted = std::fs::read_to_string(&path).unwrap();
        assert!(persisted.contains("console-edge"));
        assert!(
            !persisted.contains("secret-token"),
            "cleartext token must not be written to the state file"
        );

        // Revoke removes it from the list and records the revoke.
        let (status, body) = send_delete(&state, &format!("/api/iroh/edges/{id}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        let admission = get_json(&state, "/api/iroh/admission").await;
        assert!(admission["entries"].as_array().unwrap().is_empty());
        let persisted = std::fs::read_to_string(&path).unwrap();
        assert!(persisted.contains(id), "revoked id must be persisted");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn alerts_can_be_acknowledged_by_id() {
        let state = state_with_pool();
        let edge = meow_iroh::parse_endpoint_id(
            "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
        )
        .unwrap();
        let trace = "ack-test-trace";
        meow_iroh::observability()
            .emit(Alert::new(AlertKind::BreakerOpen { edge }).with_trace(trace));

        let alerts = get_json(&state, "/api/iroh/alerts").await;
        let alert = alerts["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["trace_id"] == trace)
            .expect("seeded alert must be listed");
        let id = alert["id"].as_u64().expect("alert id");
        assert_eq!(alert["acked"], false);

        let response = create_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/iroh/alerts/{id}/ack"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["ok"], true);

        let alerts = get_json(&state, "/api/iroh/alerts").await;
        let alert = alerts["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == id)
            .expect("alert stays listed after ack");
        assert_eq!(alert["acked"], true);

        // Unknown / evicted ids answer 404 and do not panic.
        let missing = create_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/iroh/alerts/999999999/ack")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn gateway_ui_is_served_unauthenticated_even_with_secret() {
        let mut state = state_with_pool();
        Arc::get_mut(&mut state).unwrap().secret = Some("hunter2".into());
        for uri in ["/gateway", "/gateway/"] {
            let response = create_router(Arc::clone(&state))
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "GET {uri}");
            assert_eq!(
                response.headers()["content-type"],
                "text/html; charset=utf-8"
            );
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let html = String::from_utf8(body.to_vec()).unwrap();
            assert!(html.contains("<!DOCTYPE html>"));
            assert!(html.contains("data-tab=\"edges\""));
            assert!(html.contains("data-tab=\"audit\""));
            assert!(html.contains("Authorization"));
            assert!(html.contains("/api/iroh/edges"));
        }

        // The shell is public, but the diagnostics API it calls stays gated.
        let api = create_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .uri("/api/iroh/edges")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(api.status(), StatusCode::UNAUTHORIZED);
    }
}
