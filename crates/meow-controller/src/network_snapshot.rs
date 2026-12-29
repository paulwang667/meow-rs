//! Public read-only, region-aggregated network snapshot for the platform site.
//!
//! Mounted outside the authenticated control-plane routers so the static site
//! can refresh its coarse counters without a Bearer token. Only allowlisted
//! aggregate fields leave this process: never endpoint ids, public egress IPs,
//! coordinates, connection timings, or user identity.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{
    extract::State,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use meow_control_plane::actuator::{fetch_kernel_edge_counts, KernelEndpoint};
use serde::Serialize;

const CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RegionSnapshot {
    pub code: &'static str,
    pub label: &'static str,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NetworkSnapshot {
    pub updated_at: String,
    pub online_edges: usize,
    pub active_regions: usize,
    pub relay_mode: &'static str,
    pub regions: Vec<RegionSnapshot>,
}

pub struct NetworkSnapshotState {
    endpoints: Vec<KernelEndpoint>,
    cache: Mutex<Option<(Instant, Arc<NetworkSnapshot>)>>,
}

impl NetworkSnapshotState {
    pub fn new(endpoints: Vec<KernelEndpoint>) -> Arc<Self> {
        Arc::new(Self {
            endpoints,
            cache: Mutex::new(None),
        })
    }

    fn cached(&self) -> Option<Arc<NetworkSnapshot>> {
        let guard = self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .as_ref()
            .filter(|(at, _)| at.elapsed() < CACHE_TTL)
            .map(|(_, snapshot)| Arc::clone(snapshot))
    }

    fn set_cache(&self, snapshot: Arc<NetworkSnapshot>) {
        if let Ok(mut guard) = self.cache.lock() {
            *guard = Some((Instant::now(), snapshot));
        }
    }
}

fn utc_second_precision() -> String {
    let full = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
    match full.split_once('.') {
        Some((head, _)) => format!("{head}Z"),
        None => full,
    }
}

fn default_regions() -> Vec<RegionSnapshot> {
    vec![
        RegionSnapshot {
            code: "APAC",
            label: "亚太",
            count: 0,
        },
        RegionSnapshot {
            code: "EU",
            label: "欧洲",
            count: 0,
        },
        RegionSnapshot {
            code: "NA",
            label: "北美",
            count: 0,
        },
    ]
}

fn ok_response(snapshot: Arc<NetworkSnapshot>) -> Response {
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "public, max-age=60")],
        Json(snapshot),
    )
        .into_response()
}

/// `GET /api/v1/network/snapshot` — public, unauthenticated, coarse counters.
async fn get_snapshot(State(state): State<Arc<NetworkSnapshotState>>) -> Response {
    if let Some(snapshot) = state.cached() {
        return ok_response(snapshot);
    }
    let endpoints = state.endpoints.clone();
    let fetched = tokio::task::spawn_blocking(move || {
        let mut online_edges = 0usize;
        let mut self_hosted_relay = false;
        let mut ok_count = 0usize;
        for ep in &endpoints {
            match fetch_kernel_edge_counts(ep) {
                Ok(counts) => {
                    online_edges = online_edges.saturating_add(counts.online_edges);
                    self_hosted_relay |= counts.self_hosted_relay;
                    ok_count += 1;
                }
                Err(err) => tracing::warn!(error = %err, "network snapshot kernel fetch failed"),
            }
        }
        if ok_count == 0 && !endpoints.is_empty() {
            None
        } else {
            Some((online_edges, self_hosted_relay))
        }
    })
    .await;

    match fetched {
        Ok(Some((online_edges, self_hosted_relay))) => {
            let snapshot = Arc::new(NetworkSnapshot {
                updated_at: utc_second_precision(),
                online_edges,
                // Region tags are opt-in on the client and not yet reported;
                // never infer a residential location from the egress IP.
                active_regions: 0,
                relay_mode: if self_hosted_relay {
                    "self-hosted"
                } else {
                    "official-n0"
                },
                regions: default_regions(),
            });
            state.set_cache(Arc::clone(&snapshot));
            ok_response(snapshot)
        }
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({ "message": "network snapshot unavailable" })),
        )
            .into_response(),
    }
}

pub fn network_snapshot_router(state: Arc<NetworkSnapshotState>) -> Router {
    Router::new()
        .route("/api/v1/network/snapshot", get(get_snapshot))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    #[test]
    fn snapshot_exposes_only_allowlisted_coarse_fields() {
        let snapshot = NetworkSnapshot {
            updated_at: utc_second_precision(),
            online_edges: 0,
            active_regions: 0,
            relay_mode: "official-n0",
            regions: default_regions(),
        };
        assert_eq!(
            snapshot.active_regions,
            snapshot.regions.iter().filter(|r| r.count > 0).count()
        );
        assert!(snapshot.updated_at.contains('T'));
        assert!(snapshot.updated_at.ends_with('Z'));
        let json = serde_json::to_value(&snapshot).unwrap();
        let mut keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "active_regions",
                "online_edges",
                "regions",
                "relay_mode",
                "updated_at",
            ]
        );
    }

    #[tokio::test]
    async fn public_snapshot_needs_no_bearer_and_is_fail_closed() {
        let router = network_snapshot_router(NetworkSnapshotState::new(vec![]));
        let resp = router
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/network/snapshot")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=60"
        );
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["online_edges"], serde_json::json!(0));
        assert_eq!(json["active_regions"], serde_json::json!(0));
        assert_eq!(json["relay_mode"], serde_json::json!("official-n0"));
        assert_eq!(json["regions"].as_array().unwrap().len(), 3);

        let unreachable = router_or_unreachable();
        let resp = unreachable
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/network/snapshot")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    fn router_or_unreachable() -> Router {
        network_snapshot_router(NetworkSnapshotState::new(vec![
            KernelEndpoint::new("http://127.0.0.1:1", "").with_timeout_ms(200),
        ]))
    }
}
