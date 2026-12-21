//! CP-01 / SEC-03 HTTP surface (spec §10).
//!
//! Routes are mounted under `/api/v1`. Every request passes through a Bearer
//! auth middleware that resolves a [`Principal`]; handlers then enforce the
//! minimum role explicitly. All mutating handlers append an audit entry.
//! Reads require `viewer`, mutations `operator`, administrative actions
//! (remove instance, query audit) `admin`.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};

use crate::audit::{redact_json, AuditEntry, AuditLog};
use crate::rbac::{AuthStore, Principal, Role};
use crate::registry::{Heartbeat, Instance, InstanceRegistry, RegisterInstance};

/// Default heartbeat TTL: 30 seconds.
pub const DEFAULT_HEARTBEAT_TTL_MS: u64 = 30_000;

/// Shared application state behind every handler.
#[derive(Debug, Clone)]
pub struct AppState {
    pub registry: Arc<InstanceRegistry>,
    pub auth: Arc<AuthStore>,
    pub audit: Arc<AuditLog>,
    /// Heartbeat freshness window in milliseconds.
    pub heartbeat_ttl_ms: u64,
}

/// Error type that maps to an HTTP status + JSON body.
#[derive(Debug)]
struct ApiError(StatusCode, &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({"error": self.1}))).into_response()
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Bearer auth middleware: resolve `Authorization: Bearer <token>` to a
/// [`Principal`] and inject it into request extensions.
async fn auth_middleware(
    State(state): State<AppState>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);
    match token.and_then(|t| state.auth.authenticate(t)) {
        Some(p) => {
            req.extensions_mut().insert(p);
            next.run(req).await
        }
        None => ApiError(StatusCode::UNAUTHORIZED, "unauthorized").into_response(),
    }
}

/// Extractor: current authenticated principal (injected by the middleware).
struct CurrentPrincipal(Principal);

impl<S> axum::extract::FromRequestParts<S> for CurrentPrincipal
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Principal>()
            .cloned()
            .map(CurrentPrincipal)
            .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))
    }
}

/// Enforce a minimum role for an already-authenticated principal.
fn require(actor: &Principal, required: Role) -> Result<(), ApiError> {
    if actor.role.satisfies(required) {
        Ok(())
    } else {
        Err(ApiError(StatusCode::FORBIDDEN, "forbidden"))
    }
}

fn audit_ok(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    diff: Option<serde_json::Value>,
) {
    state.audit.append(AuditEntry {
        ts_ms: now_ms(),
        actor: actor.into(),
        action: action.into(),
        target: target.into(),
        diff: diff.map(|v| redact_json(&v)),
        result: "ok".into(),
    });
}

fn audit_err(state: &AppState, actor: &str, action: &str, target: &str, error: &str) {
    state.audit.append(AuditEntry {
        ts_ms: now_ms(),
        actor: actor.into(),
        action: action.into(),
        target: target.into(),
        diff: None,
        result: error.into(),
    });
}

// ─── Handlers ──────────────────────────────────────────────────────────────

/// `GET /api/v1/instances` — list every instance with health (viewer+).
async fn list_instances(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Viewer)?;
    Ok(Json(
        serde_json::json!({"instances": state.registry.list()}),
    ))
}

/// `GET /api/v1/instances/eligible` — instances eligible for bulk ops (viewer+).
async fn eligible_instances(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Viewer)?;
    Ok(Json(
        serde_json::json!({"instances": state.registry.eligible(false)}),
    ))
}

/// `GET /api/v1/instances/{id}/status` — live status snapshot (viewer+).
async fn instance_status(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(id): Path<String>,
) -> Result<Json<Instance>, ApiError> {
    require(&actor, Role::Viewer)?;
    state
        .registry
        .get(&id)
        .map(Json)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "instance not found"))
}

/// `POST /api/v1/instances` — register (operator+).
async fn register_instance(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Json(raw): Json<serde_json::Value>,
) -> Result<(StatusCode, Json<Instance>), ApiError> {
    require(&actor, Role::Operator)?;
    // Parse the typed record, but audit the raw payload so any extra fields
    // (e.g. a bootstrap `secret`) are captured and then redacted.
    let input: RegisterInstance = serde_json::from_value(raw.clone())
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid instance"))?;
    let id = input.id.clone();
    let instance = state.registry.register(input, now_ms());
    audit_ok(&state, &actor.id, "instance.register", &id, Some(raw));
    Ok((StatusCode::CREATED, Json(instance)))
}

/// `POST /api/v1/instances/{id}/heartbeat` — agent/direct heartbeat (operator+).
async fn heartbeat(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(id): Path<String>,
    Json(hb): Json<Heartbeat>,
) -> Result<Json<Instance>, ApiError> {
    require(&actor, Role::Operator)?;
    match state.registry.heartbeat(&id, hb, now_ms()) {
        Some(i) => {
            audit_ok(&state, &actor.id, "instance.heartbeat", &id, None);
            Ok(Json(i))
        }
        None => {
            audit_err(&state, &actor.id, "instance.heartbeat", &id, "not_found");
            Err(ApiError(StatusCode::NOT_FOUND, "instance not found"))
        }
    }
}

/// `POST /api/v1/instances/{id}/degraded` — mark degraded after a failed probe (operator+).
async fn mark_degraded(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<Instance>, ApiError> {
    require(&actor, Role::Operator)?;
    let reason = body
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("health probe failed");
    match state
        .registry
        .mark_degraded(&id, reason, now_ms(), state.heartbeat_ttl_ms)
    {
        Some(i) => {
            audit_ok(&state, &actor.id, "instance.degraded", &id, Some(body));
            Ok(Json(i))
        }
        None => {
            audit_err(
                &state,
                &actor.id,
                "instance.degraded",
                &id,
                "stale_or_not_found",
            );
            Err(ApiError(
                StatusCode::NOT_FOUND,
                "instance not found or heartbeat stale",
            ))
        }
    }
}

/// `DELETE /api/v1/instances/{id}` — remove (admin only).
async fn remove_instance(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Admin)?;
    match state.registry.remove(&id) {
        Some(_) => {
            audit_ok(&state, &actor.id, "instance.remove", &id, None);
            Ok(Json(serde_json::json!({"removed": true})))
        }
        None => {
            audit_err(&state, &actor.id, "instance.remove", &id, "not_found");
            Err(ApiError(StatusCode::NOT_FOUND, "instance not found"))
        }
    }
}

/// `GET /api/v1/audit` — query audit log (admin only).
async fn get_audit(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Admin)?;
    let events = state.audit.snapshot();
    Ok(Json(
        serde_json::json!({"events": events, "count": events.len()}),
    ))
}

/// Build the control-plane router.
pub fn build_router(state: AppState) -> Router {
    let instances = Router::new()
        .route("/", get(list_instances).post(register_instance))
        .route("/eligible", get(eligible_instances))
        .route("/{id}/status", get(instance_status))
        .route("/{id}/heartbeat", post(heartbeat))
        .route("/{id}/degraded", post(mark_degraded))
        .route("/{id}", delete(remove_instance));

    Router::new()
        .nest("/api/v1/instances", instances)
        .route("/api/v1/audit", get(get_audit))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .with_state(state)
}
