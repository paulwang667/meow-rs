//! CP-01 / CP-02 / CP-03 / CP-04 / SEC-03 / SEC-04 / OBS-05 HTTP surface (spec §10).
//!
//! Routes are mounted under `/api/v1`. Every request passes through a Bearer
//! auth middleware that resolves a [`Principal`]; handlers then enforce the
//! minimum role explicitly. All mutating handlers append an audit entry.
//! Reads require `viewer`, mutations `operator`, administrative actions
//! (remove instance, query audit) `admin`.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};

use crate::agent::AgentHub;
use crate::audit::{redact_json, AuditEntry, AuditLog};
use crate::config::{self, ConfigStore, RenderContext, SaveTemplate};
use crate::observability::{
    render_prometheus, AlertKind, AlertLog, DriftDetector, FleetAggregator, FleetSample, Severity,
};
use crate::operation::{OperationEngine, OperationRequest};
use crate::rbac::{AuthStore, Principal, Role};
use crate::registry::{Heartbeat, Instance, InstanceRegistry, RegisterInstance};
use crate::rollout::{RolloutEngine, RolloutError, RolloutStrategy};
use crate::tls::{SecurityStore, TransportSecurityConfig};

/// Default heartbeat TTL: 30 seconds.
pub const DEFAULT_HEARTBEAT_TTL_MS: u64 = 30_000;

/// Default timeout for a command dispatched over an agent tunnel: 30 seconds.
pub const DEFAULT_AGENT_COMMAND_TIMEOUT_MS: u64 = 30_000;

/// Shared application state behind every handler.
#[derive(Debug, Clone)]
pub struct AppState {
    pub registry: Arc<InstanceRegistry>,
    pub auth: Arc<AuthStore>,
    pub audit: Arc<AuditLog>,
    pub config: Arc<ConfigStore>,
    pub rollout: Arc<RolloutEngine>,
    pub operation: Arc<OperationEngine>,
    /// Agent-mode hub. Build it with `AgentHub::with_fleet(fleet.clone())`
    /// so accepted metrics frames land in the same aggregator as `fleet`.
    pub agent: Arc<AgentHub>,
    /// SEC-04 transport-encryption configuration store.
    pub security: Arc<SecurityStore>,
    /// OBS-05 alert stream.
    pub alerts: Arc<AlertLog>,
    /// OBS-05 config-drift detector.
    pub drift: Arc<DriftDetector>,
    /// OBS-05 fleet metrics aggregator.
    pub fleet: Arc<FleetAggregator>,
    /// Heartbeat freshness window in milliseconds.
    pub heartbeat_ttl_ms: u64,
    /// Default timeout for a command dispatched to an agent.
    pub agent_command_timeout_ms: u64,
}

/// Error type that maps to an HTTP status + JSON body.
#[derive(Debug)]
struct ApiError(StatusCode, &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({"error": self.1}))).into_response()
    }
}

pub(crate) fn now_ms() -> u64 {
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

// ─── CP-02: config center handlers ────────────────────────────────────────

/// `GET /api/v1/templates` — list templates (viewer+).
async fn list_templates(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Viewer)?;
    Ok(Json(
        serde_json::json!({"templates": state.config.list_templates()}),
    ))
}

/// `POST /api/v1/templates` — save a template (operator+).
async fn save_template(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Json(input): Json<SaveTemplate>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require(&actor, Role::Operator)?;
    let id = input.id.clone().unwrap_or_else(|| input.name.clone());
    let template = state.config.save_template(input);
    audit_ok(
        &state,
        &actor.id,
        "config.template.save",
        &id,
        Some(serde_json::to_value(&template).unwrap_or(serde_json::Value::Null)),
    );
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(template).unwrap()),
    ))
}

/// `POST /api/v1/templates/{id}/render` — render a template for one instance.
/// Body: `{"instance_id": "...", "attributes": {"listen_port": "7890"}}`.
/// Stores the rendered YAML as an immutable content-hash version and returns
/// it together with a diff against the template's latest version (viewer+).
async fn render_template(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Viewer)?;
    let template = state
        .config
        .get_template(&id)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "template not found"))?;
    let instance_id = body
        .get("instance_id")
        .and_then(|v| v.as_str())
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "instance_id required"))?;
    let instance = state
        .registry
        .get(instance_id)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "instance not found"))?;

    let ctx = RenderContext::from_instance(&instance);
    if let Some(extras) = body.get("attributes").and_then(|v| v.as_object()) {
        let pairs: Vec<(String, String)> = extras
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
            .collect();
        ctx.extend(pairs);
    }

    let rendered = config::render(&template.body, &ctx)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, render_error_message(&e)))?;
    let latest = state.config.latest_version(&id);
    let version = state
        .config
        .put_version(&id, &rendered, &actor.id, now_ms());
    let diff = latest
        .as_ref()
        .map(|old| config::diff(&old.rendered_yaml, &rendered));

    Ok(Json(serde_json::json!({
        "version": version,
        "diff": diff,
    })))
}

/// `GET /api/v1/templates/{id}/versions` — version history (viewer+).
async fn template_versions(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Viewer)?;
    let versions = state.config.versions_for(&id);
    Ok(Json(
        serde_json::json!({"versions": versions, "count": versions.len()}),
    ))
}

/// Map a render error to a static HTTP message (ApiError needs &'static str).
fn render_error_message(e: &config::RenderError) -> &'static str {
    match e {
        config::RenderError::UnresolvedVariables(_) => "unresolved template variables",
        config::RenderError::MalformedPlaceholder => "malformed template placeholder",
        config::RenderError::SecretInConfig => "rendered config contains a secret",
        config::RenderError::TemplateNotFound(_) => "template not found",
    }
}

/// `POST /api/v1/rollouts` — start a rollout (operator+).
/// Body: `{"template_id":"...", "version_hash":"...(optional)", "group":"ap-east",
/// "strategy":"canary"|"full"}`.
async fn start_rollout(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Operator)?;
    let template_id = body
        .get("template_id")
        .and_then(|v| v.as_str())
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "template_id required"))?;
    let version = match body.get("version_hash").and_then(|v| v.as_str()) {
        Some(hash) => state
            .config
            .get_version(hash)
            .ok_or(ApiError(StatusCode::NOT_FOUND, "version not found"))?,
        None => state
            .config
            .latest_version(template_id)
            .ok_or(ApiError(StatusCode::NOT_FOUND, "no version for template"))?,
    };
    let group = body
        .get("group")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    let strategy = match body.get("strategy").and_then(|v| v.as_str()) {
        Some("canary") => RolloutStrategy::Canary,
        Some("full") | None => RolloutStrategy::Full,
        Some(_) => return Err(ApiError(StatusCode::BAD_REQUEST, "invalid strategy")),
    };

    // Eligible = online instances, optionally filtered by region/role tag.
    let targets: Vec<String> = state
        .registry
        .eligible(false)
        .into_iter()
        .filter(|i| {
            group.is_empty()
                || i.tags.region.as_deref() == Some(group.as_str())
                || i.tags.role.as_deref() == Some(group.as_str())
        })
        .map(|i| i.id)
        .collect();

    // The actuator may perform blocking HTTP I/O (HttpActuator). Run the
    // synchronous rollout on a blocking worker so a slow instance cannot
    // stall a tokio worker. RecordingActuator tests are unaffected — they
    // simply resolve on the pool as well.
    let engine = Arc::clone(&state.rollout);
    let version_for_rollout = version.clone();
    let group_for_rollout = group.clone();
    let started_at = now_ms();
    let result = tokio::task::spawn_blocking(move || {
        engine.start(
            &version_for_rollout,
            &group_for_rollout,
            strategy,
            targets,
            started_at,
        )
    })
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "rollout task failed"))?;
    match result {
        Ok(rollout) => {
            // OBS-05: a canary failure raises an alert. The rollout result is
            // still returned to the caller (failure is not an HTTP error).
            if rollout.status == crate::rollout::RolloutStatus::Failed {
                if let Some(canary) = rollout.canary_instance.as_deref() {
                    state.alerts.emit(
                        now_ms(),
                        Severity::Critical,
                        AlertKind::CanaryFailure {
                            rollout_id: rollout.id.clone(),
                            instance_id: canary.to_owned(),
                            reason: rollout.reason.clone().unwrap_or_default(),
                        },
                    );
                }
            }
            // OBS-05: register the expected config hash for each successfully
            // applied instance so drift detection has a baseline. Only
            // instances with an ok result and a known target hash are tracked.
            for r in &rollout.results {
                if r.ok {
                    state.drift.expect(&r.instance_id, version.hash.clone());
                }
            }
            audit_ok(
                &state,
                &actor.id,
                "config.rollout.start",
                &rollout.id,
                Some(serde_json::json!({
                    "version": version.hash,
                    "group": group,
                    "strategy": format!("{strategy:?}"),
                    "status": format!("{:?}", rollout.status),
                })),
            );
            Ok(Json(serde_json::to_value(rollout).unwrap()))
        }
        Err(e) => {
            let msg = match e {
                RolloutError::OutsideMaintenanceWindow => "outside maintenance window",
                RolloutError::NoTargets => "no eligible targets",
                RolloutError::VersionNotFound(_) => "version not found",
            };
            audit_err(&state, &actor.id, "config.rollout.start", template_id, msg);
            Err(ApiError(StatusCode::CONFLICT, rollout_error_message(&e)))
        }
    }
}

fn rollout_error_message(e: &RolloutError) -> &'static str {
    match e {
        RolloutError::OutsideMaintenanceWindow => "outside maintenance window",
        RolloutError::NoTargets => "no eligible targets",
        RolloutError::VersionNotFound(_) => "version not found",
    }
}

/// `GET /api/v1/rollouts` — list rollouts (viewer+).
async fn list_rollouts(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Viewer)?;
    let rollouts = state.rollout.list();
    Ok(Json(
        serde_json::json!({"rollouts": rollouts, "count": rollouts.len()}),
    ))
}

/// `GET /api/v1/rollouts/{id}` — progress + results (viewer+).
async fn get_rollout(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Viewer)?;
    state
        .rollout
        .get(&id)
        .map(|r| Json(serde_json::to_value(r).unwrap()))
        .ok_or(ApiError(StatusCode::NOT_FOUND, "rollout not found"))
}

/// `POST /api/v1/rollouts/{id}/rollback` — one-click rollback (operator+).
async fn rollback_rollout(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Operator)?;
    let engine = Arc::clone(&state.rollout);
    let rollback_id = id.clone();
    let result = tokio::task::spawn_blocking(move || engine.rollback(&rollback_id, now_ms()))
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "rollback task failed"))?;
    match result {
        Ok(rollout) => {
            audit_ok(&state, &actor.id, "config.rollout.rollback", &id, None);
            Ok(Json(serde_json::to_value(rollout).unwrap()))
        }
        Err(e) => {
            audit_err(
                &state,
                &actor.id,
                "config.rollout.rollback",
                &id,
                "not_found",
            );
            Err(ApiError(StatusCode::NOT_FOUND, rollout_error_message(&e)))
        }
    }
}

// ─── CP-03: bulk operation handlers ───────────────────────────────────────

/// `POST /api/v1/operations` — start a bulk operation (operator+).
/// Body: an [`OperationRequest`]. Fans out over eligible online instances,
/// optionally filtered by group. The payload is redacted before auditing
/// (subscription URLs / secrets must never reach the audit log).
async fn start_operation(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Json(req): Json<OperationRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Operator)?;
    let action = req.action;
    let group = req.group.clone();
    let targets: Vec<String> = state
        .registry
        .eligible(false)
        .into_iter()
        .filter(|i| {
            group.is_empty()
                || i.tags.region.as_deref() == Some(group.as_str())
                || i.tags.role.as_deref() == Some(group.as_str())
        })
        .map(|i| i.id)
        .collect();

    let operation = state.operation.execute(req, targets, now_ms()).await;
    let op_id = operation.id.clone();
    audit_ok(
        &state,
        &actor.id,
        "operation.start",
        &op_id,
        Some(redact_json(&serde_json::json!({
            "action": action.as_str(),
            "group": group,
            "results": operation.results,
        }))),
    );
    Ok(Json(serde_json::to_value(operation).unwrap()))
}

/// `GET /api/v1/operations/{id}` — operation progress + results (viewer+).
async fn get_operation(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Viewer)?;
    state
        .operation
        .get(&id)
        .map(|o| Json(serde_json::to_value(o).unwrap()))
        .ok_or(ApiError(StatusCode::NOT_FOUND, "operation not found"))
}

/// `GET /api/v1/operations` — list operations (viewer+).
async fn list_operations(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Viewer)?;
    let operations = state.operation.list();
    Ok(Json(
        serde_json::json!({"operations": operations, "count": operations.len()}),
    ))
}

// ─── CP-04: agent mode handlers ───────────────────────────────────────────

/// `GET /api/v1/agents` — live agent sessions (viewer+).
async fn list_agents(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Viewer)?;
    let mut ids: Vec<String> = state
        .registry
        .list()
        .into_iter()
        .filter(|i| i.transport == crate::registry::Transport::Agent)
        .map(|i| i.id)
        .collect();
    ids.retain(|id| state.agent.is_connected(id));
    Ok(Json(serde_json::json!({"agents": ids, "count": ids.len()})))
}

/// `POST /api/v1/agents/{id}/command` — dispatch a command over the live
/// agent tunnel (operator+). Body: `{"method":"...","path":"...","body":{}}`.
/// The controller secret never reaches the control plane — it is added by the
/// agent locally when it forwards to localhost.
async fn dispatch_agent_command(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Operator)?;
    let method = body
        .get("method")
        .and_then(|v| v.as_str())
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "method required"))?;
    let path = body
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "path required"))?;
    let payload = body.get("body").cloned();

    let timeout = Duration::from_millis(state.agent_command_timeout_ms);
    let result = state
        .agent
        .dispatch(&id, method, path, payload, timeout)
        .await;
    match result {
        Ok(resp) => {
            let status_code = if (200..300).contains(&resp.status) {
                "ok"
            } else {
                "error"
            };
            audit_ok(
                &state,
                &actor.id,
                "agent.command",
                &id,
                Some(redact_json(&serde_json::json!({
                    "method": method,
                    "path": path,
                    "status": resp.status,
                    "outcome": status_code,
                }))),
            );
            Ok(Json(serde_json::to_value(resp).unwrap()))
        }
        Err(e) => {
            let msg = match e {
                crate::agent::AgentError::NotConnected(_) => "agent_not_connected",
                crate::agent::AgentError::Timeout => "agent_command_timeout",
                crate::agent::AgentError::LinkClosed => "agent_link_closed",
                crate::agent::AgentError::ExpectedHello => "agent_protocol_error",
            };
            audit_err(&state, &actor.id, "agent.command", &id, msg);
            let code = if matches!(e, crate::agent::AgentError::NotConnected(_)) {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_GATEWAY
            };
            Err(ApiError(
                code,
                match e {
                    crate::agent::AgentError::NotConnected(_) => "agent not connected",
                    crate::agent::AgentError::Timeout => "agent command timed out",
                    crate::agent::AgentError::LinkClosed => "agent link closed",
                    crate::agent::AgentError::ExpectedHello => "agent protocol error",
                },
            ))
        }
    }
}

/// `GET /api/v1/agents/{id}/heartbeat` — latest agent heartbeat (viewer+).
async fn get_agent_heartbeat(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Viewer)?;
    state
        .agent
        .last_heartbeat(&id)
        .map(|h| Json(serde_json::to_value(h).unwrap()))
        .ok_or(ApiError(StatusCode::NOT_FOUND, "no heartbeat for agent"))
}

/// `GET /api/v1/agents/{id}/metrics` — batched metrics samples (viewer+).
async fn get_agent_metrics(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Viewer)?;
    let samples = state.agent.metrics(&id);
    Ok(Json(serde_json::json!({
        "metrics": samples,
        "count": samples.len(),
    })))
}

// ─── SEC-04 transport encryption ───────────────────────────────────────────

/// `GET /api/v1/security/transport` — redacted transport-encryption status
/// (viewer+). Key paths and material are never exposed.
async fn get_transport_security(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Viewer)?;
    let status = state.security.status();
    let (_, updated_at_ms, updated_by) = state.security.changelog();
    Ok(Json(serde_json::json!({
        "status": status,
        "updated_at_ms": updated_at_ms,
        "updated_by": updated_by,
    })))
}

/// `PUT /api/v1/security/transport` — replace transport-encryption config
/// (admin). Validation is fail-closed: an incomplete enabled transport is
/// rejected with the full list of problems and the stored config is unchanged.
async fn put_transport_security(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Json(config): Json<TransportSecurityConfig>,
) -> Response {
    if let Err(e) = require(&actor, Role::Admin) {
        return e.into_response();
    }
    match state.security.apply(config, &actor.id, now_ms()) {
        Ok(status) => {
            // The status view is already redacted (no key paths/material).
            let diff = serde_json::to_value(&status).unwrap_or(serde_json::Value::Null);
            audit_ok(
                &state,
                &actor.id,
                "security.transport.update",
                "transport",
                Some(diff),
            );
            Json(serde_json::to_value(status).unwrap_or_default()).into_response()
        }
        Err(issues) => {
            audit_err(
                &state,
                &actor.id,
                "security.transport.update",
                "transport",
                "invalid",
            );
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid transport config", "issues": issues })),
            )
                .into_response()
        }
    }
}

// ─── OBS-05 alerting, drift and fleet aggregation ──────────────────────────

/// `GET /api/v1/alerts` — alert stream snapshot (viewer+).
async fn list_alerts(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Viewer)?;
    let alerts = state.alerts.snapshot();
    Ok(Json(serde_json::json!({
        "alerts": alerts,
        "count": alerts.len(),
    })))
}

/// `GET /api/v1/metrics/fleet` — aggregated fleet traffic/health (viewer+).
/// Uses `/statistics` + `/traffic` samples, never the 501 `/metrics` endpoint.
async fn get_fleet_metrics(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Viewer)?;
    Ok(Json(serde_json::json!({
        "totals": state.fleet.totals(),
        "nodes": state.fleet.per_instance(),
        "history_len": state.fleet.history().len(),
    })))
}

/// `GET /api/v1/metrics/prometheus` — Prometheus text exposition of the
/// control-plane fleet surface (viewer+). Scraping this endpoint with
/// Prometheus/VictoriaMetrics provides long-term retention; the in-process
/// history is a bounded ring only.
async fn get_prometheus_metrics(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Response, ApiError> {
    require(&actor, Role::Viewer)?;
    let body = render_prometheus(
        &state.alerts.snapshot(),
        &state.fleet.totals(),
        &state.fleet.per_instance(),
        state.fleet.history().len(),
    );
    Ok((
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response())
}

/// `POST /api/v1/metrics/fleet` — record one batched sample (operator+).
/// Real deployments feed this from the agent metrics path; the endpoint lets
/// the aggregation be validated in-process until real nodes are available.
async fn record_fleet_sample(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
    Json(sample): Json<FleetSample>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Operator)?;
    state.fleet.record(sample);
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// `POST /api/v1/drift/check` — compare expected vs live config hashes
/// (operator+). Report-only: detected drift raises an alert but never
/// re-applies config to an instance.
async fn check_drift(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Operator)?;
    // The real ConfigFetcher performs blocking HTTP per instance; keep it off
    // the tokio worker. RecordingConfigFetcher callers are unaffected.
    let drift = Arc::clone(&state.drift);
    let drifts = tokio::task::spawn_blocking(move || drift.check())
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "drift check failed"))?;
    for d in &drifts {
        state.alerts.emit(
            now_ms(),
            Severity::Warning,
            AlertKind::DriftDetected {
                instance_id: d.instance_id.clone(),
                expected_hash: d.expected_hash.clone(),
                actual_hash: d
                    .actual_hash
                    .clone()
                    .unwrap_or_else(|| "<unreachable>".into()),
            },
        );
    }
    audit_ok(
        &state,
        &actor.id,
        "obs.drift.check",
        "fleet",
        Some(serde_json::json!({ "drift_count": drifts.len() })),
    );
    Ok(Json(serde_json::json!({
        "drifts": drifts,
        "count": drifts.len(),
    })))
}

/// `POST /api/v1/health/sweep` — expire stale heartbeats (operator+). Each
/// instance transitioning to offline raises an alert.
async fn health_sweep(
    State(state): State<AppState>,
    CurrentPrincipal(actor): CurrentPrincipal,
) -> Result<Json<serde_json::Value>, ApiError> {
    require(&actor, Role::Operator)?;
    let transitions = state.registry.sweep(state.heartbeat_ttl_ms, now_ms());
    for t in &transitions {
        state.alerts.emit(
            now_ms(),
            Severity::Warning,
            AlertKind::InstanceOffline {
                instance_id: t.id.clone(),
                previous_state: format!("{:?}", t.previous).to_lowercase(),
            },
        );
    }
    audit_ok(
        &state,
        &actor.id,
        "obs.health.sweep",
        "fleet",
        Some(serde_json::json!({ "offline_count": transitions.len() })),
    );
    Ok(Json(serde_json::json!({
        "offline": transitions,
        "count": transitions.len(),
    })))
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

    let templates = Router::new()
        .route("/", get(list_templates).post(save_template))
        .route("/{id}/render", post(render_template))
        .route("/{id}/versions", get(template_versions));

    let rollouts = Router::new()
        .route("/", get(list_rollouts).post(start_rollout))
        .route("/{id}", get(get_rollout))
        .route("/{id}/rollback", post(rollback_rollout));

    let operations = Router::new()
        .route("/", get(list_operations).post(start_operation))
        .route("/{id}", get(get_operation));

    let agents = Router::new()
        .route("/", get(list_agents))
        .route("/{id}/command", post(dispatch_agent_command))
        .route("/{id}/heartbeat", get(get_agent_heartbeat))
        .route("/{id}/metrics", get(get_agent_metrics));

    let security = Router::new().route(
        "/transport",
        get(get_transport_security).put(put_transport_security),
    );

    Router::new()
        .nest("/api/v1/instances", instances)
        .nest("/api/v1/templates", templates)
        .nest("/api/v1/rollouts", rollouts)
        .nest("/api/v1/operations", operations)
        .nest("/api/v1/agents", agents)
        .nest("/api/v1/security", security)
        .route("/api/v1/alerts", get(list_alerts))
        .route(
            "/api/v1/metrics/fleet",
            get(get_fleet_metrics).post(record_fleet_sample),
        )
        .route("/api/v1/metrics/prometheus", get(get_prometheus_metrics))
        .route("/api/v1/drift/check", post(check_drift))
        .route("/api/v1/health/sweep", post(health_sweep))
        .route("/api/v1/audit", get(get_audit))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .with_state(state)
}
