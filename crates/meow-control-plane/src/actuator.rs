//! CP-02: real config distribution (spec §5.3 / §5.4).
//!
//! [`RolloutEngine`](crate::rollout::RolloutEngine) distributes config through
//! the synchronous [`Actuator`](crate::rollout::Actuator) trait. This module
//! provides the production actuator that talks to each instance's
//! `external-controller`:
//!
//! - `apply` = `PUT /configs` (base64 payload) then `POST /api/config/save`.
//! - `health` = `GET /version` (cheap liveness probe).
//! - `HttpConfigFetcher` (OBS-05) reads the applied config hash via
//!   `GET /configs/hash` for control-plane drift detection.
//! - `HttpCommandExecutor` (OBS-05) is the agent-side executor: it forwards a
//!   command to the local kernel controller over HTTP, adding the Bearer
//!   secret locally. The agent uses it to collect `/statistics` and
//!   `/connections` samples for fleet metrics reporting.
//!
//! Transport details stay behind [`EndpointResolver`]: a resolver maps an
//! instance id to its kernel base URL, controller secret and timeout. The
//! kernel secret is only ever placed on the `Authorization: Bearer` header —
//! it is never included in error messages, audit payloads or logs.
//!
//! `reqwest::blocking` runs its own runtime on a dedicated thread, so calling
//! the synchronous trait from a blocking worker is safe. HTTP handlers must
//! still dispatch the rollout through `spawn_blocking` so a slow instance does
//! not stall a tokio worker (see `server.rs`).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use dashmap::DashMap;
use reqwest::blocking::Client;
use serde_json::Value;

use crate::operation::{OpOutcome, OperationAction, OperationActuator};
use crate::registry::InstanceRegistry;
use crate::rollout::{Actuator, ApplyResult, HealthProbe};

/// Default timeout applied to a single kernel HTTP request.
pub const DEFAULT_KERNEL_TIMEOUT_MS: u64 = 10_000;

/// Where and how to reach one instance's kernel external-controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelEndpoint {
    /// Base URL of the external-controller, e.g. `http://127.0.0.1:9090`.
    /// Trailing slashes are stripped when building request URLs.
    pub base_url: String,
    /// Controller secret, sent as `Authorization: Bearer <secret>`. Empty
    /// means the controller has auth disabled.
    pub secret: String,
    /// Per-request timeout in milliseconds.
    pub timeout_ms: u64,
}

impl KernelEndpoint {
    pub fn new(base_url: impl Into<String>, secret: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            secret: secret.into(),
            timeout_ms: DEFAULT_KERNEL_TIMEOUT_MS,
        }
    }

    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms.max(1);
        self
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url.trim_end_matches('/'))
    }
}

/// Resolves a rollout target id to the kernel endpoint to contact.
///
/// Implement this to integrate with service discovery or to keep secrets in a
/// separate secret manager. Two ready-made implementations are provided:
/// [`StaticEndpoints`] for explicit configuration and [`RegistryEndpoints`]
/// for deriving base URLs from the instance registry.
pub trait EndpointResolver: Send + Sync + fmt::Debug {
    fn resolve(&self, instance_id: &str) -> Option<KernelEndpoint>;
}

/// Explicit instance-id → endpoint map. Useful for tests and small, flat
/// deployments where endpoints and secrets are configured up front.
#[derive(Debug, Default)]
pub struct StaticEndpoints {
    entries: DashMap<String, KernelEndpoint>,
}

impl StaticEndpoints {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, instance_id: impl Into<String>, endpoint: KernelEndpoint) {
        self.entries.insert(instance_id.into(), endpoint);
    }

    pub fn remove(&self, instance_id: &str) -> Option<KernelEndpoint> {
        self.entries.remove(instance_id).map(|(_, v)| v)
    }
}

impl EndpointResolver for StaticEndpoints {
    fn resolve(&self, instance_id: &str) -> Option<KernelEndpoint> {
        self.entries.get(instance_id).map(|e| e.value().clone())
    }
}

/// Resolves base URLs from the instance registry while keeping the controller
/// secret in a separate map. The registry deliberately does not store secrets
/// (spec §3.2); the control plane hoists them for direct mode (spec §3.1).
#[derive(Debug)]
pub struct RegistryEndpoints {
    registry: Arc<InstanceRegistry>,
    secrets: DashMap<String, String>,
    timeout_ms: u64,
}

impl RegistryEndpoints {
    pub fn new(registry: Arc<InstanceRegistry>) -> Self {
        Self {
            registry,
            secrets: DashMap::new(),
            timeout_ms: DEFAULT_KERNEL_TIMEOUT_MS,
        }
    }

    /// Set the controller secret for an instance.
    pub fn set_secret(&self, instance_id: impl Into<String>, secret: impl Into<String>) {
        self.secrets.insert(instance_id.into(), secret.into());
    }

    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms.max(1);
        self
    }
}

impl EndpointResolver for RegistryEndpoints {
    fn resolve(&self, instance_id: &str) -> Option<KernelEndpoint> {
        let instance = self.registry.get(instance_id)?;
        let secret = self
            .secrets
            .get(instance_id)
            .map(|s| s.value().clone())
            .unwrap_or_default();
        Some(KernelEndpoint {
            base_url: instance.endpoint,
            secret,
            timeout_ms: self.timeout_ms,
        })
    }
}

/// The production [`Actuator`]: applies and health-probes configs over the
/// kernel's external-controller REST API.
#[derive(Debug)]
pub struct HttpActuator {
    resolver: Arc<dyn EndpointResolver>,
    client: Client,
}

impl HttpActuator {
    pub fn new(resolver: Arc<dyn EndpointResolver>) -> Self {
        // A blocking client with a modest pool; per-request timeouts come from
        // the resolved endpoint so operators can tune slow instances.
        let client = Client::builder()
            .pool_max_idle_per_host(4)
            .build()
            .unwrap_or_else(|_| Client::new());
        Self { resolver, client }
    }

    /// Apply a rendered config to one instance. Returns a plain status message
    /// with no secret / payload / URL userinfo leaked.
    fn apply_endpoint(
        &self,
        ep: &KernelEndpoint,
        version: &crate::config::ConfigVersion,
    ) -> ApplyResult {
        let timeout = Duration::from_millis(ep.timeout_ms);
        let payload =
            base64::engine::general_purpose::STANDARD.encode(version.rendered_yaml.as_bytes());

        // PUT /configs?force=true — the rendered config was validated by the
        // config center; force skips the kernel's semantic re-check that would
        // otherwise reject configs referencing not-yet-installed providers.
        let put = self
            .client
            .put(ep.url("/configs?force=true"))
            .json(&serde_json::json!({ "payload": payload }))
            .timeout(timeout);
        let put = authorized(put, ep);
        let resp = match put.send() {
            Ok(r) => r,
            Err(e) => {
                return ApplyResult {
                    ok: false,
                    message: format!("put /configs: {}", redact_reqwest_error(&e)),
                }
            }
        };
        if !resp.status().is_success() {
            return ApplyResult {
                ok: false,
                message: format!("put /configs: HTTP {}", resp.status().as_u16()),
            };
        }

        // Persist so a kernel restart does not silently revert the config.
        let save = self
            .client
            .post(ep.url("/api/config/save"))
            .timeout(timeout);
        let save = authorized(save, ep);
        let resp = match save.send() {
            Ok(r) => r,
            Err(e) => {
                return ApplyResult {
                    ok: false,
                    message: format!("post /api/config/save: {}", redact_reqwest_error(&e)),
                }
            }
        };
        if !resp.status().is_success() {
            return ApplyResult {
                ok: false,
                message: format!("post /api/config/save: HTTP {}", resp.status().as_u16()),
            };
        }

        ApplyResult {
            ok: true,
            message: "ok".into(),
        }
    }

    fn health_endpoint(&self, ep: &KernelEndpoint) -> HealthProbe {
        let req = self
            .client
            .get(ep.url("/version"))
            .timeout(Duration::from_millis(ep.timeout_ms));
        let req = authorized(req, ep);
        match req.send() {
            Ok(r) if r.status().is_success() => HealthProbe {
                healthy: true,
                detail: "ok".into(),
            },
            Ok(r) => HealthProbe {
                healthy: false,
                detail: format!("HTTP {}", r.status().as_u16()),
            },
            Err(e) => HealthProbe {
                healthy: false,
                detail: redact_reqwest_error(&e),
            },
        }
    }
}

impl Actuator for HttpActuator {
    fn apply(&self, instance_id: &str, version: &crate::config::ConfigVersion) -> ApplyResult {
        match self.resolver.resolve(instance_id) {
            Some(ep) => self.apply_endpoint(&ep, version),
            None => ApplyResult {
                ok: false,
                message: "no endpoint for instance".into(),
            },
        }
    }

    fn health(&self, instance_id: &str) -> HealthProbe {
        match self.resolver.resolve(instance_id) {
            Some(ep) => self.health_endpoint(&ep),
            None => HealthProbe {
                healthy: false,
                detail: "no endpoint for instance".into(),
            },
        }
    }
}

/// The concrete HTTP request an [`OperationAction`] maps to on the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OperationCall {
    method: reqwest::Method,
    /// Path (with `{name}` already substituted) and optional query.
    path: String,
    body: Option<Value>,
}

/// Build a kernel request from an action and its payload. Returns a plain
/// validation message when a required payload field is missing; the field is
/// never echoed verbatim if it could carry userinfo.
fn build_operation_call(action: OperationAction, payload: &Value) -> Result<OperationCall, String> {
    let field = |key: &str| -> Result<String, String> {
        payload
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| format!("payload.{key} required"))
    };

    let call = match action {
        OperationAction::ModeSwitch => OperationCall {
            method: reqwest::Method::PATCH,
            path: "/configs".into(),
            body: Some(serde_json::json!({ "mode": field("mode")? })),
        },
        OperationAction::LogLevel => OperationCall {
            method: reqwest::Method::PATCH,
            path: "/configs".into(),
            body: Some(serde_json::json!({ "log-level": field("level")? })),
        },
        OperationAction::GroupSelect => OperationCall {
            method: reqwest::Method::PUT,
            path: format!("/api/proxy-groups/{}/select", field("group")?),
            body: Some(serde_json::json!({ "name": field("name")? })),
        },
        OperationAction::DnsFlush => OperationCall {
            method: reqwest::Method::POST,
            path: "/cache/dns/flush".into(),
            body: None,
        },
        OperationAction::FakeIpFlush => OperationCall {
            method: reqwest::Method::POST,
            path: "/cache/fakeip/flush".into(),
            body: None,
        },
        OperationAction::ProviderRefresh => OperationCall {
            method: reqwest::Method::PUT,
            path: format!("/providers/proxies/{}", field("name")?),
            body: None,
        },
        OperationAction::SubscriptionRefresh => OperationCall {
            method: reqwest::Method::POST,
            path: format!("/api/subscriptions/{}/refresh", field("name")?),
            body: None,
        },
        OperationAction::ConnectionClose => OperationCall {
            method: reqwest::Method::DELETE,
            path: "/connections".into(),
            body: None,
        },
        OperationAction::ConfigApply => {
            // Accept either an already-base64 payload or raw YAML. Raw YAML is
            // encoded here; a `path` is forwarded as-is for the kernel to read.
            let body = if let Some(path) = payload.get("path").and_then(Value::as_str) {
                serde_json::json!({ "path": path })
            } else {
                let raw = payload
                    .get("payload")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "payload.payload required".to_owned())?;
                serde_json::json!({ "payload": raw })
            };
            OperationCall {
                method: reqwest::Method::PUT,
                path: "/configs".into(),
                body: Some(body),
            }
        }
    };
    Ok(call)
}

/// The production [`OperationActuator`]: maps each bulk action to a real
/// kernel external-controller REST call. Shares the endpoint resolver and
/// secret handling with [`HttpActuator`].
#[derive(Debug)]
pub struct HttpOperationActuator {
    resolver: Arc<dyn EndpointResolver>,
    client: Client,
}

impl HttpOperationActuator {
    pub fn new(resolver: Arc<dyn EndpointResolver>) -> Self {
        let client = Client::builder()
            .pool_max_idle_per_host(4)
            .build()
            .unwrap_or_else(|_| Client::new());
        Self { resolver, client }
    }

    fn execute_endpoint(
        &self,
        ep: &KernelEndpoint,
        action: OperationAction,
        payload: &Value,
    ) -> OpOutcome {
        let call = match build_operation_call(action, payload) {
            Ok(c) => c,
            Err(msg) => {
                return OpOutcome {
                    ok: false,
                    message: msg,
                }
            }
        };
        let mut req = self
            .client
            .request(call.method, ep.url(&call.path))
            .timeout(Duration::from_millis(ep.timeout_ms));
        if let Some(body) = call.body {
            req = req.json(&body);
        }
        let req = authorized(req, ep);
        match req.send() {
            Ok(resp) if resp.status().is_success() => OpOutcome {
                ok: true,
                message: "ok".into(),
            },
            Ok(resp) => OpOutcome {
                ok: false,
                message: format!("{}: HTTP {}", action.as_str(), resp.status().as_u16()),
            },
            Err(e) => OpOutcome {
                ok: false,
                message: format!("{}: {}", action.as_str(), redact_reqwest_error(&e)),
            },
        }
    }
}

impl OperationActuator for HttpOperationActuator {
    fn execute(&self, instance_id: &str, action: OperationAction, payload: &Value) -> OpOutcome {
        match self.resolver.resolve(instance_id) {
            Some(ep) => self.execute_endpoint(&ep, action, payload),
            None => OpOutcome {
                ok: false,
                message: "no endpoint for instance".into(),
            },
        }
    }
}

/// Attach the controller secret as a Bearer header. Shared by both actuators
/// so secret handling has a single implementation.
fn authorized(
    req: reqwest::blocking::RequestBuilder,
    ep: &KernelEndpoint,
) -> reqwest::blocking::RequestBuilder {
    if ep.secret.is_empty() {
        req
    } else {
        req.bearer_auth(&ep.secret)
    }
}

/// Real OBS-05 config read-back: fetches the applied config hash from each
/// instance's kernel via `GET /configs/hash`, so drift detection compares the
/// live hash against the rollout's content hash instead of an injected value.
///
/// Implements the synchronous [`ConfigFetcher`](crate::observability::ConfigFetcher)
/// trait; `reqwest::blocking` runs on its own thread. Handlers must dispatch
/// `DriftDetector::check` through `spawn_blocking` (see `server.rs`).
#[derive(Debug)]
pub struct HttpConfigFetcher {
    resolver: Arc<dyn EndpointResolver>,
    client: Client,
}

impl HttpConfigFetcher {
    pub fn new(resolver: Arc<dyn EndpointResolver>) -> Self {
        let client = Client::builder()
            .pool_max_idle_per_host(4)
            .build()
            .unwrap_or_else(|_| Client::new());
        Self { resolver, client }
    }
}

impl crate::observability::ConfigFetcher for HttpConfigFetcher {
    /// Read one instance's applied config hash. Any failure — no endpoint,
    /// transport error, non-2xx, malformed body, or a `null` hash (kernel not
    /// yet loaded via PUT) — yields `None`, which the detector reports as an
    /// unreachable/unknown drift. No secret or URL ever leaks here: this trait
    /// has no message channel, and errors are reduced to absence.
    fn read_config(&self, instance_id: &str) -> Option<crate::observability::ConfigSnapshot> {
        let ep = self.resolver.resolve(instance_id)?;
        let req = self
            .client
            .get(ep.url("/configs/hash"))
            .timeout(Duration::from_millis(ep.timeout_ms));
        let req = authorized(req, &ep);
        let resp = req.send().ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body: Value = resp.json().ok()?;
        let hash = body.get("hash")?.as_str()?.to_owned();
        if hash.is_empty() {
            return None;
        }
        Some(crate::observability::ConfigSnapshot { hash })
    }
}

/// The agent-side real [`CommandExecutor`](crate::agent::CommandExecutor).
///
/// Unlike the control-plane actuators, this runs on the agent host: it calls
/// meow's local `external-controller` and injects the controller secret into
/// the outbound request only. The secret is never returned in the outcome and
/// never appears in an error string. It is the production seam behind
/// [`Agent::collect_metrics`](crate::agent::Agent::collect_metrics), which
/// reads `/statistics` + `/connections` for OBS-05 fleet reporting.
#[derive(Debug)]
pub struct HttpCommandExecutor {
    base_url: String,
    client: Client,
}

impl HttpCommandExecutor {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            client: Client::builder()
                .pool_max_idle_per_host(4)
                .build()
                .unwrap_or_else(|_| Client::new()),
        }
    }
}

impl crate::agent::CommandExecutor for HttpCommandExecutor {
    fn execute(
        &self,
        req: &crate::agent::CommandRequest,
        secret: Option<&str>,
    ) -> crate::agent::CommandOutcome {
        let method = req
            .method
            .parse::<reqwest::Method>()
            .unwrap_or(reqwest::Method::GET);
        let url = format!("{}{}", self.base_url, req.path);
        let mut builder = self
            .client
            .request(method, url)
            .timeout(Duration::from_secs(10));
        if let Some(secret) = secret.filter(|s| !s.is_empty()) {
            builder = builder.bearer_auth(secret);
        }
        if let Some(body) = &req.body {
            builder = builder.json(body);
        }
        match builder.send() {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let body = resp.json::<Value>().ok();
                crate::agent::CommandOutcome {
                    status,
                    body,
                    error: None,
                }
            }
            Err(err) => crate::agent::CommandOutcome {
                status: 0,
                body: None,
                error: Some(redact_reqwest_error(&err)),
            },
        }
    }
}

/// reqwest error strings can embed the full URL. Since the base URL may carry
/// userinfo (`http://user:pass@host`), reduce the message to a stable category
/// and never echo the secret. This keeps the log-minimization invariant
/// (spec §10) even on transport failures.
fn redact_reqwest_error(err: &reqwest::Error) -> String {
    if err.is_timeout() {
        "request timeout".into()
    } else if err.is_connect() {
        "connection failed".into()
    } else if err.is_request() {
        "request error".into()
    } else {
        "transport error".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(tag: &str) -> crate::config::ConfigVersion {
        crate::config::ConfigVersion {
            id: tag.chars().take(16).collect(),
            template_id: "tpl".into(),
            rendered_yaml: format!("mode: direct\nid: {tag}"),
            hash: format!("hash-{tag}"),
            created_by: "test".into(),
            created_at_ms: 1,
        }
    }

    #[test]
    fn endpoint_url_strips_trailing_slash() {
        let ep = KernelEndpoint::new("http://127.0.0.1:9090///", "s");
        assert_eq!(
            ep.url("/configs?force=true"),
            "http://127.0.0.1:9090/configs?force=true"
        );
        assert_eq!(ep.url("/version"), "http://127.0.0.1:9090/version");
    }

    #[test]
    fn static_endpoints_resolve_and_remove() {
        let eps = StaticEndpoints::new();
        eps.insert("i1", KernelEndpoint::new("http://i1:9090", "secret"));
        assert_eq!(eps.resolve("i1").unwrap().base_url, "http://i1:9090");
        assert!(eps.resolve("i2").is_none());
        assert!(eps.remove("i1").is_some());
        assert!(eps.resolve("i1").is_none());
    }

    #[test]
    fn missing_endpoint_is_reported_without_network() {
        let act = HttpActuator::new(Arc::new(StaticEndpoints::new()));
        let r = act.apply("i1", &version("v1"));
        assert!(!r.ok);
        assert_eq!(r.message, "no endpoint for instance");
        assert!(!act.health("i1").healthy);
    }

    #[test]
    fn operation_calls_map_to_kernel_endpoints() {
        use serde_json::json;

        let cases = [
            (
                OperationAction::ModeSwitch,
                json!({"mode": "rule"}),
                reqwest::Method::PATCH,
                "/configs",
            ),
            (
                OperationAction::LogLevel,
                json!({"level": "debug"}),
                reqwest::Method::PATCH,
                "/configs",
            ),
            (
                OperationAction::GroupSelect,
                json!({"group": "g1", "name": "proxy-a"}),
                reqwest::Method::PUT,
                "/api/proxy-groups/g1/select",
            ),
            (
                OperationAction::DnsFlush,
                json!({}),
                reqwest::Method::POST,
                "/cache/dns/flush",
            ),
            (
                OperationAction::FakeIpFlush,
                json!({}),
                reqwest::Method::POST,
                "/cache/fakeip/flush",
            ),
            (
                OperationAction::ProviderRefresh,
                json!({"name": "p1"}),
                reqwest::Method::PUT,
                "/providers/proxies/p1",
            ),
            (
                OperationAction::SubscriptionRefresh,
                json!({"name": "s1"}),
                reqwest::Method::POST,
                "/api/subscriptions/s1/refresh",
            ),
            (
                OperationAction::ConnectionClose,
                json!({}),
                reqwest::Method::DELETE,
                "/connections",
            ),
            (
                OperationAction::ConfigApply,
                json!({"payload": "YQ=="}),
                reqwest::Method::PUT,
                "/configs",
            ),
        ];
        for (action, payload, method, path) in cases {
            let call = build_operation_call(action, &payload).unwrap();
            assert_eq!(call.method, method, "{action}");
            assert_eq!(call.path, path, "{action}");
        }
    }

    #[test]
    fn operation_call_requires_payload_fields() {
        use serde_json::json;

        let err = build_operation_call(OperationAction::ModeSwitch, &json!({})).unwrap_err();
        assert_eq!(err, "payload.mode required");
        let err = build_operation_call(OperationAction::GroupSelect, &json!({"group": "g1"}))
            .unwrap_err();
        assert_eq!(err, "payload.name required");
        let err = build_operation_call(OperationAction::ConfigApply, &json!({})).unwrap_err();
        assert_eq!(err, "payload.payload required");
        // A path form is accepted without raw payload.
        let call = build_operation_call(
            OperationAction::ConfigApply,
            &json!({"path": "/etc/meow/config.yaml"}),
        )
        .unwrap();
        assert_eq!(call.body.unwrap()["path"], "/etc/meow/config.yaml");
    }

    #[test]
    fn http_operation_actuator_missing_endpoint() {
        use serde_json::json;

        let act = HttpOperationActuator::new(Arc::new(StaticEndpoints::new()));
        let outcome = act.execute("i1", OperationAction::DnsFlush, &json!({}));
        assert!(!outcome.ok);
        assert_eq!(outcome.message, "no endpoint for instance");
    }
}
