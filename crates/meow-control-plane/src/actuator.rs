//! CP-02: real config distribution (spec §5.3 / §5.4).
//!
//! [`RolloutEngine`](crate::rollout::RolloutEngine) distributes config through
//! the synchronous [`Actuator`](crate::rollout::Actuator) trait. This module
//! provides the production actuator that talks to each instance's
//! `external-controller`:
//!
//! - `apply` = `PUT /configs` (base64 payload) then `POST /api/config/save`.
//! - `health` = `GET /version` (cheap liveness probe).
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

    fn authorized(
        &self,
        req: reqwest::blocking::RequestBuilder,
        ep: &KernelEndpoint,
    ) -> reqwest::blocking::RequestBuilder {
        if ep.secret.is_empty() {
            req
        } else {
            req.bearer_auth(&ep.secret)
        }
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
        let put = self.authorized(put, ep);
        let resp = match put.send() {
            Ok(r) => r,
            Err(e) => {
                return ApplyResult {
                    ok: false,
                    message: format!("put /configs: {}", redact_reqwest_error(&e, ep)),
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
        let save = self.authorized(save, ep);
        let resp = match save.send() {
            Ok(r) => r,
            Err(e) => {
                return ApplyResult {
                    ok: false,
                    message: format!("post /api/config/save: {}", redact_reqwest_error(&e, ep)),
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
        let req = self.authorized(req, ep);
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
                detail: redact_reqwest_error(&e, ep),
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

/// reqwest error strings can embed the full URL. Since the base URL may carry
/// userinfo (`http://user:pass@host`), reduce the message to a stable category
/// and never echo the secret. This keeps the log-minimization invariant
/// (spec §10) even on transport failures.
fn redact_reqwest_error(err: &reqwest::Error, _ep: &KernelEndpoint) -> String {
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
}
