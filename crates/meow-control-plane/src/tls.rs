//! SEC-04 transport-encryption configuration layer (spec §8).
//!
//! The control plane has two encrypted transports:
//! - **HTTPS** for the management UI and direct-mode API calls to an
//!   instance's `external-controller`.
//! - **mTLS** for the agent↔control-plane long-lived tunnel.
//!
//! This module owns the *configuration* of both: validation is fail-closed
//! (an enabled transport without complete material is rejected), the public
//! status view never exposes key material or key paths, and the store keeps a
//! version/changelog so a change is auditable. Establishing real TLS sockets
//! is intentionally deferred — that is a transport concern and belongs to
//! real-node validation. [`AgentMtlsConfig::to_tls_config`] is the seam where
//! a real transport picks up the CA and identity.

use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use crate::agent::TlsConfig;

/// Minimum TLS version accepted by an encrypted transport.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsVersion {
    /// TLS 1.2 (baseline).
    #[default]
    Tls12,
    /// TLS 1.3 only.
    Tls13,
}

/// HTTPS listener configuration for the management UI and direct-mode API.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpsConfig {
    /// Whether the HTTPS listener is enabled.
    pub enabled: bool,
    /// Server certificate (PEM path).
    pub cert: Option<PathBuf>,
    /// Server private key (PEM path). Never exposed in the status view.
    pub key: Option<PathBuf>,
    /// Minimum accepted TLS version.
    #[serde(default)]
    pub min_tls_version: TlsVersion,
}

/// mTLS configuration for the agent↔control-plane tunnel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMtlsConfig {
    /// Whether the agent tunnel requires mutual TLS.
    pub enabled: bool,
    /// CA certificate used to verify the peer.
    pub ca_cert: Option<PathBuf>,
    /// This side's certificate.
    pub cert: Option<PathBuf>,
    /// This side's private key. Never exposed in the status view.
    pub key: Option<PathBuf>,
    /// Expected peer name (SNI) for the outbound dial.
    pub server_name: Option<String>,
}

impl AgentMtlsConfig {
    /// Convert to the transport-facing [`TlsConfig`] used by CP-04's agent.
    /// This is the only bridge between the configuration layer and a real
    /// TLS transport; no key material is copied into logs or status views.
    pub fn to_tls_config(&self) -> TlsConfig {
        TlsConfig {
            ca_cert: self.ca_cert.clone(),
            cert: self.cert.clone(),
            key: self.key.clone(),
            server_name: self.server_name.clone(),
        }
    }
}

/// Full transport-security configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportSecurityConfig {
    #[serde(default)]
    pub https: HttpsConfig,
    #[serde(default)]
    pub agent_mtls: AgentMtlsConfig,
}

/// Validate a configuration, returning every problem found (fail-closed).
///
/// A disabled transport is not validated — an operator may keep material in
/// place while switching a transport off. An enabled transport must have all
/// of its material present and non-empty.
pub fn validate(config: &TransportSecurityConfig) -> Vec<String> {
    let mut issues = Vec::new();
    if config.https.enabled {
        match config.https.cert.as_ref() {
            Some(p) if !p.as_os_str().is_empty() => {}
            _ => issues.push("https.cert: required when HTTPS is enabled".into()),
        }
        match config.https.key.as_ref() {
            Some(p) if !p.as_os_str().is_empty() => {}
            _ => issues.push("https.key: required when HTTPS is enabled".into()),
        }
    }
    if config.agent_mtls.enabled {
        for (field, value, label) in [
            ("ca_cert", &config.agent_mtls.ca_cert, "CA certificate"),
            ("cert", &config.agent_mtls.cert, "client certificate"),
            ("key", &config.agent_mtls.key, "private key"),
        ] {
            match value.as_ref() {
                Some(p) if !p.as_os_str().is_empty() => {}
                _ => issues.push(format!(
                    "agent_mtls.{field}: {label} required when mTLS is enabled"
                )),
            }
        }
        match config.agent_mtls.server_name.as_ref() {
            Some(s) if !s.trim().is_empty() => {}
            _ => issues.push("agent_mtls.server_name: required when mTLS is enabled".into()),
        }
    }
    issues
}

/// Public, redacted view of the current transport-security state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TransportStatus {
    /// Monotonic configuration version, incremented on every accepted change.
    pub version: u64,
    pub https_enabled: bool,
    /// Certificate path is not secret and is safe to display.
    pub https_cert: Option<PathBuf>,
    /// Whether a key is configured — the path itself is never displayed.
    pub https_key_configured: bool,
    pub https_min_tls_version: TlsVersion,
    pub agent_mtls_enabled: bool,
    pub agent_ca_cert: Option<PathBuf>,
    pub agent_cert: Option<PathBuf>,
    pub agent_key_configured: bool,
    pub agent_server_name: Option<String>,
    /// Whether the currently stored configuration passes validation.
    pub valid: bool,
    /// Validation problems, empty when `valid` is true.
    pub issues: Vec<String>,
}

fn status_of(state: &SecurityState) -> TransportStatus {
    let issues = validate(&state.config);
    TransportStatus {
        version: state.version,
        https_enabled: state.https_enabled,
        https_cert: state.config.https.cert.clone(),
        https_key_configured: state.config.https.key.is_some(),
        https_min_tls_version: state.config.https.min_tls_version,
        agent_mtls_enabled: state.config.agent_mtls.enabled,
        agent_ca_cert: state.config.agent_mtls.ca_cert.clone(),
        agent_cert: state.config.agent_mtls.cert.clone(),
        agent_key_configured: state.config.agent_mtls.key.is_some(),
        agent_server_name: state.config.agent_mtls.server_name.clone(),
        valid: issues.is_empty(),
        issues,
    }
}

#[derive(Debug)]
struct SecurityState {
    config: TransportSecurityConfig,
    version: u64,
    https_enabled: bool,
    updated_at_ms: u64,
    updated_by: String,
}

/// Versioned, thread-safe store for the transport-security configuration.
#[derive(Debug, Clone)]
pub struct SecurityStore {
    inner: Arc<RwLock<SecurityState>>,
}

impl Default for SecurityStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityStore {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(SecurityState {
                config: TransportSecurityConfig::default(),
                version: 0,
                https_enabled: false,
                updated_at_ms: 0,
                updated_by: String::new(),
            })),
        }
    }

    /// Current redacted status.
    pub fn status(&self) -> TransportStatus {
        let state = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        status_of(&state)
    }

    /// Raw configuration, for internal consumers only (never serialized to
    /// the API directly — key paths must go through [`TransportStatus`]).
    pub fn config(&self) -> TransportSecurityConfig {
        let state = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.config.clone()
    }

    /// Accept a configuration only when it validates; otherwise return the
    /// problems and leave the stored state untouched (fail-closed).
    pub fn apply(
        &self,
        config: TransportSecurityConfig,
        actor: &str,
        now_ms: u64,
    ) -> Result<TransportStatus, Vec<String>> {
        let issues = validate(&config);
        if !issues.is_empty() {
            return Err(issues);
        }
        let mut state = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.version += 1;
        state.https_enabled = config.https.enabled;
        state.config = config;
        state.updated_at_ms = now_ms;
        state.updated_by = actor.into();
        Ok(status_of(&state))
    }

    /// Version and last-updater metadata, surfaced in audit diffs.
    pub fn changelog(&self) -> (u64, u64, String) {
        let state = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.version, state.updated_at_ms, state.updated_by.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled_https() -> TransportSecurityConfig {
        TransportSecurityConfig {
            https: HttpsConfig {
                enabled: true,
                cert: Some(PathBuf::from("/certs/server.pem")),
                key: Some(PathBuf::from("/certs/server.key")),
                min_tls_version: TlsVersion::Tls13,
            },
            ..Default::default()
        }
    }

    fn enabled_mtls() -> TransportSecurityConfig {
        TransportSecurityConfig {
            agent_mtls: AgentMtlsConfig {
                enabled: true,
                ca_cert: Some(PathBuf::from("/certs/ca.pem")),
                cert: Some(PathBuf::from("/certs/agent.pem")),
                key: Some(PathBuf::from("/certs/agent.key")),
                server_name: Some("cp.example.com".into()),
            },
            ..Default::default()
        }
    }

    #[test]
    fn disabled_transport_needs_no_material() {
        assert!(validate(&TransportSecurityConfig::default()).is_empty());
    }

    #[test]
    fn https_enabled_requires_cert_and_key() {
        let mut c = enabled_https();
        c.https.cert = None;
        let issues = validate(&c);
        assert!(issues.iter().any(|i| i.contains("https.cert")));
        let mut c = enabled_https();
        c.https.key = None;
        let issues = validate(&c);
        assert!(issues.iter().any(|i| i.contains("https.key")));
    }

    #[test]
    fn empty_path_is_rejected() {
        let mut c = enabled_https();
        c.https.cert = Some(PathBuf::from(""));
        assert!(validate(&c).iter().any(|i| i.contains("https.cert")));
    }

    #[test]
    fn mtls_enabled_requires_all_material() {
        let mut c = enabled_mtls();
        c.agent_mtls.ca_cert = None;
        c.agent_mtls.server_name = None;
        let issues = validate(&c);
        assert!(issues.iter().any(|i| i.contains("ca_cert")));
        assert!(issues.iter().any(|i| i.contains("server_name")));
    }

    #[test]
    fn blank_server_name_is_rejected() {
        let mut c = enabled_mtls();
        c.agent_mtls.server_name = Some("   ".into());
        assert!(validate(&c).iter().any(|i| i.contains("server_name")));
    }

    #[test]
    fn status_never_exposes_key_paths() {
        let store = SecurityStore::new();
        let mut c = enabled_https();
        c.agent_mtls = enabled_mtls().agent_mtls;
        store.apply(c, "admin", 1000).unwrap();
        let status = store.status();
        assert!(status.https_key_configured);
        assert!(status.agent_key_configured);
        let json = serde_json::to_value(&status).unwrap();
        let text = json.to_string();
        assert!(!text.contains("server.key"));
        assert!(!text.contains("agent.key"));
        assert!(text.contains("key_configured"));
    }

    #[test]
    fn apply_is_fail_closed_and_versioned() {
        let store = SecurityStore::new();
        assert_eq!(store.status().version, 0);
        let bad = TransportSecurityConfig {
            https: HttpsConfig {
                enabled: true,
                cert: None,
                key: None,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(store.apply(bad, "admin", 1000).is_err());
        assert_eq!(store.status().version, 0);
        let good = store.apply(enabled_https(), "admin", 2000).unwrap();
        assert_eq!(good.version, 1);
        assert!(good.valid);
        assert_eq!(store.changelog().2, "admin");
    }

    #[test]
    fn to_tls_config_bridges_cp04() {
        let c = enabled_mtls();
        let tls = c.agent_mtls.to_tls_config();
        assert!(tls.has_identity());
        assert_eq!(tls.server_name.as_deref(), Some("cp.example.com"));
        assert_eq!(tls.ca_cert, c.agent_mtls.ca_cert);
    }
}
