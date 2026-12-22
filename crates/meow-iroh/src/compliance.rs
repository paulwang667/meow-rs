//! Compliance gates for residential edges (spec §10).
//!
//! This module deliberately collects **no personal data**. Owner consent and
//! ToS acceptance are represented as minimal, non-identifying declarations
//! whose only purpose is a fail-closed startup gate plus an append-only audit
//! marker. The legal evaluation (ISP terms, target-site ToS, who may enroll a
//! machine) remains a human/process responsibility; the code provides the
//! verifiable minimum and the log-minimization rules.

use std::collections::HashSet;
use std::path::Path;
use std::sync::{OnceLock, PoisonError, RwLock};

use meow_common::{MeowError, TrafficFlow};

/// Explicit owner-consent declaration required before an edge may start.
///
/// `owner_consent` is a free-form statement chosen by the operator (e.g.
/// `"self-owned"`, `"household-consent-2026-12"`). It is NOT an identity: the
/// value is only checked for presence and recorded as a boolean in the audit
/// marker — the text itself never leaves the process.
#[derive(Debug, Clone)]
pub struct ConsentGate {
    owner_consent: Option<String>,
    accepts_tos: bool,
}

impl ConsentGate {
    pub fn new(owner_consent: Option<String>, accepts_tos: bool) -> Self {
        Self {
            owner_consent,
            accepts_tos,
        }
    }

    /// Fail-closed: both an owner-consent statement and ToS acceptance are
    /// required. Returns a human-readable, secret-free reason on refusal.
    pub fn validate(&self) -> std::result::Result<(), String> {
        let has_consent = self
            .owner_consent
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if !has_consent {
            return Err(
                "owner consent is required: pass --owner-consent with an explicit \
                 declaration (e.g. self-owned) before running an iroh edge"
                    .to_owned(),
            );
        }
        if !self.accepts_tos {
            return Err(
                "ToS acceptance is required: pass --accepts-tos after reviewing \
                 your ISP terms and each target site's terms of service"
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// Record a minimal, append-only compliance marker. Only booleans and a
    /// fixed trace id are emitted — no consent text, no identity, no location.
    pub fn audit(&self) {
        let obs = crate::observability::observability();
        let has_consent = self
            .owner_consent
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        obs.record_audit(crate::observability::AuditEvent {
            ts_ms: crate::observability::observability_now_ms(),
            trace_id: crate::observability::new_trace_id(),
            // Fixed markers: these are categories, never user credentials.
            credential: "compliance".to_owned(),
            session: None,
            target: "consent".to_owned(),
            edge: None,
            outcome: crate::observability::DialOutcome::Established,
            error: None,
            flow: std::sync::Arc::new(TrafficFlow::default()),
        });
        let _ = has_consent; // validated before audit; kept out of the record
    }
}

// ---------------------------------------------------------------------------
// P2-5 target domain blocklist.
//
// The controller owns the compliance policy; gateways receive the normalized
// blocklist with the authorization feed (in-process push or remote poll).
// Matching is suffix-based: blocking `example.com` also blocks
// `api.example.com`, never a lookalike such as `notexample.com`.
// ---------------------------------------------------------------------------

static BLOCKED_DOMAINS: OnceLock<RwLock<Option<HashSet<String>>>> = OnceLock::new();

fn blocked_cell() -> &'static RwLock<Option<HashSet<String>>> {
    BLOCKED_DOMAINS.get_or_init(|| RwLock::new(None))
}

/// Install the target domain blocklist. `None` disables enforcement (legacy
/// deployments without a compliance control plane). Entries are normalized to
/// lowercase without trailing dots; empty entries are ignored.
pub fn set_blocked_domains(domains: Option<HashSet<String>>) {
    let normalized = domains.map(|domains| {
        domains
            .into_iter()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect()
    });
    *blocked_cell()
        .write()
        .unwrap_or_else(PoisonError::into_inner) = normalized;
}

/// Whether a target blocklist is currently installed.
pub fn blocked_domains_enabled() -> bool {
    blocked_cell()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .is_some()
}

/// Whether `host` matches the installed target domain blocklist (exact host or
/// any suffix-aligned subdomain). No blocklist installed means not blocked.
pub fn is_target_blocked(host: &str) -> bool {
    let guard = blocked_cell()
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    let Some(blocked) = guard.as_ref() else {
        return false;
    };
    if blocked.is_empty() {
        return false;
    }
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    let mut candidate = host.as_str();
    loop {
        if blocked.contains(candidate) {
            return true;
        }
        match candidate.split_once('.') {
            Some((_, rest)) if !rest.is_empty() => candidate = rest,
            _ => return false,
        }
    }
}

/// Serializes tests that mutate the process-global blocklist.
#[cfg(test)]
static BLOCKLIST_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod blocklist_tests {
    use super::*;

    fn lock() -> std::sync::MutexGuard<'static, ()> {
        BLOCKLIST_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    #[test]
    fn blocklist_matches_exact_and_subdomains_only() {
        let _guard = lock();
        set_blocked_domains(None);
        assert!(!blocked_domains_enabled());
        assert!(!is_target_blocked("example.com"));

        let domains: HashSet<String> = ["Example.COM.", "bank.example"]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        set_blocked_domains(Some(domains));
        assert!(blocked_domains_enabled());
        assert!(is_target_blocked("example.com"));
        assert!(is_target_blocked("api.example.com"));
        assert!(is_target_blocked("API.Example.COM."));
        assert!(is_target_blocked("online.bank.example"));
        assert!(!is_target_blocked("notexample.com"));
        assert!(!is_target_blocked("example.com.evil.net"));
        assert!(!is_target_blocked(""));

        let empty = HashSet::new();
        set_blocked_domains(Some(empty));
        assert!(!is_target_blocked("example.com"));
        set_blocked_domains(None);
    }
}

/// Validate an edge's compliance gate at startup, failing closed.
pub fn enforce_edge_compliance(gate: &ConsentGate) -> std::result::Result<(), MeowError> {
    gate.validate().map_err(MeowError::Config)?;
    gate.audit();
    Ok(())
}

/// True if `path` already exists with owner-only permissions. Used to verify
/// that persisted edge keys are never written world-readable.
pub fn key_file_is_private(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => meta.permissions().mode() & 0o077 == 0,
        Err(_) => true, // not created yet; creation path enforces 0600
    }
}

/// Detect a likely plaintext secret in a config value. Accepts the supported
/// reference forms so they are not flagged: `$ENV_VAR`, `${ENV_VAR}`,
/// `secret:REF`, `env:REF`, and argon2id hashes. Everything else that looks
/// like a raw credential is rejected.
pub fn scan_plaintext_secret(value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return false;
    }
    if v.starts_with('$') || v.starts_with("secret:") || v.starts_with("env:") {
        return false;
    }
    if v.starts_with("argon2id$") {
        return false;
    }
    // A sha256 hex digest is a stored hash, not a plaintext secret.
    if v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    true
}

/// Redact URL userinfo (`scheme://user:pass@host`) so a subscription URL can
/// never leak its embedded credential into logs.
pub fn redact_url_userinfo(input: &str) -> String {
    let Some(scheme_end) = input.find("://") else {
        return input.to_owned();
    };
    let rest_start = scheme_end + 3;
    let Some(at) = input[rest_start..].find('@') else {
        return input.to_owned();
    };
    let at = rest_start + at;
    let scheme = &input[..rest_start];
    let host = &input[at + 1..];
    format!("{scheme}***@{host}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consent_gate_is_fail_closed() {
        let gate = ConsentGate::new(None, false);
        assert!(gate.validate().is_err());
        let gate = ConsentGate::new(Some("  ".into()), true);
        assert!(gate.validate().is_err(), "blank consent is rejected");
        let gate = ConsentGate::new(Some("self-owned".into()), false);
        assert!(gate.validate().is_err(), "ToS must be accepted");
        let gate = ConsentGate::new(Some("self-owned".into()), true);
        assert!(gate.validate().is_ok());
    }

    #[test]
    fn consent_error_never_echoes_consent_text() {
        let gate = ConsentGate::new(Some("alice-home-192-168-1-1".into()), false);
        let err = gate.validate().unwrap_err();
        assert!(
            !err.contains("alice"),
            "consent text must not leak into errors"
        );
    }

    #[test]
    fn plaintext_secret_scan_accepts_references() {
        assert!(!scan_plaintext_secret("$MEOW_TOKEN"));
        assert!(!scan_plaintext_secret("${MEOW_TOKEN}"));
        assert!(!scan_plaintext_secret("secret:gateway-token"));
        assert!(!scan_plaintext_secret("env:MEOW_TOKEN"));
        assert!(!scan_plaintext_secret(
            "argon2id$v=19$m=19456$t=2$p=1$abc$def"
        ));
        assert!(!scan_plaintext_secret(&"a".repeat(64)));
        assert!(scan_plaintext_secret("hunter2"));
        assert!(scan_plaintext_secret("  my-plaintext-token  "));
    }

    #[test]
    fn redact_url_userinfo_removes_credentials() {
        let redacted = redact_url_userinfo("http://alice:hunter2@example.com:7890/path");
        assert!(redacted.contains("example.com:7890/path"));
        assert!(!redacted.contains("alice"));
        assert!(!redacted.contains("hunter2"));
        assert_eq!(
            redact_url_userinfo("socks5://example.com:1080"),
            "socks5://example.com:1080"
        );
    }

    #[test]
    fn key_file_private_check() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let private = dir.path().join("private.key");
        std::fs::write(&private, b"key").unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(key_file_is_private(&private));
        let public = dir.path().join("public.key");
        std::fs::write(&public, b"key").unwrap();
        std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!key_file_is_private(&public));
    }

    #[tokio::test]
    async fn edge_run_fails_closed_without_consent() {
        use crate::edge::{run, EdgeConfig};
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("edge.key");
        let gateway = iroh::SecretKey::from_bytes(&[0x42; 32]).public();
        let mut config = EdgeConfig::new(&key_path, gateway);
        config.compliance_required = true;
        config.owner_consent = None;
        config.accepts_tos = false;
        // Must refuse before creating the key file or binding any socket.
        assert!(run(config).await.is_err());
        assert!(
            !key_path.exists(),
            "key file must not be created on refusal"
        );
    }

    #[test]
    fn log_minimization_rules_are_enforced() {
        use std::net::IpAddr;
        // A representative log line assembled from untrusted inputs.
        let url = "http://alice:hunter2@sub.example.com:7890/conf";
        let ip: IpAddr = "198.51.100.42".parse().unwrap();
        let rendered = format!(
            "dial url={} source={} token={}",
            redact_url_userinfo(url),
            crate::observability::mask_ip(ip),
            if scan_plaintext_secret("hunter2") {
                "<redacted>"
            } else {
                "hunter2"
            }
        );
        assert!(!rendered.contains("hunter2"), "password must not appear");
        assert!(!rendered.contains("alice"), "url user must not appear");
        assert!(
            !rendered.contains("198.51.100.42"),
            "full IP must not appear"
        );
        assert!(
            rendered.contains("198.51.100.0/24"),
            "masked prefix retained"
        );
        assert!(
            rendered.contains("sub.example.com:7890/conf"),
            "non-secret URL kept"
        );
    }

    #[tokio::test]
    async fn edge_run_still_refuses_when_only_tos_missing() {
        use crate::edge::{run, EdgeConfig};
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("edge.key");
        let gateway = iroh::SecretKey::from_bytes(&[0x43; 32]).public();
        let mut config = EdgeConfig::new(&key_path, gateway);
        config.compliance_required = true;
        config.owner_consent = Some("self-owned".into());
        config.accepts_tos = false;
        assert!(run(config).await.is_err());
        assert!(!key_path.exists());
    }
}
