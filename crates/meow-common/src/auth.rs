use crate::consumer_auth;
use ipnet::IpNet;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;

/// Credential store: username → plain-text password.
/// Matches upstream Go mihomo which stores credentials as plain text.
#[derive(Debug)]
pub struct Credentials {
    inner: HashMap<String, String>,
}

impl Credentials {
    pub fn new(inner: HashMap<String, String>) -> Self {
        Self { inner }
    }

    /// Constant-time password comparison to prevent timing attacks.
    pub fn verify(&self, username: &str, password: &str) -> bool {
        match self.inner.get(username) {
            Some(stored) => stored.as_bytes().ct_eq(password.as_bytes()).into(),
            None => false,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

/// Authentication configuration built from config at load time.
#[derive(Debug)]
pub struct AuthConfig {
    pub credentials: Arc<Credentials>,
    /// Source IP ranges that bypass auth. Always includes 127.0.0.1/32 and ::1/128.
    pub skip_prefixes: Vec<IpNet>,
    /// Optional hardened gate (Argon2id + failure ban + source allow-list).
    /// `None` keeps the legacy plaintext-credential path. Attached by the
    /// config parser only when the corresponding top-level keys are set.
    pub hardening: Option<Arc<crate::auth_hardening::AuthHardening>>,
}

impl AuthConfig {
    pub fn new(credentials: Arc<Credentials>, skip_prefixes: Vec<IpNet>) -> Self {
        Self {
            credentials,
            skip_prefixes,
            hardening: None,
        }
    }

    /// Attach a hardened auth gate. Kept as a builder so all existing
    /// `AuthConfig::new` call sites stay source-compatible.
    pub fn with_hardening(mut self, hardening: Arc<crate::auth_hardening::AuthHardening>) -> Self {
        self.hardening = Some(hardening);
        self
    }

    pub fn should_skip(&self, src_ip: &IpAddr) -> bool {
        self.skip_prefixes.iter().any(|net| net.contains(src_ip))
    }

    /// Whether inbound authentication must run: either static `authentication:`
    /// entries exist or the controller has installed a consumer credential set.
    pub fn requires_auth(&self) -> bool {
        !self.credentials.is_empty() || consumer_auth::consumer_auth_enabled()
    }

    /// Authenticate an inbound proxy user against static credentials first,
    /// then the hot-updatable consumer credential authorization set. On
    /// success returns the authenticated username, which preserves any
    /// targeting suffix (`cred_<hex>-region-us`) for the pool. Source
    /// allow-list, failure ban and success/failure counters continue to apply
    /// to both paths.
    pub fn authenticate_inbound(
        &self,
        src_ip: &IpAddr,
        username: &str,
        password: &str,
    ) -> Option<String> {
        if let Some(h) = self.hardening.as_ref() {
            if !h.allow_list.is_allowed(src_ip) || h.limiter.is_banned(src_ip) {
                return None;
            }
        }
        let static_ok = !self.credentials.is_empty() && self.credentials.verify(username, password);
        if static_ok {
            if let Some(h) = self.hardening.as_ref() {
                h.limiter.record_success(src_ip);
            }
            return Some(username.to_owned());
        }
        if consumer_auth::verify_consumer_auth(username, password).is_some() {
            if let Some(h) = self.hardening.as_ref() {
                h.limiter.record_success(src_ip);
            }
            // The authenticated user carries the authoritative credential
            // hash plus any targeting suffix; the pool resolves it against
            // the same authorization snapshot.
            return Some(username.to_owned());
        }
        if let Some(h) = self.hardening.as_ref() {
            h.limiter.record_failure(src_ip);
        }
        None
    }
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self::new(
            Arc::new(Credentials::new(HashMap::new())),
            vec!["127.0.0.1/32".parse().unwrap(), "::1/128".parse().unwrap()],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbound_auth_accepts_static_and_consumer_credentials_with_targeting() {
        let mut creds = HashMap::new();
        creds.insert("static".to_owned(), "pass".to_owned());
        let cfg = AuthConfig::new(Arc::new(Credentials::new(creds)), vec![]);
        let ip: IpAddr = "198.51.100.10".parse().unwrap();
        consumer_auth::set_consumer_auth(None);
        assert!(cfg.requires_auth());

        consumer_auth::set_consumer_auth(Some(consumer_auth::ConsumerAuthSnapshot {
            version: 1,
            issued_ts_ms: 1,
            entries: vec![consumer_auth::ConsumerAuthEntry {
                credential_hash: "cred_aaaa".into(),
                proxy_user: "cred_aaaa".into(),
                inbound_digest: consumer_auth::hash_inbound_proxy_pass("ps_secret"),
                disabled: false,
            }],
        }));
        assert_eq!(
            cfg.authenticate_inbound(&ip, "static", "pass").as_deref(),
            Some("static")
        );
        assert_eq!(
            cfg.authenticate_inbound(&ip, "cred_aaaa-region-us", "ps_secret")
                .as_deref(),
            Some("cred_aaaa-region-us")
        );
        assert!(cfg
            .authenticate_inbound(&ip, "cred_aaaa", "ps_wrong")
            .is_none());
        assert!(cfg
            .authenticate_inbound(&ip, "cred_bbbb", "ps_secret")
            .is_none());
        consumer_auth::set_consumer_auth(None);
    }
}
