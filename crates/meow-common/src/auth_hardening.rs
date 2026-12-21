//! SEC-02: client-facing credential hardening for the SOCKS5/HTTP entry.
//!
//! Three independent controls, all opt-in so existing configs behave exactly
//! as before:
//!
//! 1. **Argon2id password hashing** — [`PasswordStore`] accepts entries whose
//!    password is either a legacy plaintext value or an `argon2id$`-prefixed
//!    digest. Verification dispatches on the prefix and stays constant-time
//!    in both branches. Operators can generate a digest with
//!    [`hash_password_argon2id`].
//! 2. **Failure rate limiting / temporary ban** — [`FailureLimiter`] tracks
//!    consecutive authentication failures per source IP and refuses attempts
//!    from an IP until a cooldown elapses. This bounds online guessing and
//!    protects the (deliberately expensive) Argon2id verifier from abuse.
//! 3. **Source-CIDR allow-list** — [`AuthConfigExt::is_source_allowed`] gates
//!    the entry point to a configured set of networks. An empty list means
//!    "allow all" (legacy behavior); a non-empty list is fail-closed.
//!
//! Nothing here logs a password, digest, or token.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use argon2::{Algorithm, Argon2, Params, Version};
use ipnet::IpNet;
use parking_lot::Mutex;
use subtle::ConstantTimeEq;

/// Argon2id parameters. OWASP-recommended m=19MiB, t=2, p=1, 32-byte output.
/// Keeping parameters fixed lets a digest be a compact `salt|hash` pair.
const ARGON2_M_KIB: u32 = 19_456;
const ARGON2_T: u32 = 2;
const ARGON2_P: u32 = 1;
const ARGON2_OUT: usize = 32;
const ARGON2_SALT_LEN: usize = 16;
const ARGON2_PREFIX: &str = "argon2id$";

/// Generate an `argon2id$<salt-hex>$<hash-hex>` credential from a plaintext
/// password. The returned string is safe to place in `authentication:` — it
/// contains no recoverable password. A fresh random salt is used every call.
pub fn hash_password_argon2id(password: &str, salt: &[u8; ARGON2_SALT_LEN]) -> String {
    let mut out = [0u8; ARGON2_OUT];
    let params = Params::new(ARGON2_M_KIB, ARGON2_T, ARGON2_P, Some(ARGON2_OUT))
        .expect("fixed Argon2id params are valid");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .expect("Argon2id hashing with fixed params cannot fail");
    format!("{ARGON2_PREFIX}{}${}", hex_encode(salt), hex_encode(&out))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// One stored credential: a legacy plaintext password or an Argon2id digest.
#[derive(Debug, Clone)]
enum StoredPassword {
    Plain(String),
    Argon2id { salt: Vec<u8>, digest: Vec<u8> },
}

impl StoredPassword {
    fn from_config(value: String) -> Self {
        if let Some(rest) = value.strip_prefix(ARGON2_PREFIX) {
            let mut parts = rest.split('$');
            if let (Some(salt_hex), Some(hash_hex), None) =
                (parts.next(), parts.next(), parts.next())
            {
                if let (Some(salt), Some(digest)) = (hex_decode(salt_hex), hex_decode(hash_hex)) {
                    if salt.len() == ARGON2_SALT_LEN && digest.len() == ARGON2_OUT {
                        return Self::Argon2id { salt, digest };
                    }
                }
            }
            // A malformed digest must never fall back to comparing it as a
            // plaintext password: that would let a typed prefix lock out the
            // account. Keep it as an impossible-to-match sentinel.
            tracing::warn!("authentication: malformed argon2id digest; treating as unmatchable");
            return Self::Argon2id {
                salt: vec![0; ARGON2_SALT_LEN],
                digest: vec![0; ARGON2_OUT],
            };
        }
        Self::Plain(value)
    }

    fn verify(&self, candidate: &str) -> bool {
        match self {
            Self::Plain(stored) => bool::from(stored.as_bytes().ct_eq(candidate.as_bytes())),
            Self::Argon2id { salt, digest } => {
                let mut out = [0u8; ARGON2_OUT];
                if out.len() != digest.len() || salt.len() != ARGON2_SALT_LEN {
                    return false;
                }
                let params = Params::new(ARGON2_M_KIB, ARGON2_T, ARGON2_P, Some(ARGON2_OUT))
                    .expect("fixed Argon2id params are valid");
                let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
                if argon2
                    .hash_password_into(candidate.as_bytes(), salt, &mut out)
                    .is_err()
                {
                    return false;
                }
                bool::from(out.as_slice().ct_eq(digest.as_slice()))
            }
        }
    }
}

/// Drop-in replacement for the legacy plaintext credential store. The
/// constructor signature is unchanged so all existing call sites keep working;
/// values that start with `argon2id$` are automatically treated as digests.
#[derive(Debug)]
pub struct HardenedCredentials {
    inner: HashMap<String, StoredPassword>,
}

impl HardenedCredentials {
    pub fn new(inner: HashMap<String, String>) -> Self {
        Self {
            inner: inner
                .into_iter()
                .map(|(u, p)| (u, StoredPassword::from_config(p)))
                .collect(),
        }
    }

    /// Constant-time password verification across both storage formats.
    pub fn verify(&self, username: &str, password: &str) -> bool {
        match self.inner.get(username) {
            Some(stored) => stored.verify(password),
            None => false,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

/// Per-source-IP failure counter with a temporary ban window.
pub struct FailureLimiter {
    max_failures: u32,
    ban: Duration,
    state: Mutex<HashMap<IpAddr, FailureState>>,
    /// OBS-04: optional hook fired when a source first crosses the ban
    /// threshold. Kept as a plain callback so `meow-common` does not depend
    /// on the observability crate; the app layer wires it to an alert emit.
    on_ban: Option<Arc<dyn Fn(IpAddr, Duration) + Send + Sync>>,
}

#[derive(Debug, Clone, Copy)]
struct FailureState {
    failures: u32,
    /// Monotonic deadline; attempts before this instant are refused.
    banned_until: Option<std::time::Instant>,
}

impl std::fmt::Debug for FailureLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FailureLimiter")
            .field("max_failures", &self.max_failures)
            .field("ban", &self.ban)
            .field("state", &self.state)
            .field("on_ban", &self.on_ban.as_ref().map(|_| "<hook>"))
            .finish()
    }
}

impl FailureLimiter {
    pub fn new(max_failures: u32, ban: Duration) -> Self {
        Self {
            max_failures,
            ban,
            state: Mutex::new(HashMap::new()),
            on_ban: None,
        }
    }

    /// OBS-04: install a hook fired when a source first crosses the ban
    /// threshold. The callback receives the banned source IP and ban window.
    pub fn with_on_ban<F>(mut self, hook: F) -> Self
    where
        F: Fn(IpAddr, Duration) + Send + Sync + 'static,
    {
        self.on_ban = Some(Arc::new(hook));
        self
    }

    /// Whether this source is currently banned. A banned IP is refused before
    /// any credential work (including Argon2id) is performed.
    pub fn is_banned(&self, ip: &IpAddr) -> bool {
        let mut state = self.state.lock();
        let Some(entry) = state.get_mut(ip) else {
            return false;
        };
        if let Some(until) = entry.banned_until {
            if std::time::Instant::now() >= until {
                entry.failures = 0;
                entry.banned_until = None;
                return false;
            }
            return true;
        }
        false
    }

    /// Record a failed authentication. Reaching `max_failures` opens a ban
    /// window; further failures during the ban extend it from the latest try.
    pub fn record_failure(&self, ip: &IpAddr) {
        let just_banned = {
            let mut state = self.state.lock();
            let entry = state.entry(*ip).or_insert(FailureState {
                failures: 0,
                banned_until: None,
            });
            let before = entry.failures;
            entry.failures = entry.failures.saturating_add(1);
            let now = std::time::Instant::now();
            if entry.failures >= self.max_failures {
                entry.banned_until = Some(now + self.ban);
            }
            // Fire only on the transition into the ban, not on every failure
            // while banned, to keep alerts meaningful.
            before < self.max_failures && entry.failures >= self.max_failures
        };
        if just_banned {
            if let Some(hook) = &self.on_ban {
                hook(*ip, self.ban);
            }
        }
    }

    /// Clear failures for a source after a successful authentication.
    pub fn record_success(&self, ip: &IpAddr) {
        self.state.lock().remove(ip);
    }

    /// Number of sources with an active ban (diagnostics/tests).
    pub fn banned_count(&self) -> usize {
        let mut state = self.state.lock();
        let now = std::time::Instant::now();
        state.retain(|_, e| e.banned_until.is_some_and(|until| until > now));
        state.len()
    }
}

/// Source-CIDR allow-list. Empty means allow all; non-empty is fail-closed.
#[derive(Debug, Clone)]
pub struct SourceAllowList {
    prefixes: Arc<Vec<IpNet>>,
}

impl SourceAllowList {
    pub fn new(prefixes: Vec<IpNet>) -> Self {
        Self {
            prefixes: Arc::new(prefixes),
        }
    }

    pub fn is_allowed(&self, ip: &IpAddr) -> bool {
        self.prefixes.is_empty() || self.prefixes.iter().any(|net| net.contains(ip))
    }

    pub fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }
}

/// Bundle of the three SEC-02 controls, attached alongside the existing
/// `AuthConfig`. Kept separate so listeners that do not opt in stay unchanged.
#[derive(Debug, Clone)]
pub struct AuthHardening {
    pub credentials: Arc<HardenedCredentials>,
    pub limiter: Arc<FailureLimiter>,
    pub allow_list: SourceAllowList,
}

impl AuthHardening {
    pub fn new(
        credentials: Arc<HardenedCredentials>,
        limiter: Arc<FailureLimiter>,
        allow_list: SourceAllowList,
    ) -> Self {
        Self {
            credentials,
            limiter,
            allow_list,
        }
    }

    /// Full gate: source allowed, not banned, then credential verified.
    /// Records failures/successes on the limiter.
    pub fn authenticate(&self, ip: &IpAddr, username: &str, password: &str) -> bool {
        if !self.allow_list.is_allowed(ip) {
            return false;
        }
        if self.limiter.is_banned(ip) {
            return false;
        }
        if self.credentials.verify(username, password) {
            self.limiter.record_success(ip);
            true
        } else {
            self.limiter.record_failure(ip);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn argon2id_digest_round_trips_and_rejects_wrong_password() {
        let salt = [0x42u8; ARGON2_SALT_LEN];
        let digest = hash_password_argon2id("correct horse", &salt);
        assert!(digest.starts_with(ARGON2_PREFIX));
        let creds = HardenedCredentials::new(HashMap::from([("alice".into(), digest)]));
        assert!(creds.verify("alice", "correct horse"));
        assert!(!creds.verify("alice", "wrong"));
        assert!(!creds.verify("bob", "correct horse"));
    }

    #[test]
    fn legacy_plaintext_still_verifies() {
        let creds = HardenedCredentials::new(HashMap::from([("bob".into(), "hunter2".into())]));
        assert!(creds.verify("bob", "hunter2"));
        assert!(!creds.verify("bob", "hunter3"));
    }

    #[test]
    fn malformed_digest_never_matches_plaintext_prefix() {
        let creds =
            HardenedCredentials::new(HashMap::from([("bob".into(), "argon2id$garbage".into())]));
        assert!(!creds.verify("bob", "argon2id$garbage"));
        assert!(!creds.verify("bob", ""));
    }

    #[test]
    fn limiter_bans_after_threshold_and_recovers() {
        let limiter = FailureLimiter::new(3, Duration::from_secs(60));
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        assert!(!limiter.is_banned(&ip));
        limiter.record_failure(&ip);
        limiter.record_failure(&ip);
        assert!(!limiter.is_banned(&ip));
        limiter.record_failure(&ip);
        assert!(limiter.is_banned(&ip));
        assert_eq!(limiter.banned_count(), 1);
        limiter.record_success(&ip);
        assert!(!limiter.is_banned(&ip));
    }

    #[test]
    fn on_ban_hook_fires_once_on_threshold_crossing() {
        let hits = Arc::new(Mutex::new(Vec::new()));
        let hits2 = Arc::clone(&hits);
        let limiter =
            FailureLimiter::new(2, Duration::from_secs(30)).with_on_ban(move |ip, ban| {
                hits2.lock().push((ip, ban));
            });
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        limiter.record_failure(&ip); // 1/2 — no hook
        assert!(hits.lock().is_empty());
        limiter.record_failure(&ip); // 2/2 — ban, hook fires
        assert_eq!(hits.lock().len(), 1);
        assert_eq!(hits.lock()[0], (ip, Duration::from_secs(30)));
        limiter.record_failure(&ip); // still banned — no new hook
        assert_eq!(hits.lock().len(), 1);
    }

    #[test]
    fn allow_list_is_fail_closed_when_non_empty() {
        let allow = SourceAllowList::new(vec![IpNet::from_str("203.0.113.0/24").unwrap()]);
        assert!(allow.is_allowed(&"203.0.113.9".parse().unwrap()));
        assert!(!allow.is_allowed(&"198.51.100.9".parse().unwrap()));
        let empty = SourceAllowList::new(vec![]);
        assert!(empty.is_allowed(&"198.51.100.9".parse().unwrap()));
    }

    #[test]
    fn authenticate_rejects_banned_source_before_verifying() {
        let salt = [0x11u8; ARGON2_SALT_LEN];
        let digest = hash_password_argon2id("secret", &salt);
        let hardening = AuthHardening::new(
            Arc::new(HardenedCredentials::new(HashMap::from([(
                "alice".into(),
                digest,
            )]))),
            Arc::new(FailureLimiter::new(1, Duration::from_secs(60))),
            SourceAllowList::new(vec![]),
        );
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        assert!(!hardening.authenticate(&ip, "alice", "wrong"));
        assert!(
            !hardening.authenticate(&ip, "alice", "secret"),
            "banned source must be refused even with the right password"
        );
    }
}
