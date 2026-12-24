//! Controller-driven consumer credential authorization (spec
//! `docs/specs/consumption-loop-design.md` §5).
//!
//! Self-issued consumer credentials (`cred_<hex>` + one-time `ps_<hex>` proxy
//! password) are authorized by the controller and pushed into this process
//! global snapshot. In-process gateways receive updates immediately after the
//! account store is persisted; remote gateways poll the ingest endpoint on a
//! short interval. Inbound listeners consult this snapshot in addition to the
//! static `authentication:` table, and the pool resolves the authoritative
//! `credential_hash` from it instead of re-hashing the proxy username.

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    OnceLock,
};
use subtle::ConstantTimeEq;

/// Prefix of the randomly generated, single-display proxy password.
pub const PROXY_PASS_PREFIX: &str = "ps_";

/// Domain separator for the inbound password digest. The account store keeps
/// a keyed HMAC digest for at-rest protection; the ingest authorization feed
/// carries this domain-separated SHA-256 digest so gateways can verify the
/// proxy password without sharing the controller's HMAC key. A 256-bit random
/// password makes the digest non-enumerable even if a feed leaks.
const INBOUND_DIGEST_DOMAIN: &[u8] = b"meow-consumer-inbound\0";

/// Compute the digest carried by the ingest authorization feed and compared
/// in constant time by inbound listeners. Never log or persist the plaintext
/// proxy password alongside this value.
pub fn hash_inbound_proxy_pass(password: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(INBOUND_DIGEST_DOMAIN);
    hasher.update(password.as_bytes());
    hex::encode(hasher.finalize())
}

/// One authorized consumer credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerAuthEntry {
    /// Authoritative ledger identifier (`cred_<hex>`), no targeting suffix.
    pub credential_hash: String,
    /// Proxy username, equal to `credential_hash` for self-issued credentials.
    pub proxy_user: String,
    /// Domain-separated digest of the one-time proxy password.
    pub inbound_digest: String,
    #[serde(default)]
    pub disabled: bool,
}

/// Point-in-time authorization set pushed by the controller.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerAuthSnapshot {
    #[serde(default)]
    pub version: u64,
    #[serde(default)]
    pub issued_ts_ms: u64,
    #[serde(rename = "credentials", default)]
    pub entries: Vec<ConsumerAuthEntry>,
}

#[derive(Debug, Clone)]
struct State {
    snapshot: ConsumerAuthSnapshot,
    /// Remote gateway failed to refresh its authorization feed while
    /// `auth_fail_closed` is set: refuse consumer dials until a fresh sync.
    fail_closed: bool,
}

static CONSUMER_AUTH: OnceLock<RwLock<Option<State>>> = OnceLock::new();
static VERSION: AtomicU64 = AtomicU64::new(0);

fn cell() -> &'static RwLock<Option<State>> {
    CONSUMER_AUTH.get_or_init(|| RwLock::new(None))
}

/// Install a fresh authorization snapshot, or disable consumer auth with
/// `None`. Always clears any previous `fail_closed` marker on success.
pub fn set_consumer_auth(snapshot: Option<ConsumerAuthSnapshot>) {
    let state = snapshot.map(|snapshot| {
        VERSION.fetch_max(snapshot.version, Ordering::Relaxed);
        State {
            snapshot,
            fail_closed: false,
        }
    });
    *cell().write() = state;
}

/// Mark the current snapshot as stale after a failed remote refresh. When
/// `fail_closed` is true, consumer dials (and inbound consumer auth) are
/// refused until the next successful sync. When false, the last known set is
/// retained for availability.
pub fn set_consumer_auth_failed(fail_closed: bool) {
    let mut guard = cell().write();
    if let Some(state) = guard.as_mut() {
        state.fail_closed = fail_closed;
    } else if fail_closed {
        *guard = Some(State {
            snapshot: ConsumerAuthSnapshot::default(),
            fail_closed: true,
        });
    }
}

/// Monotonic authorization version issued by the controller, for diagnostics.
pub fn consumer_auth_version() -> u64 {
    VERSION.load(Ordering::Relaxed)
}

/// Whether the consumer authorization gate is active and healthy.
pub fn consumer_auth_enabled() -> bool {
    cell()
        .read()
        .as_ref()
        .is_some_and(|state| !state.fail_closed)
}

/// Whether a remote gateway is refusing consumer traffic after a stale feed.
pub fn consumer_auth_fail_closed() -> bool {
    cell()
        .read()
        .as_ref()
        .is_some_and(|state| state.fail_closed)
}

/// Longest-prefix lookup of an active credential in the authorization set.
/// `proxy_user` may carry a targeting suffix such as `cred_<hex>-region-us`;
/// the leading `cred_<hex>` segment must match an entry exactly.
fn matching_entries(proxy_user: &str) -> Vec<ConsumerAuthEntry> {
    let guard = cell().read();
    let Some(state) = guard.as_ref().filter(|s| !s.fail_closed) else {
        return Vec::new();
    };
    let mut matches: Vec<&ConsumerAuthEntry> = state
        .snapshot
        .entries
        .iter()
        .filter(|entry| {
            !entry.disabled
                && (proxy_user == entry.proxy_user
                    || proxy_user
                        .strip_prefix(&entry.proxy_user)
                        .is_some_and(|rest| rest.starts_with('-')))
        })
        .collect();
    matches.sort_by_key(|a| std::cmp::Reverse(a.proxy_user.len()));
    matches.into_iter().cloned().collect()
}

/// Resolve the authoritative `credential_hash` from a proxy username that may
/// include a targeting suffix. Returns `None` when consumer authorization is
/// disabled or the credential is absent/revoked.
pub fn resolve_credential_hash(proxy_user: &str) -> Option<String> {
    matching_entries(proxy_user)
        .into_iter()
        .next()
        .map(|entry| entry.credential_hash)
}

/// Verify a proxy password against the active authorization set and return
/// the authoritative `credential_hash` on success. Uses constant-time digest
/// comparison and checks every longest-prefix match so no match is short-
/// circuited by username ordering.
pub fn verify_consumer_auth(proxy_user: &str, proxy_pass: &str) -> Option<String> {
    let entries = matching_entries(proxy_user);
    if entries.is_empty() {
        return None;
    }
    let digest = hash_inbound_proxy_pass(proxy_pass);
    let digest_bytes = digest.as_bytes();
    let mut matched = None;
    for entry in entries {
        if bool::from(entry.inbound_digest.as_bytes().ct_eq(digest_bytes)) {
            matched = Some(entry.credential_hash);
        }
    }
    matched
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(user: &str, password: &str) -> ConsumerAuthEntry {
        ConsumerAuthEntry {
            credential_hash: user.to_owned(),
            proxy_user: user.to_owned(),
            inbound_digest: hash_inbound_proxy_pass(password),
            disabled: false,
        }
    }

    #[test]
    fn longest_prefix_resolution_and_constant_time_verification() {
        set_consumer_auth(None);
        assert!(!consumer_auth_enabled());
        assert!(resolve_credential_hash("cred_aaaa").is_none());

        let mut entries = vec![entry("cred_aaaa", "ps_secret")];
        entries.push(entry("cred_aaaabbbb", "ps_longer"));
        set_consumer_auth(Some(ConsumerAuthSnapshot {
            version: 3,
            issued_ts_ms: 100,
            entries,
        }));
        assert!(consumer_auth_enabled());
        assert_eq!(consumer_auth_version(), 3);
        assert_eq!(
            resolve_credential_hash("cred_aaaa-region-us"),
            Some("cred_aaaa".into())
        );
        assert_eq!(
            resolve_credential_hash("cred_aaaabbbb-region-eu-session-s1"),
            Some("cred_aaaabbbb".into())
        );
        assert_eq!(
            verify_consumer_auth("cred_aaaa-region-us", "ps_secret"),
            Some("cred_aaaa".into())
        );
        assert_eq!(
            verify_consumer_auth("cred_aaaabbbb", "ps_longer"),
            Some("cred_aaaabbbb".into())
        );
        assert!(verify_consumer_auth("cred_aaaa", "ps_longer").is_none());
        assert!(resolve_credential_hash("cred_aaaacccc").is_none());

        set_consumer_auth_failed(true);
        assert!(consumer_auth_fail_closed());
        assert!(!consumer_auth_enabled());
        assert!(verify_consumer_auth("cred_aaaa", "ps_secret").is_none());
        set_consumer_auth(None);
        assert!(!consumer_auth_fail_closed());
    }
}
