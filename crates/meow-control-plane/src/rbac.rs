//! SEC-03: control-plane RBAC (spec §8).
//!
//! Three roles, strictly ordered: `viewer < operator < admin`.
//! - `viewer`: read-only (`GET`) access.
//! - `operator`: read + every mutating action (register, heartbeat, config
//!   rollout, bulk operations) — all audited.
//! - `admin`: operator + administrative actions (remove instance, manage
//!   principals, query the audit log).
//!
//! A [`Principal`] carries a role and is bound to a Bearer token via a SHA-256
//! digest in [`AuthStore`]. Token comparison is constant-time (`subtle`), and
//! neither the token nor its digest is ever logged or returned by the API.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Control-plane role, ordered from least to most privileged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Operator,
    Admin,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    /// Whether this role satisfies the required minimum.
    pub fn satisfies(self, required: Self) -> bool {
        self >= required
    }
}

/// An authenticated control-plane caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub id: String,
    pub name: String,
    pub role: Role,
}

/// Error returned when a token is unknown or a role check fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// No/invalid Bearer token.
    Unauthorized,
    /// Authenticated but insufficient role.
    Forbidden,
}

/// SHA-256 of a token (32 bytes), used as the lookup key.
pub type TokenHash = [u8; 32];

/// Compute the lookup digest of a Bearer token.
pub fn hash_token(token: &str) -> TokenHash {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// In-memory map from token digest to principal. Secrets (the raw tokens)
/// are never stored — only their digests.
#[derive(Debug, Default)]
pub struct AuthStore {
    by_hash: HashMap<TokenHash, Principal>,
}

impl AuthStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add or replace a principal, storing only its token digest.
    pub fn insert(&mut self, token: &str, principal: Principal) {
        self.by_hash.insert(hash_token(token), principal);
    }

    /// Resolve a Bearer token to a principal. Every stored digest is compared
    /// in constant time so lookup does not early-exit on a prefix match.
    pub fn authenticate(&self, token: &str) -> Option<Principal> {
        let presented = hash_token(token);
        let mut found: Option<&Principal> = None;
        for (stored, principal) in &self.by_hash {
            if bool::from(stored.ct_eq(&presented)) {
                found = Some(principal);
            }
        }
        found.cloned()
    }

    pub fn len(&self) -> usize {
        self.by_hash.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(role: Role) -> Principal {
        Principal {
            id: "p1".into(),
            name: "alice".into(),
            role,
        }
    }

    #[test]
    fn role_ordering() {
        assert!(Role::Operator.satisfies(Role::Viewer));
        assert!(Role::Admin.satisfies(Role::Operator));
        assert!(!Role::Viewer.satisfies(Role::Operator));
        assert!(!Role::Operator.satisfies(Role::Admin));
    }

    #[test]
    fn authenticate_by_token_digest() {
        let mut store = AuthStore::new();
        store.insert("secret-token", principal(Role::Operator));
        let found = store.authenticate("secret-token").unwrap();
        assert_eq!(found.role, Role::Operator);
        assert_eq!(found.name, "alice");
        assert!(store.authenticate("wrong").is_none());
    }

    #[test]
    fn token_digest_is_not_the_raw_token() {
        let hash = hash_token("secret-token");
        assert_ne!(
            hash.as_slice(),
            b"secret-token",
            "raw token must never be stored verbatim"
        );
    }

    #[test]
    fn replacement_updates_principal() {
        let mut store = AuthStore::new();
        store.insert("t", principal(Role::Viewer));
        store.insert("t", principal(Role::Admin));
        assert_eq!(store.authenticate("t").unwrap().role, Role::Admin);
        assert_eq!(store.len(), 1);
    }
}
