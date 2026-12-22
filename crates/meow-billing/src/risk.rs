//! P2-3 risk guardrails: policy limits, identity graph and durable snapshots.
//!
//! The ledger enforces the numeric limits while it reserves and settles.
//! The identity graph is authoritative for same-subject detection: operators
//! link opaque identifiers (owners, edges, credential hashes, devices, shared
//! egress IPs and credential groups) to one subject. An identifier belongs to
//! exactly one subject; conflicts fail closed. No personal data is stored.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use serde::{Deserialize, Serialize};

/// Schema version of the durable identity snapshot.
pub const IDENTITY_SNAPSHOT_VERSION: u32 = 1;

/// Identifier namespaces accepted by the identity graph.
pub const IDENTITY_KINDS: &[&str] = &[
    "owner",
    "edge",
    "credential",
    "credential_group",
    "device",
    "egress_ip",
];

/// Configurable anti-abuse guardrails (P2-3). Defaults are generous production
/// values; every limit is integer and deterministic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RiskPolicy {
    /// Maximum provider points credited per edge per UTC day.
    pub per_edge_daily_credit_cap: i64,
    /// Maximum cumulative pre-dial hold per consumer account per UTC day.
    pub per_account_daily_reserve_cap: i64,
    /// Tunnels reporting more billable bytes than this are not settled.
    pub max_tunnel_billable_bytes: u64,
    /// Maximum concurrent open reservations (tunnels) per consumer account.
    pub max_concurrent_tunnels: usize,
    /// Sliding window for high-frequency same-pair settlement detection.
    pub velocity_window_ms: u64,
    /// Maximum settled events for one consumer→provider pair per window.
    pub max_settlements_per_window: usize,
    /// Sliding window for reciprocal (A→B and B→A) traffic detection.
    pub circular_window_ms: u64,
    /// Single-tunnel burst threshold; at or above this is not settled.
    pub burst_bytes_threshold: u64,
    /// Trust freeze for new accounts/edges; 0 disables pending credits.
    pub trust_freeze_ms: u64,
}

impl Default for RiskPolicy {
    fn default() -> Self {
        Self {
            per_edge_daily_credit_cap: 1_000_000,
            per_account_daily_reserve_cap: 1_000_000,
            max_tunnel_billable_bytes: 16 * 1024 * 1024 * 1024,
            max_concurrent_tunnels: 64,
            velocity_window_ms: 60_000,
            max_settlements_per_window: 30,
            circular_window_ms: 600_000,
            burst_bytes_threshold: 1024 * 1024 * 1024,
            trust_freeze_ms: 86_400_000,
        }
    }
}

impl RiskPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.per_edge_daily_credit_cap <= 0 {
            return Err("billing.risk.per_edge_daily_credit_cap must be positive".into());
        }
        if self.per_account_daily_reserve_cap <= 0 {
            return Err("billing.risk.per_account_daily_reserve_cap must be positive".into());
        }
        if self.max_tunnel_billable_bytes == 0 {
            return Err("billing.risk.max_tunnel_billable_bytes must be positive".into());
        }
        if self.max_concurrent_tunnels == 0 {
            return Err("billing.risk.max_concurrent_tunnels must be positive".into());
        }
        if self.velocity_window_ms == 0 || self.max_settlements_per_window == 0 {
            return Err("billing.risk velocity window and limit must be positive".into());
        }
        if self.circular_window_ms == 0 {
            return Err("billing.risk.circular_window_ms must be positive".into());
        }
        if self.burst_bytes_threshold == 0 {
            return Err("billing.risk.burst_bytes_threshold must be positive".into());
        }
        Ok(())
    }
}

/// UTC day bucket for daily caps.
pub fn utc_day(ts_ms: u64) -> u64 {
    ts_ms / 86_400_000
}

/// One identifier linked to an identity subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityLink {
    pub subject_id: String,
    pub kind: String,
    pub value: String,
    pub added_ts_ms: u64,
    pub added_by: String,
}

/// Durable identity graph snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySnapshot {
    pub version: u32,
    #[serde(default)]
    pub links: Vec<IdentityLink>,
}

impl Default for IdentitySnapshot {
    fn default() -> Self {
        Self {
            version: IDENTITY_SNAPSHOT_VERSION,
            links: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    Invalid(&'static str),
    Conflict,
    NotFound,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(msg) => f.write_str(msg),
            Self::Conflict => f.write_str("identifier is linked to another subject"),
            Self::NotFound => f.write_str("identity link not found"),
        }
    }
}

impl std::error::Error for IdentityError {}

fn validate_subject(subject_id: &str) -> Result<(), IdentityError> {
    if subject_id.is_empty()
        || subject_id.len() > 128
        || subject_id
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        Err(IdentityError::Invalid(
            "subject_id must be 1..=128 characters without whitespace",
        ))
    } else {
        Ok(())
    }
}

fn validate_kind(kind: &str) -> Result<(), IdentityError> {
    if IDENTITY_KINDS.contains(&kind) {
        Ok(())
    } else {
        Err(IdentityError::Invalid("unsupported identity kind"))
    }
}

fn validate_value(value: &str) -> Result<(), IdentityError> {
    if value.is_empty()
        || value.len() > 256
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        Err(IdentityError::Invalid(
            "identity value must be 1..=256 characters without whitespace",
        ))
    } else {
        Ok(())
    }
}

fn validate_actor(actor: &str) -> Result<(), IdentityError> {
    if actor.trim().is_empty() || actor.len() > 128 || actor.chars().any(char::is_control) {
        Err(IdentityError::Invalid(
            "actor must be 1..=128 printable characters",
        ))
    } else {
        Ok(())
    }
}

#[derive(Debug, Default)]
struct IdentityInner {
    /// `(kind, value)` is unique across subjects.
    links: BTreeMap<(String, String), IdentityLink>,
}

/// Thread-safe identity graph shared by the ledger and the admin API.
#[derive(Debug, Default)]
pub struct IdentityGraph {
    inner: RwLock<IdentityInner>,
}

impl IdentityGraph {
    pub fn new() -> Self {
        Self::default()
    }

    fn read(&self) -> RwLockReadGuard<'_, IdentityInner> {
        self.inner.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, IdentityInner> {
        self.inner.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Link an identifier to a subject. Idempotent for the same mapping; an
    /// identifier already owned by another subject is rejected.
    pub fn link(
        &self,
        subject_id: &str,
        kind: &str,
        value: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<IdentityLink, IdentityError> {
        validate_subject(subject_id)?;
        validate_kind(kind)?;
        validate_value(value)?;
        validate_actor(actor)?;
        let key = (kind.to_owned(), value.to_owned());
        let mut inner = self.write();
        if let Some(existing) = inner.links.get(&key) {
            if existing.subject_id == subject_id {
                return Ok(existing.clone());
            }
            return Err(IdentityError::Conflict);
        }
        let link = IdentityLink {
            subject_id: subject_id.to_owned(),
            kind: kind.to_owned(),
            value: value.to_owned(),
            added_ts_ms: ts_ms,
            added_by: actor.to_owned(),
        };
        inner.links.insert(key, link.clone());
        Ok(link)
    }

    /// Remove a mapping. The subject must match the current owner.
    pub fn unlink(
        &self,
        subject_id: &str,
        kind: &str,
        value: &str,
    ) -> Result<IdentityLink, IdentityError> {
        validate_subject(subject_id)?;
        validate_kind(kind)?;
        validate_value(value)?;
        let key = (kind.to_owned(), value.to_owned());
        let mut inner = self.write();
        match inner.links.get(&key) {
            Some(existing) if existing.subject_id == subject_id => {
                inner.links.remove(&key).ok_or(IdentityError::NotFound)
            }
            _ => Err(IdentityError::NotFound),
        }
    }

    pub fn list(&self) -> Vec<IdentityLink> {
        self.read().links.values().cloned().collect()
    }

    /// Subject an identifier belongs to, if linked.
    pub fn subject_of(&self, kind: &str, value: &str) -> Option<String> {
        self.read()
            .links
            .get(&(kind.to_owned(), value.to_owned()))
            .map(|l| l.subject_id.clone())
    }

    /// Filter subject-space keys for one credential: its linked subject (if
    /// any) plus the raw credential hash for legacy same-credential checks.
    fn consumer_keys(&self, credential_hash: &str) -> Vec<String> {
        let mut keys = vec![credential_hash.to_owned()];
        if let Some(subject) = self.subject_of("credential", credential_hash) {
            keys.push(subject);
        }
        keys
    }

    /// Filter subject-space keys for a provider edge: owner, edge and any
    /// linked subjects. Raw owner id keeps the P1 `credential == owner` guard.
    fn provider_keys(&self, owner_id: &str, edge_id: &str) -> Vec<String> {
        let mut keys = vec![owner_id.to_owned()];
        if let Some(subject) = self.subject_of("owner", owner_id) {
            keys.push(subject);
        }
        if let Some(subject) = self.subject_of("edge", edge_id) {
            keys.push(subject);
        }
        keys
    }

    /// Whether a consumer credential and an edge owner resolve to the same
    /// identity subject through the account/device/credential-group/egress-IP
    /// graph or the legacy `credential_hash == owner_id` rule.
    pub fn same_subject(&self, credential_hash: &str, owner_id: &str, edge_id: &str) -> bool {
        let consumer = self.consumer_keys(credential_hash);
        let provider = self.provider_keys(owner_id, edge_id);
        consumer.iter().any(|c| provider.contains(c))
    }

    /// Stable entity key for a consuming credential (linked subject, else raw
    /// credential hash) used for velocity/circular flow tracking.
    pub fn consumer_entity(&self, credential_hash: &str) -> String {
        self.subject_of("credential", credential_hash)
            .unwrap_or_else(|| credential_hash.to_owned())
    }

    /// Stable entity key for a providing owner (linked subject, else owner
    /// id) used for velocity/circular flow tracking.
    pub fn provider_entity(&self, owner_id: &str) -> String {
        self.subject_of("owner", owner_id)
            .unwrap_or_else(|| owner_id.to_owned())
    }

    pub fn snapshot(&self) -> IdentitySnapshot {
        let inner = self.read();
        IdentitySnapshot {
            version: IDENTITY_SNAPSHOT_VERSION,
            links: inner.links.values().cloned().collect(),
        }
    }

    /// Replace graph contents from a persisted snapshot. Invalid or
    /// unsupported snapshots fail closed.
    pub fn restore(&self, snapshot: IdentitySnapshot) -> Result<(), String> {
        if snapshot.version != IDENTITY_SNAPSHOT_VERSION {
            return Err(format!(
                "unsupported identity snapshot version {}",
                snapshot.version
            ));
        }
        let mut links = BTreeMap::new();
        for link in snapshot.links {
            validate_subject(&link.subject_id).map_err(|e| format!("identity subject: {e}"))?;
            validate_kind(&link.kind).map_err(|e| format!("identity kind: {e}"))?;
            validate_value(&link.value).map_err(|e| format!("identity value: {e}"))?;
            validate_actor(&link.added_by).map_err(|e| format!("identity actor: {e}"))?;
            let key = (link.kind.clone(), link.value.clone());
            if links.contains_key(&key) {
                return Err("duplicate identity identifier in snapshot".into());
            }
            links.insert(key, link);
        }
        let mut inner = self.write();
        inner.links = links;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CRED: &str = "cred_12345678";

    #[test]
    fn policy_validation_rejects_zero_limits() {
        assert!(RiskPolicy::default().validate().is_ok());
        let bad = RiskPolicy {
            max_concurrent_tunnels: 0,
            ..RiskPolicy::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn identity_graph_blocks_same_subject_across_identifier_kinds() {
        let graph = IdentityGraph::new();
        graph
            .link("subject-a", "owner", "owner-a", "op-1", 10)
            .unwrap();
        graph
            .link("subject-a", "credential", CRED, "op-1", 11)
            .unwrap();
        graph
            .link("subject-a", "device", "device-1", "op-1", 12)
            .unwrap();
        graph
            .link("subject-a", "egress_ip", "203.0.113.7", "op-1", 13)
            .unwrap();
        let edge = "ab".repeat(32);
        assert!(graph.same_subject(CRED, "owner-a", &edge));
        assert!(!graph.same_subject(CRED, "other-owner", &edge));
        // Linking the edge itself to the subject also blocks it.
        graph.link("subject-a", "edge", &edge, "op-1", 14).unwrap();
        assert!(graph.same_subject(CRED, "other-owner", &edge));

        // Linking the same identifier to a different subject conflicts.
        assert_eq!(
            graph.link("subject-b", "credential", CRED, "op-2", 14),
            Err(IdentityError::Conflict)
        );
        // A different credential is not linked to subject-a.
        assert!(!graph.same_subject("cred_99999999", "owner-a", &edge));
        // Legacy credential == owner still blocks without any links.
        assert!(graph.same_subject("owner-x", "owner-x", &edge));
    }

    #[test]
    fn unlink_and_snapshot_roundtrip() {
        let graph = IdentityGraph::new();
        graph
            .link("subject-a", "credential", CRED, "op-1", 10)
            .unwrap();
        graph
            .link("subject-a", "device", "dev-1", "op-1", 11)
            .unwrap();
        // Idempotent link keeps original metadata.
        assert_eq!(
            graph
                .link("subject-a", "credential", CRED, "op-2", 99)
                .unwrap()
                .added_by,
            "op-1"
        );
        let snap = graph.snapshot();
        let restored = IdentityGraph::new();
        restored.restore(snap.clone()).unwrap();
        assert_eq!(restored.snapshot(), snap);

        let removed = restored.unlink("subject-a", "device", "dev-1").unwrap();
        assert_eq!(removed.value, "dev-1");
        assert_eq!(
            restored.unlink("subject-a", "device", "dev-1"),
            Err(IdentityError::NotFound)
        );
        assert!(restored
            .restore(IdentitySnapshot {
                version: 99,
                links: Vec::new()
            })
            .is_err());
    }
}
