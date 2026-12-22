//! P2-2: authoritative edge ownership and versioned owner-consent agreements.
//!
//! `billing.edge_owners` used to be a static map handed straight to the
//! ledger. Ownership is now a registry concern: the CP-01
//! [`InstanceRegistry`](crate::registry::InstanceRegistry) owns the current
//! binding, the agreement version/acceptance timestamp and an append-only
//! change history. The ledger receives the same facts as effective-dated
//! spans and attributes provider credit at event time.
//!
//! An edge is dispatchable only while it has an active agreement. Revocation
//! is immediate (history keeps the actor, reason and timestamp); re-binding
//! afterwards starts a new agreement period. No personal data is stored here:
//! only opaque edge/owner identifiers and operator principal ids.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use serde::{Deserialize, Serialize};

/// Agreement version accepted by the current controller build. New versions
/// must be added to [`SUPPORTED_AGREEMENT_VERSIONS`] so persisted history
/// stays replayable.
pub const CURRENT_AGREEMENT_VERSION: &str = "residential-edge-v1";
/// Agreement versions this build accepts on bind.
pub const SUPPORTED_AGREEMENT_VERSIONS: &[&str] = &[CURRENT_AGREEMENT_VERSION];
/// Snapshot schema version for the durable ownership file.
pub const OWNERSHIP_SNAPSHOT_VERSION: u32 = 1;

/// Validation failure for a binding/revocation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnershipError {
    Invalid(&'static str),
    NotFound,
}

impl fmt::Display for OwnershipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(msg) => f.write_str(msg),
            Self::NotFound => f.write_str("edge ownership not found"),
        }
    }
}

impl std::error::Error for OwnershipError {}

/// Current owner agreement for one edge (active until `revoked_ts_ms`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeOwnership {
    pub edge_id: String,
    pub owner_id: String,
    pub agreement_version: String,
    pub accepted_ts_ms: u64,
    /// Operator principal that recorded the acceptance.
    pub accepted_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_ts_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_reason: Option<String>,
}

impl EdgeOwnership {
    /// Whether the agreement is currently in force.
    pub fn is_active(&self) -> bool {
        self.revoked_ts_ms.is_none()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnershipAction {
    /// First binding, re-acceptance of an agreement version, or re-bind after
    /// a revocation.
    Bind,
    /// Ownership moved from one owner id to another while active.
    Change,
    /// Agreement revoked; the edge is no longer dispatchable.
    Revoke,
}

/// One append-only ownership history record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnershipEvent {
    pub seq: u64,
    pub ts_ms: u64,
    pub actor: String,
    pub edge_id: String,
    pub action: OwnershipAction,
    /// New owner for `Bind`/`Change`; the revoked owner for `Revoke`.
    pub owner_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_owner_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agreement_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl OwnershipAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bind => "bind",
            Self::Change => "change",
            Self::Revoke => "revoke",
        }
    }
}

/// Durable snapshot of the ownership registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnershipSnapshot {
    pub version: u32,
    #[serde(default)]
    pub edges: Vec<EdgeOwnership>,
    #[serde(default)]
    pub history: Vec<OwnershipEvent>,
}

impl Default for OwnershipSnapshot {
    fn default() -> Self {
        Self {
            version: OWNERSHIP_SNAPSHOT_VERSION,
            edges: Vec::new(),
            history: Vec::new(),
        }
    }
}

pub fn validate_edge_id(edge_id: &str) -> Result<(), OwnershipError> {
    if edge_id.len() == 64
        && edge_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(OwnershipError::Invalid(
            "edge_id must be 64 lowercase hex characters",
        ))
    }
}

pub fn validate_owner_id(owner_id: &str) -> Result<(), OwnershipError> {
    if owner_id.is_empty()
        || owner_id.len() > 128
        || owner_id
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        Err(OwnershipError::Invalid(
            "owner_id must be 1..=128 characters without whitespace",
        ))
    } else {
        Ok(())
    }
}

pub fn validate_agreement_version(version: &str) -> Result<(), OwnershipError> {
    if SUPPORTED_AGREEMENT_VERSIONS.contains(&version) {
        Ok(())
    } else {
        Err(OwnershipError::Invalid("unsupported agreement_version"))
    }
}

fn validate_actor(actor: &str) -> Result<(), OwnershipError> {
    if actor.trim().is_empty() || actor.len() > 128 || actor.chars().any(char::is_control) {
        Err(OwnershipError::Invalid(
            "actor must be 1..=128 printable characters",
        ))
    } else {
        Ok(())
    }
}

fn validate_reason(reason: &str) -> Result<(), OwnershipError> {
    if reason.trim().is_empty() || reason.len() > 512 || reason.chars().any(char::is_control) {
        Err(OwnershipError::Invalid(
            "reason must be 1..=512 printable characters",
        ))
    } else {
        Ok(())
    }
}

#[derive(Debug, Default)]
struct Inner {
    edges: BTreeMap<String, EdgeOwnership>,
    history: Vec<OwnershipEvent>,
    next_seq: u64,
}

/// Thread-safe edge ownership store embedded in `InstanceRegistry`.
#[derive(Debug, Default)]
pub struct EdgeOwnershipStore {
    inner: RwLock<Inner>,
}

impl EdgeOwnershipStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn read(&self) -> RwLockReadGuard<'_, Inner> {
        self.inner.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Inner> {
        self.inner.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Bind or reassign an edge owner, recording a versioned agreement
    /// acceptance at `ts_ms`. Repeating the same active binding is a no-op.
    pub fn bind(
        &self,
        edge_id: &str,
        owner_id: &str,
        agreement_version: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<EdgeOwnership, OwnershipError> {
        validate_edge_id(edge_id)?;
        validate_owner_id(owner_id)?;
        validate_agreement_version(agreement_version)?;
        validate_actor(actor)?;
        let mut inner = self.write();
        let previous = inner.edges.get(edge_id).cloned();
        if let Some(prev) = &previous {
            if prev.is_active()
                && prev.owner_id == owner_id
                && prev.agreement_version == agreement_version
            {
                return Ok(prev.clone());
            }
        }
        let action = match &previous {
            Some(prev) if prev.is_active() && prev.owner_id != owner_id => OwnershipAction::Change,
            _ => OwnershipAction::Bind,
        };
        let record = EdgeOwnership {
            edge_id: edge_id.to_owned(),
            owner_id: owner_id.to_owned(),
            agreement_version: agreement_version.to_owned(),
            accepted_ts_ms: ts_ms,
            accepted_by: actor.to_owned(),
            revoked_ts_ms: None,
            revoked_by: None,
            revoke_reason: None,
        };
        let seq = inner.next_seq;
        inner.next_seq += 1;
        inner.edges.insert(edge_id.to_owned(), record.clone());
        inner.history.push(OwnershipEvent {
            seq,
            ts_ms,
            actor: actor.to_owned(),
            edge_id: edge_id.to_owned(),
            action,
            owner_id: owner_id.to_owned(),
            previous_owner_id: previous.map(|p| p.owner_id),
            agreement_version: Some(agreement_version.to_owned()),
            reason: None,
        });
        Ok(record)
    }

    /// Revoke an active agreement at `ts_ms`. Revoking an already revoked or
    /// unknown edge is an error only for the latter (already revoked is
    /// idempotent).
    pub fn revoke(
        &self,
        edge_id: &str,
        actor: &str,
        reason: &str,
        ts_ms: u64,
    ) -> Result<EdgeOwnership, OwnershipError> {
        validate_edge_id(edge_id)?;
        validate_actor(actor)?;
        validate_reason(reason)?;
        let mut inner = self.write();
        let Some(current) = inner.edges.get(edge_id).cloned() else {
            return Err(OwnershipError::NotFound);
        };
        if !current.is_active() {
            return Ok(current);
        }
        let updated = EdgeOwnership {
            revoked_ts_ms: Some(ts_ms),
            revoked_by: Some(actor.to_owned()),
            revoke_reason: Some(reason.to_owned()),
            ..current.clone()
        };
        let seq = inner.next_seq;
        inner.next_seq += 1;
        inner.edges.insert(edge_id.to_owned(), updated.clone());
        inner.history.push(OwnershipEvent {
            seq,
            ts_ms,
            actor: actor.to_owned(),
            edge_id: edge_id.to_owned(),
            action: OwnershipAction::Revoke,
            owner_id: current.owner_id,
            previous_owner_id: None,
            agreement_version: Some(current.agreement_version),
            reason: Some(reason.to_owned()),
        });
        Ok(updated)
    }

    pub fn get(&self, edge_id: &str) -> Option<EdgeOwnership> {
        self.read().edges.get(edge_id).cloned()
    }

    /// Every current record (active and revoked), ordered by edge id.
    pub fn list(&self) -> Vec<EdgeOwnership> {
        self.read().edges.values().cloned().collect()
    }

    /// Edges with an active agreement — the only dispatchable set.
    pub fn authorized(&self) -> Vec<EdgeOwnership> {
        self.read()
            .edges
            .values()
            .filter(|e| e.is_active())
            .cloned()
            .collect()
    }

    pub fn history(&self, edge_id: &str) -> Vec<OwnershipEvent> {
        self.read()
            .history
            .iter()
            .filter(|e| e.edge_id == edge_id)
            .cloned()
            .collect()
    }

    pub fn all_history(&self) -> Vec<OwnershipEvent> {
        self.read().history.clone()
    }

    /// Owner attributed at `ts_ms`, replaying `Bind`/`Change`/`Revoke`
    /// events whose timestamp is at or before `ts_ms`.
    pub fn owner_at(&self, edge_id: &str, ts_ms: u64) -> Option<String> {
        let inner = self.read();
        let mut owner = None;
        for event in inner
            .history
            .iter()
            .filter(|e| e.edge_id == edge_id && e.ts_ms <= ts_ms)
        {
            match event.action {
                OwnershipAction::Bind | OwnershipAction::Change => {
                    owner = Some(event.owner_id.clone());
                }
                OwnershipAction::Revoke => owner = None,
            }
        }
        owner
    }

    pub fn snapshot(&self) -> OwnershipSnapshot {
        let inner = self.read();
        OwnershipSnapshot {
            version: OWNERSHIP_SNAPSHOT_VERSION,
            edges: inner.edges.values().cloned().collect(),
            history: inner.history.clone(),
        }
    }

    /// Replace the store contents with a persisted snapshot (controller
    /// startup). Invalid or unsupported snapshots fail closed.
    pub fn restore(&self, snapshot: OwnershipSnapshot) -> Result<(), String> {
        if snapshot.version != OWNERSHIP_SNAPSHOT_VERSION {
            return Err(format!(
                "unsupported ownership snapshot version {}",
                snapshot.version
            ));
        }
        for edge in &snapshot.edges {
            validate_edge_id(&edge.edge_id).map_err(|e| format!("ownership edge: {e}"))?;
            validate_owner_id(&edge.owner_id).map_err(|e| format!("ownership owner: {e}"))?;
            validate_agreement_version(&edge.agreement_version)
                .map_err(|e| format!("ownership agreement: {e}"))?;
            validate_actor(&edge.accepted_by).map_err(|e| format!("ownership actor: {e}"))?;
        }
        let mut edges = BTreeMap::new();
        for edge in snapshot.edges {
            edges.insert(edge.edge_id.clone(), edge);
        }
        let mut history = snapshot.history;
        history.sort_by_key(|event| event.seq);
        let mut next_seq = 0;
        for event in &history {
            validate_edge_id(&event.edge_id).map_err(|e| format!("ownership history: {e}"))?;
            next_seq = next_seq.max(event.seq + 1);
        }
        let mut inner = self.write();
        inner.edges = edges;
        inner.history = history;
        inner.next_seq = next_seq;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EDGE: &str = "abababababababababababababababababababababababababababababababab";
    const EDGE2: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

    #[test]
    fn bind_validates_inputs_and_agreement_version() {
        let store = EdgeOwnershipStore::new();
        assert_eq!(
            store.bind("not-hex", "owner-a", CURRENT_AGREEMENT_VERSION, "op-1", 10),
            Err(OwnershipError::Invalid(
                "edge_id must be 64 lowercase hex characters"
            ))
        );
        assert_eq!(
            store.bind(EDGE, " ", CURRENT_AGREEMENT_VERSION, "op-1", 10),
            Err(OwnershipError::Invalid(
                "owner_id must be 1..=128 characters without whitespace"
            ))
        );
        assert_eq!(
            store.bind(EDGE, "owner-a", "unknown-v0", "op-1", 10),
            Err(OwnershipError::Invalid("unsupported agreement_version"))
        );
        assert!(store
            .bind(EDGE, "owner-a", CURRENT_AGREEMENT_VERSION, "op-1", 10)
            .is_ok());
    }

    #[test]
    fn bind_change_revoke_history_and_event_time_attribution() {
        let store = EdgeOwnershipStore::new();
        let first = store
            .bind(EDGE, "owner-a", CURRENT_AGREEMENT_VERSION, "op-1", 100)
            .unwrap();
        assert_eq!(first.accepted_ts_ms, 100);
        assert_eq!(first.accepted_by, "op-1");
        assert!(first.is_active());

        // Identical active bind is idempotent (no extra history).
        let again = store
            .bind(EDGE, "owner-a", CURRENT_AGREEMENT_VERSION, "op-2", 110)
            .unwrap();
        assert_eq!(again, first);
        assert_eq!(store.all_history().len(), 1);

        // Reassignment records Change with the previous owner.
        let changed = store
            .bind(EDGE, "owner-b", CURRENT_AGREEMENT_VERSION, "op-2", 200)
            .unwrap();
        assert_eq!(changed.owner_id, "owner-b");
        let history = store.history(EDGE);
        assert_eq!(history.len(), 2);
        assert_eq!(history[1].action, OwnershipAction::Change);
        assert_eq!(history[1].previous_owner_id.as_deref(), Some("owner-a"));

        // Revocation records actor/reason and clears authorization.
        let revoked = store.revoke(EDGE, "op-3", "owner request", 300).unwrap();
        assert!(!revoked.is_active());
        assert_eq!(revoked.revoked_by.as_deref(), Some("op-3"));
        assert_eq!(revoked.revoke_reason.as_deref(), Some("owner request"));
        assert!(store.authorized().is_empty());
        assert_eq!(store.revoke(EDGE, "op-3", "again", 400).unwrap(), revoked);
        assert_eq!(store.history(EDGE).len(), 3);
        assert_eq!(
            store.revoke(EDGE2, "op-3", "missing", 400),
            Err(OwnershipError::NotFound)
        );

        // Event-time attribution.
        assert_eq!(store.owner_at(EDGE, 99), None);
        assert_eq!(store.owner_at(EDGE, 100).as_deref(), Some("owner-a"));
        assert_eq!(store.owner_at(EDGE, 199).as_deref(), Some("owner-a"));
        assert_eq!(store.owner_at(EDGE, 200).as_deref(), Some("owner-b"));
        assert_eq!(store.owner_at(EDGE, 300), None);
    }

    #[test]
    fn snapshot_restore_roundtrips_history_and_sequence() {
        let store = EdgeOwnershipStore::new();
        store
            .bind(EDGE, "owner-a", CURRENT_AGREEMENT_VERSION, "op-1", 100)
            .unwrap();
        store.revoke(EDGE, "op-2", "rotation", 200).unwrap();
        let snapshot = store.snapshot();

        let restored = EdgeOwnershipStore::new();
        restored.restore(snapshot.clone()).unwrap();
        assert_eq!(restored.snapshot(), snapshot);
        assert_eq!(restored.owner_at(EDGE, 150).as_deref(), Some("owner-a"));
        assert!(restored.owner_at(EDGE, 250).is_none());

        // Sequences continue after restore.
        let next = restored
            .bind(EDGE, "owner-c", CURRENT_AGREEMENT_VERSION, "op-3", 300)
            .unwrap();
        assert_eq!(next.owner_id, "owner-c");
        assert_eq!(restored.history(EDGE).last().unwrap().seq, 2);

        let bad = OwnershipSnapshot {
            version: 999,
            ..OwnershipSnapshot::default()
        };
        assert!(restored.restore(bad).is_err());
    }
}
