//! CP-01: instance registry and health state machine (spec §4).
//!
//! An instance is any reachable meow `external-controller`. The registry is
//! transport-agnostic: `direct` mode polls the controller over HTTPS, while
//! `agent` mode receives an outbound heartbeat from a side-car agent. Both
//! feed the same [`Instance`] record and the same state machine.
//!
//! States: `unknown → online → degraded → offline`.
//! - `online` requires a fresh heartbeat (within `heartbeat_ttl`).
//! - `degraded` means the heartbeat is fresh but a health probe failed.
//! - `offline` is entered when the heartbeat TTL expires.
//!
//! Only `online` instances are eligible for bulk operations unless a caller
//! explicitly overrides the filter. All timestamps are caller-supplied Unix
//! milliseconds so the logic is deterministic and unit-testable without a
//! wall clock.

use std::sync::Arc;

use dashmap::DashMap;
use serde::{Deserialize, Serialize};

/// How the control plane reaches an instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// Control plane calls the instance's `external-controller` directly.
    Direct,
    /// A side-car agent pushes heartbeats/commands over an outbound channel.
    Agent,
}

/// Health state of an instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InstanceState {
    /// Registered but never heard from.
    Unknown,
    /// Fresh heartbeat, no failing probe.
    Online,
    /// Fresh heartbeat, but a recent health probe failed.
    Degraded,
    /// Heartbeat TTL expired.
    Offline,
}

/// Coarse tags used to group instances for rollouts and bulk operations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceTags {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

/// Payload accepted by `POST /api/v1/instances`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterInstance {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub tags: InstanceTags,
    pub transport: Transport,
    /// Base URL of the controller (direct) or agent endpoint.
    pub endpoint: String,
    #[serde(default)]
    pub controller_version: String,
    #[serde(default)]
    pub config_version: String,
}

/// Metrics carried by a heartbeat.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    #[serde(default)]
    pub controller_version: String,
    #[serde(default)]
    pub config_version: String,
    #[serde(default)]
    pub uptime_secs: u64,
    #[serde(default)]
    pub active_connections: u64,
}

/// Full instance record returned by the API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instance {
    pub id: String,
    pub name: String,
    pub tags: InstanceTags,
    pub transport: Transport,
    pub endpoint: String,
    pub controller_version: String,
    pub config_version: String,
    pub state: InstanceState,
    /// Unix milliseconds of the last heartbeat (or registration).
    pub last_seen_ms: u64,
    /// Why the instance is degraded, if it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub degraded_reason: Option<String>,
}

/// Result of a TTL sweep: instances that transitioned to `offline`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SweepResult {
    pub id: String,
    pub previous: InstanceState,
}

/// In-memory instance registry. `DashMap` keeps reads lock-free; all state
/// transitions are short and take a single entry guard.
#[derive(Debug, Default)]
pub struct InstanceRegistry {
    instances: DashMap<String, Instance>,
    /// P2-2 authoritative edge ownership + versioned owner agreements.
    ownership: crate::ownership::EdgeOwnershipStore,
}

impl InstanceRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Edge ownership/agreement store hosted by the registry (P2-2).
    pub fn ownership(&self) -> &crate::ownership::EdgeOwnershipStore {
        &self.ownership
    }

    /// Register a new instance in `unknown` state. Re-registering an existing
    /// id refreshes its metadata but deliberately does NOT reset a live
    /// heartbeat or state — a duplicate registration is idempotent.
    pub fn register(&self, input: RegisterInstance, now_ms: u64) -> Instance {
        if let Some(mut entry) = self.instances.get_mut(&input.id) {
            entry.name = input.name;
            entry.tags = input.tags;
            entry.transport = input.transport;
            entry.endpoint = input.endpoint;
            if !input.controller_version.is_empty() {
                entry.controller_version = input.controller_version;
            }
            if !input.config_version.is_empty() {
                entry.config_version = input.config_version;
            }
            return entry.clone();
        }
        let instance = Instance {
            id: input.id,
            name: input.name,
            tags: input.tags,
            transport: input.transport,
            endpoint: input.endpoint,
            controller_version: input.controller_version,
            config_version: input.config_version,
            state: InstanceState::Unknown,
            last_seen_ms: now_ms,
            degraded_reason: None,
        };
        self.instances.insert(instance.id.clone(), instance.clone());
        instance
    }

    /// Remove an instance. Admin-only at the HTTP layer.
    pub fn remove(&self, id: &str) -> Option<Instance> {
        self.instances.remove(id).map(|(_, v)| v)
    }

    /// Apply a heartbeat: refresh `last_seen`, update versions, and move to
    /// `online` (clearing any degraded reason). An `offline` instance revives
    /// to `online` on a fresh heartbeat. Returns `None` for an unknown id.
    pub fn heartbeat(&self, id: &str, hb: Heartbeat, now_ms: u64) -> Option<Instance> {
        let mut entry = self.instances.get_mut(id)?;
        entry.last_seen_ms = now_ms;
        if !hb.controller_version.is_empty() {
            entry.controller_version = hb.controller_version;
        }
        if !hb.config_version.is_empty() {
            entry.config_version = hb.config_version;
        }
        entry.state = InstanceState::Online;
        entry.degraded_reason = None;
        Some(entry.clone())
    }

    /// Mark a fresh instance `degraded` after a failed health probe. A stale
    /// (already TTL-expired) heartbeat is not upgraded to degraded; callers
    /// should sweep first. Returns `None` for an unknown id.
    pub fn mark_degraded(
        &self,
        id: &str,
        reason: impl Into<String>,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Option<Instance> {
        let mut entry = self.instances.get_mut(id)?;
        if now_ms.saturating_sub(entry.last_seen_ms) > ttl_ms {
            return None;
        }
        entry.state = InstanceState::Degraded;
        entry.degraded_reason = Some(reason.into());
        Some(entry.clone())
    }

    /// Move instances whose heartbeat is older than `ttl_ms` to `offline`.
    /// `unknown` instances are included: a registration that never heartbeats
    /// must eventually age out. Returns the transitions for auditing/alerts.
    pub fn sweep(&self, ttl_ms: u64, now_ms: u64) -> Vec<SweepResult> {
        let mut out = Vec::new();
        for mut entry in self.instances.iter_mut() {
            let stale = now_ms.saturating_sub(entry.last_seen_ms) > ttl_ms;
            if stale && entry.state != InstanceState::Offline {
                let previous = entry.state;
                entry.state = InstanceState::Offline;
                entry.degraded_reason = None;
                out.push(SweepResult {
                    id: entry.id.clone(),
                    previous,
                });
            }
        }
        out
    }

    pub fn get(&self, id: &str) -> Option<Instance> {
        self.instances.get(id).map(|e| e.clone())
    }

    /// Snapshot sorted by id for stable API output.
    pub fn list(&self) -> Vec<Instance> {
        let mut out: Vec<Instance> = self.instances.iter().map(|e| e.clone()).collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Instances eligible for bulk operations: only `online` by default.
    pub fn eligible(&self, include_degraded: bool) -> Vec<Instance> {
        let mut out: Vec<Instance> = self
            .instances
            .iter()
            .map(|e| e.clone())
            .filter(|i| {
                i.state == InstanceState::Online
                    || (include_degraded && i.state == InstanceState::Degraded)
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    pub fn len(&self) -> usize {
        self.instances.len()
    }

    pub fn is_empty(&self) -> bool {
        self.instances.is_empty()
    }
}

/// Shared registry handle used by the HTTP layer.
pub type SharedRegistry = Arc<InstanceRegistry>;

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(id: &str) -> RegisterInstance {
        RegisterInstance {
            id: id.into(),
            name: format!("{id}-name"),
            tags: InstanceTags::default(),
            transport: Transport::Direct,
            endpoint: "https://127.0.0.1:9090".into(),
            controller_version: String::new(),
            config_version: String::new(),
        }
    }

    #[test]
    fn lifecycle_unknown_online_degraded_offline() {
        let r = InstanceRegistry::new();
        let i = r.register(reg("a"), 1000);
        assert_eq!(i.state, InstanceState::Unknown);

        let i = r.heartbeat("a", Heartbeat::default(), 2000).unwrap();
        assert_eq!(i.state, InstanceState::Online);
        assert_eq!(i.last_seen_ms, 2000);

        let i = r
            .mark_degraded("a", "node delay spike", 2500, 10_000)
            .unwrap();
        assert_eq!(i.state, InstanceState::Degraded);
        assert_eq!(i.degraded_reason.as_deref(), Some("node delay spike"));

        // Fresh heartbeat clears degraded.
        let i = r.heartbeat("a", Heartbeat::default(), 3000).unwrap();
        assert_eq!(i.state, InstanceState::Online);
        assert!(i.degraded_reason.is_none());

        // TTL expiry moves to offline.
        let swept = r.sweep(10_000, 20_000);
        assert_eq!(swept.len(), 1);
        assert_eq!(swept[0].id, "a");
        assert_eq!(swept[0].previous, InstanceState::Online);
        assert_eq!(r.get("a").unwrap().state, InstanceState::Offline);
    }

    #[test]
    fn offline_instance_revives_on_heartbeat() {
        let r = InstanceRegistry::new();
        r.register(reg("b"), 1000);
        r.sweep(100, 2000);
        assert_eq!(r.get("b").unwrap().state, InstanceState::Offline);
        let i = r.heartbeat("b", Heartbeat::default(), 2100).unwrap();
        assert_eq!(i.state, InstanceState::Online);
    }

    #[test]
    fn re_register_is_idempotent_on_state() {
        let r = InstanceRegistry::new();
        r.register(reg("c"), 1000);
        r.heartbeat("c", Heartbeat::default(), 1500);
        let i = r.register(reg("c"), 9999);
        assert_eq!(i.state, InstanceState::Online, "state preserved");
        assert_eq!(i.last_seen_ms, 1500, "heartbeat not reset");
    }

    #[test]
    fn mark_degraded_rejects_stale_heartbeat() {
        let r = InstanceRegistry::new();
        r.register(reg("d"), 1000);
        r.heartbeat("d", Heartbeat::default(), 1500);
        assert!(r.mark_degraded("d", "late", 20_000, 1000).is_none());
        assert_eq!(r.get("d").unwrap().state, InstanceState::Online);
    }

    #[test]
    fn eligible_filters_by_state() {
        let r = InstanceRegistry::new();
        r.register(reg("on"), 1000);
        r.heartbeat("on", Heartbeat::default(), 1500);
        r.register(reg("deg"), 1000);
        r.heartbeat("deg", Heartbeat::default(), 1500);
        r.mark_degraded("deg", "probe failed", 1600, 10_000);
        r.register(reg("off"), 1000);

        let ids: Vec<_> = r.eligible(false).into_iter().map(|i| i.id).collect();
        assert_eq!(ids, vec!["on"]);
        let ids: Vec<_> = r.eligible(true).into_iter().map(|i| i.id).collect();
        assert_eq!(ids, vec!["deg", "on"]);
    }

    #[test]
    fn sweep_is_idempotent() {
        let r = InstanceRegistry::new();
        r.register(reg("e"), 1000);
        assert_eq!(r.sweep(100, 5000).len(), 1);
        assert!(r.sweep(100, 5000).is_empty(), "already offline");
    }
}
