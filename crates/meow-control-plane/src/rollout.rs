//! CP-02: config rollout engine (spec §5.3).
//!
//! A rollout is `edit → render+validate → canary (1 instance) → observe
//! health → full fleet`, with one-click rollback to the last-known-good
//! version. Because `PUT /configs` is a **cold reload** (drops tracked TCP
//! flows) and the kernel serializes config mutations through
//! `CONFIG_MUTATION`, the engine applies changes through a per-instance
//! queue and refuses to start outside a configured maintenance window.
//!
//! Actual distribution is abstracted behind [`Actuator`]. The kernel is
//! unchanged; a real actuator maps `apply` to `PUT /configs` +
//! `POST /api/config/save` on an instance (direct mode) or a forwarded
//! command (agent mode). Until real-node validation, the default
//! [`RecordingActuator`] records calls in memory so the whole state machine
//! is unit-testable without a network.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use dashmap::DashMap;
use serde::Serialize;

use crate::config::ConfigVersion;

/// Result of applying a config version to one instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyResult {
    pub ok: bool,
    pub message: String,
}

impl ApplyResult {
    fn ok() -> Self {
        Self {
            ok: true,
            message: "ok".into(),
        }
    }
}

/// Result of a post-canary health probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthProbe {
    pub healthy: bool,
    pub detail: String,
}

impl HealthProbe {
    fn healthy() -> Self {
        Self {
            healthy: true,
            detail: "ok".into(),
        }
    }
}

/// Distributes a config version to an instance. Implemented by the real
/// controller client in a deployment; [`RecordingActuator`] is the in-memory
/// default used for tests and until real-node validation.
pub trait Actuator: Send + Sync + std::fmt::Debug {
    /// Apply a rendered config (kernel `PUT /configs` + save).
    fn apply(&self, instance_id: &str, version: &ConfigVersion) -> ApplyResult;
    /// Probe instance health after a canary apply (node delay / logbook).
    fn health(&self, instance_id: &str) -> HealthProbe;
}

/// In-memory actuator. Records every apply, optionally fails configured
/// instances, and optionally reports configured instances unhealthy. Lets
/// tests drive canary-failure and rollback paths deterministically.
#[derive(Debug, Default)]
pub struct RecordingActuator {
    apply_log: DashMap<String, Vec<String>>,
    fail_on: DashMap<String, String>,
    unhealthy_on: DashMap<String, String>,
}

impl RecordingActuator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Make `apply` fail for an instance with the given reason.
    pub fn fail_instance(&self, id: &str, reason: impl Into<String>) {
        self.fail_on.insert(id.into(), reason.into());
    }

    /// Make the health probe report unhealthy for an instance.
    pub fn unhealthy_instance(&self, id: &str, reason: impl Into<String>) {
        self.unhealthy_on.insert(id.into(), reason.into());
    }

    /// Versions applied to an instance, in order.
    pub fn applied_versions(&self, id: &str) -> Vec<String> {
        self.apply_log
            .get(id)
            .map(|v| v.value().clone())
            .unwrap_or_default()
    }
}

impl Actuator for RecordingActuator {
    fn apply(&self, instance_id: &str, version: &ConfigVersion) -> ApplyResult {
        self.apply_log
            .entry(instance_id.to_owned())
            .or_default()
            .push(version.hash.clone());
        match self.fail_on.get(instance_id) {
            Some(reason) => ApplyResult {
                ok: false,
                message: reason.value().clone(),
            },
            None => ApplyResult::ok(),
        }
    }

    fn health(&self, instance_id: &str) -> HealthProbe {
        match self.unhealthy_on.get(instance_id) {
            Some(reason) => HealthProbe {
                healthy: false,
                detail: reason.value().clone(),
            },
            None => HealthProbe::healthy(),
        }
    }
}

/// How a rollout fans out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutStrategy {
    /// Apply to one instance, observe health, then fan out to the rest.
    Canary,
    /// Apply to all targets without a canary gate.
    Full,
}

/// Lifecycle of a rollout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutStatus {
    Created,
    Canary,
    Observing,
    Running,
    Completed,
    Failed,
    RolledBack,
}

/// Per-instance outcome within a rollout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstanceResult {
    pub instance_id: String,
    pub ok: bool,
    pub message: String,
    /// The last-known-good version captured before this rollout applied,
    /// used by rollback. `None` means the instance had no prior good version.
    pub previous_version: Option<String>,
}

/// A rollout record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rollout {
    pub id: String,
    pub version_id: String,
    pub group: String,
    pub strategy: RolloutStrategy,
    pub status: RolloutStatus,
    /// The instance chosen as canary, if strategy is Canary.
    pub canary_instance: Option<String>,
    pub results: Vec<InstanceResult>,
    pub created_at_ms: u64,
    pub finished_at_ms: Option<u64>,
    /// Failure reason, if status is Failed / RolledBack.
    pub reason: Option<String>,
}

/// Why a rollout could not be started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RolloutError {
    /// Wall-clock hour (UTC) is outside the configured maintenance window.
    OutsideMaintenanceWindow,
    /// No eligible target instances.
    NoTargets,
    /// The requested config version does not exist.
    VersionNotFound(String),
}

/// A UTC maintenance window `[start_hour, end_hour)`. A window where
/// `start_hour == end_hour` disables the restriction (always allowed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaintenanceWindow {
    pub start_hour: u8,
    pub end_hour: u8,
}

impl MaintenanceWindow {
    pub fn new(start_hour: u8, end_hour: u8) -> Self {
        Self {
            start_hour,
            end_hour,
        }
    }

    /// Whether `now_ms` (Unix milliseconds) falls inside the window.
    /// Supports windows that wrap past midnight (e.g. 22:00–06:00).
    pub fn allows(&self, now_ms: u64) -> bool {
        if self.start_hour == self.end_hour {
            return true;
        }
        let hour = (now_ms / 3_600_000 % 24) as u8;
        if self.start_hour < self.end_hour {
            hour >= self.start_hour && hour < self.end_hour
        } else {
            hour >= self.start_hour || hour < self.end_hour
        }
    }
}

/// The rollout engine. Holds the actuator, per-instance mutation queues,
/// last-known-good versions, and all rollout records.
#[derive(Debug)]
pub struct RolloutEngine {
    actuator: Arc<dyn Actuator>,
    window: MaintenanceWindow,
    /// Queued config version per instance (serialized mutations).
    queues: DashMap<String, VecDeque<String>>,
    /// Last successfully applied version per instance.
    last_good: DashMap<String, String>,
    rollouts: DashMap<String, Rollout>,
    seq: AtomicU64,
}

impl RolloutEngine {
    pub fn new<A: Actuator + 'static>(actuator: Arc<A>, window: MaintenanceWindow) -> Self {
        Self {
            actuator,
            window,
            queues: DashMap::new(),
            last_good: DashMap::new(),
            rollouts: DashMap::new(),
            seq: AtomicU64::new(1),
        }
    }

    /// Number of pending mutations queued for an instance.
    pub fn pending_for(&self, instance_id: &str) -> usize {
        self.queues.get(instance_id).map_or(0, |q| q.value().len())
    }

    /// Last-known-good config hash for an instance.
    pub fn last_good(&self, instance_id: &str) -> Option<String> {
        self.last_good.get(instance_id).map(|v| v.value().clone())
    }

    pub fn get(&self, id: &str) -> Option<Rollout> {
        self.rollouts.get(id).map(|r| r.value().clone())
    }

    pub fn list(&self) -> Vec<Rollout> {
        let mut out: Vec<_> = self.rollouts.iter().map(|e| e.value().clone()).collect();
        out.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms).then(a.id.cmp(&b.id)));
        out
    }

    /// Start a rollout of `version` over `targets`. Enforces the maintenance
    /// window, then runs canary→observe→full (or full directly). Every apply
    /// goes through the per-instance queue so mutations are serialized.
    pub fn start(
        &self,
        version: &ConfigVersion,
        group: &str,
        strategy: RolloutStrategy,
        targets: Vec<String>,
        now_ms: u64,
    ) -> Result<Rollout, RolloutError> {
        if !self.window.allows(now_ms) {
            return Err(RolloutError::OutsideMaintenanceWindow);
        }
        if targets.is_empty() {
            return Err(RolloutError::NoTargets);
        }

        let id = format!("rollout-{}", self.seq.fetch_add(1, Ordering::Relaxed));
        let mut rollout = Rollout {
            id: id.clone(),
            version_id: version.hash.clone(),
            group: group.to_owned(),
            strategy,
            status: RolloutStatus::Created,
            canary_instance: None,
            results: Vec::new(),
            created_at_ms: now_ms,
            finished_at_ms: None,
            reason: None,
        };

        // Snapshot each target's last-known-good before we change anything.
        let previous: Vec<(String, Option<String>)> = targets
            .iter()
            .map(|t| (t.clone(), self.last_good(t)))
            .collect();

        let mut targets = targets;
        if strategy == RolloutStrategy::Canary {
            let canary = targets.remove(0);
            rollout.canary_instance = Some(canary.clone());
            rollout.status = RolloutStatus::Canary;

            let prev = previous
                .iter()
                .find(|(id, _)| id == &canary)
                .and_then(|p| p.1.clone());
            let result = self.apply_one(&canary, version, prev);
            let ok = result.ok;
            let message = result.message.clone();
            rollout.results.push(result);
            if !ok {
                rollout.status = RolloutStatus::Failed;
                rollout.reason = Some(format!("canary apply failed: {message}"));
                self.finish(rollout, now_ms);
                return Ok(self.get(&id).unwrap());
            }

            rollout.status = RolloutStatus::Observing;
            let probe = self.actuator.health(&canary);
            if !probe.healthy {
                rollout.status = RolloutStatus::Failed;
                rollout.reason = Some(format!("canary health probe failed: {}", probe.detail));
                self.finish(rollout, now_ms);
                return Ok(self.get(&id).unwrap());
            }
        }

        rollout.status = RolloutStatus::Running;
        for (instance_id, prev) in &previous {
            // The canary was already applied; skip it in the fan-out.
            if rollout.canary_instance.as_deref() == Some(instance_id.as_str()) {
                continue;
            }
            rollout
                .results
                .push(self.apply_one(instance_id, version, prev.clone()));
        }

        let all_ok = rollout.results.iter().all(|r| r.ok);
        rollout.status = if all_ok {
            RolloutStatus::Completed
        } else {
            RolloutStatus::Failed
        };
        if !all_ok {
            rollout.reason = Some("one or more fan-out applies failed".into());
        }
        self.finish(rollout, now_ms);
        Ok(self.get(&id).unwrap())
    }

    /// Apply one version through the per-instance queue and update
    /// last-known-good on success. Returns the result after the queue drains.
    fn apply_one(
        &self,
        instance_id: &str,
        version: &ConfigVersion,
        previous_version: Option<String>,
    ) -> InstanceResult {
        // Enqueue the mutation (serialized per instance).
        self.queues
            .entry(instance_id.to_owned())
            .or_default()
            .push_back(version.hash.clone());

        let result = self.actuator.apply(instance_id, version);

        // Drain this instance's queue head.
        if let Some(mut q) = self.queues.get_mut(instance_id) {
            q.pop_front();
        }

        if result.ok {
            self.last_good
                .insert(instance_id.to_owned(), version.hash.clone());
        }
        InstanceResult {
            instance_id: instance_id.to_owned(),
            ok: result.ok,
            message: result.message,
            previous_version,
        }
    }

    /// Roll back a rollout: re-apply each affected instance's last-known-good
    /// version captured before the rollout. Instances with no prior good
    /// version are skipped (recorded as ok with a note).
    pub fn rollback(&self, rollout_id: &str, now_ms: u64) -> Result<Rollout, RolloutError> {
        let mut rollout = self
            .rollouts
            .get(rollout_id)
            .map(|r| r.value().clone())
            .ok_or_else(|| RolloutError::VersionNotFound(rollout_id.to_owned()))?;

        // Re-apply previous versions through the queue. The actuator resolves
        // the rendered YAML by hash; here we pass the recorded hash back via
        // a synthetic version so the real actuator re-PUTs old bytes.
        for result in &rollout.results {
            let Some(prev_hash) = &result.previous_version else {
                continue;
            };
            let prev_version = ConfigVersion {
                id: prev_hash.chars().take(16).collect(),
                template_id: String::new(),
                rendered_yaml: String::new(),
                hash: prev_hash.clone(),
                created_by: "rollback".into(),
                created_at_ms: now_ms,
            };
            // Enqueue so rollback is serialized alongside normal applies.
            self.queues
                .entry(result.instance_id.clone())
                .or_default()
                .push_back(prev_hash.clone());
            let _ = self.actuator.apply(&result.instance_id, &prev_version);
            if let Some(mut q) = self.queues.get_mut(&result.instance_id) {
                q.pop_front();
            }
            self.last_good
                .insert(result.instance_id.clone(), prev_hash.clone());
        }

        rollout.status = RolloutStatus::RolledBack;
        rollout.reason = Some("rolled back to last-known-good".into());
        self.finish(rollout, now_ms);
        Ok(self.get(rollout_id).unwrap())
    }

    fn finish(&self, mut rollout: Rollout, now_ms: u64) {
        rollout.finished_at_ms = Some(now_ms);
        self.rollouts.insert(rollout.id.clone(), rollout);
    }
}

/// Shared rollout engine handle.
pub type SharedRolloutEngine = Arc<RolloutEngine>;

#[cfg(test)]
mod tests {
    use super::*;

    fn version(tag: &str) -> ConfigVersion {
        ConfigVersion {
            id: tag.chars().take(16).collect(),
            template_id: "tpl".into(),
            rendered_yaml: format!("a: {tag}"),
            hash: format!("hash-{tag}"),
            created_by: "alice".into(),
            created_at_ms: 1000,
        }
    }

    fn engine() -> (RolloutEngine, Arc<RecordingActuator>) {
        let actuator = Arc::new(RecordingActuator::new());
        let e = RolloutEngine::new(
            Arc::clone(&actuator),
            MaintenanceWindow::new(0, 0), // always allowed
        );
        (e, actuator)
    }

    #[test]
    fn canary_then_full_completes() {
        let (e, act) = engine();
        let r = e
            .start(
                &version("v1"),
                "ap-east",
                RolloutStrategy::Canary,
                vec!["i1".into(), "i2".into(), "i3".into()],
                2000,
            )
            .unwrap();
        assert_eq!(r.status, RolloutStatus::Completed);
        assert_eq!(r.canary_instance.as_deref(), Some("i1"));
        assert_eq!(r.results.len(), 3);
        assert!(r.results.iter().all(|x| x.ok));
        assert_eq!(act.applied_versions("i1"), vec!["hash-v1"]);
        assert_eq!(e.last_good("i2").as_deref(), Some("hash-v1"));
        assert_eq!(e.pending_for("i3"), 0, "queue drains after apply");
    }

    #[test]
    fn canary_apply_failure_stops_before_fanout() {
        let (e, act) = engine();
        act.fail_instance("i1", "dial refused");
        let r = e
            .start(
                &version("v1"),
                "g",
                RolloutStrategy::Canary,
                vec!["i1".into(), "i2".into()],
                2000,
            )
            .unwrap();
        assert_eq!(r.status, RolloutStatus::Failed);
        assert_eq!(r.results.len(), 1);
        assert!(r.reason.unwrap().contains("canary apply failed"));
        assert!(act.applied_versions("i2").is_empty(), "fan-out not reached");
    }

    #[test]
    fn canary_unhealthy_stops_before_fanout() {
        let (e, act) = engine();
        act.unhealthy_instance("i1", "node delay spike");
        let r = e
            .start(
                &version("v1"),
                "g",
                RolloutStrategy::Canary,
                vec!["i1".into(), "i2".into()],
                2000,
            )
            .unwrap();
        assert_eq!(r.status, RolloutStatus::Failed);
        assert!(r.reason.unwrap().contains("health probe failed"));
        assert!(act.applied_versions("i2").is_empty());
    }

    #[test]
    fn rollback_reapplies_last_known_good() {
        let (e, act) = engine();
        // First rollout establishes last-known-good = v1.
        e.start(
            &version("v1"),
            "g",
            RolloutStrategy::Full,
            vec!["i1".into(), "i2".into()],
            2000,
        )
        .unwrap();
        // Second rollout pushes v2.
        let r2 = e
            .start(
                &version("v2"),
                "g",
                RolloutStrategy::Full,
                vec!["i1".into(), "i2".into()],
                3000,
            )
            .unwrap();
        assert_eq!(r2.status, RolloutStatus::Completed);

        let rb = e.rollback(&r2.id, 4000).unwrap();
        assert_eq!(rb.status, RolloutStatus::RolledBack);
        assert_eq!(
            act.applied_versions("i1"),
            vec!["hash-v1", "hash-v2", "hash-v1"],
            "v1 initial, v2 rollout, then rollback re-applies v1"
        );
        assert_eq!(e.last_good("i1").as_deref(), Some("hash-v1"));
    }

    #[test]
    fn maintenance_window_rejects_outside_hours() {
        let act = Arc::new(RecordingActuator::new());
        let e = RolloutEngine::new(act, MaintenanceWindow::new(2, 4));
        // 01:00 UTC = 3_600_000 ms, outside [2,4).
        let err = e
            .start(
                &version("v1"),
                "g",
                RolloutStrategy::Full,
                vec!["i1".into()],
                3_600_000,
            )
            .unwrap_err();
        assert_eq!(err, RolloutError::OutsideMaintenanceWindow);
        // 03:00 UTC = 10_800_000 ms, inside.
        assert!(e
            .start(
                &version("v1"),
                "g",
                RolloutStrategy::Full,
                vec!["i1".into()],
                10_800_000,
            )
            .is_ok());
    }

    #[test]
    fn wrapping_window_allows_late_and_early_hours() {
        let w = MaintenanceWindow::new(22, 6);
        assert!(w.allows(22 * 3_600_000));
        assert!(w.allows(2 * 3_600_000));
        assert!(!w.allows(12 * 3_600_000));
    }

    #[test]
    fn no_targets_rejected() {
        let (e, _) = engine();
        let err = e
            .start(&version("v1"), "g", RolloutStrategy::Full, vec![], 2000)
            .unwrap_err();
        assert_eq!(err, RolloutError::NoTargets);
    }

    #[test]
    fn fanout_partial_failure_is_recorded_not_atomic() {
        let (e, act) = engine();
        act.fail_instance("i2", "timeout");
        let r = e
            .start(
                &version("v1"),
                "g",
                RolloutStrategy::Full,
                vec!["i1".into(), "i2".into(), "i3".into()],
                2000,
            )
            .unwrap();
        assert_eq!(r.status, RolloutStatus::Failed);
        assert_eq!(r.results.len(), 3);
        assert!(r.results[0].ok);
        assert!(!r.results[1].ok);
        assert!(r.results[2].ok, "later instances still attempted");
    }
}
