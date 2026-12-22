//! OBS-05: control-plane alerting, config-drift detection and fleet
//! aggregation (spec §7 / §11 phase 3).
//!
//! Three independent capabilities share this module:
//! - [`AlertLog`]: an append-only, bounded alert stream with a broadcast
//!   subscription. Alert kinds cover the spec's rules (instance offline,
//!   drift, canary failure, node delay spike, subscription expiry).
//! - [`DriftDetector`]: periodically compare each instance's expected config
//!   hash (registered when a rollout succeeds) against the hash read back
//!   from the instance. **Report only — never auto-overwrite.** Read-back is
//!   abstracted by [`ConfigFetcher`]: `RecordingConfigFetcher` is the in-memory
//!   test default, while `actuator::HttpConfigFetcher` reads the live hash from
//!   each kernel's `GET /configs/hash` in production.
//! - [`FleetAggregator`]: batch `/statistics` + `/traffic` samples into a
//!   bounded time series and expose fleet totals / per-node carry. The
//!   kernel's `/metrics` endpoint returns 501 on 32-bit targets and is never
//!   used as the source.
//!
//! No alert payload ever carries a secret: drift carries only content hashes,
//! and delay/expiry carry only ids and numbers.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

/// Maximum retained alerts.
pub const ALERT_CAPACITY: usize = 1024;
/// Maximum retained fleet samples per instance.
pub const FLEET_HISTORY_CAPACITY: usize = 512;
/// Broadcast channel capacity; slow subscribers are dropped, not blocked.
const ALERT_CHANNEL_CAPACITY: usize = 256;

/// Severity of an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

/// Kinds of control-plane alert (spec §7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AlertKind {
    /// An instance's heartbeat went stale and it transitioned to offline.
    InstanceOffline {
        instance_id: String,
        previous_state: String,
    },
    /// An instance's live config diverges from the expected version.
    DriftDetected {
        instance_id: String,
        expected_hash: String,
        actual_hash: String,
    },
    /// A canary apply or health probe failed during a rollout.
    CanaryFailure {
        rollout_id: String,
        instance_id: String,
        reason: String,
    },
    /// A node's proxy delay crossed a threshold.
    NodeDelaySpike {
        instance_id: String,
        delay_ms: u64,
        threshold_ms: u64,
    },
    /// A subscription is close to expiry.
    SubscriptionExpiry {
        instance_id: String,
        provider: String,
        expires_in_secs: u64,
    },
    /// Billing audit-vs-ledger reconciliation found differences (P2-6).
    BillingReconcileDrift {
        missing: u64,
        extra: u64,
        bytes_mismatch: u64,
    },
}

impl AlertKind {
    /// Stable Prometheus label value for this alert category (OBS-07).
    pub fn metric_name(&self) -> &'static str {
        match self {
            Self::InstanceOffline { .. } => "instance_offline",
            Self::DriftDetected { .. } => "drift_detected",
            Self::CanaryFailure { .. } => "canary_failure",
            Self::NodeDelaySpike { .. } => "node_delay_spike",
            Self::SubscriptionExpiry { .. } => "subscription_expiry",
            Self::BillingReconcileDrift { .. } => "billing_reconcile_drift",
        }
    }
}

/// One alert record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Alert {
    pub id: u64,
    pub ts_ms: u64,
    pub severity: Severity,
    #[serde(flatten)]
    pub kind: AlertKind,
}

/// Append-only, bounded alert stream with broadcast subscribers.
#[derive(Debug)]
pub struct AlertLog {
    inner: Arc<AlertLogInner>,
}

#[derive(Debug)]
struct AlertLogInner {
    entries: parking_lot::RwLock<VecDeque<Alert>>,
    tx: broadcast::Sender<Alert>,
    seq: AtomicU64,
}

use std::sync::atomic::{AtomicU64, Ordering};

impl Default for AlertLog {
    fn default() -> Self {
        Self::new()
    }
}

impl AlertLog {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(ALERT_CHANNEL_CAPACITY);
        Self {
            inner: Arc::new(AlertLogInner {
                entries: parking_lot::RwLock::new(VecDeque::with_capacity(ALERT_CAPACITY)),
                tx,
                seq: AtomicU64::new(1),
            }),
        }
    }

    /// Append an alert and notify subscribers. Returns the assigned id.
    pub fn emit(&self, ts_ms: u64, severity: Severity, kind: AlertKind) -> u64 {
        let id = self.inner.seq.fetch_add(1, Ordering::Relaxed);
        let alert = Alert {
            id,
            ts_ms,
            severity,
            kind,
        };
        {
            let mut entries = self.inner.entries.write();
            if entries.len() == ALERT_CAPACITY {
                entries.pop_front();
            }
            entries.push_back(alert.clone());
        }
        // No subscriber is fine; send returns Err only when nobody listens.
        let _ = self.inner.tx.send(alert);
        id
    }

    /// Snapshot of retained alerts, oldest first.
    pub fn snapshot(&self) -> Vec<Alert> {
        self.inner.entries.read().iter().cloned().collect()
    }

    /// Number of retained alerts.
    pub fn len(&self) -> usize {
        self.inner.entries.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Subscribe to future alerts. A slow subscriber lagging more than the
    /// channel capacity receives a `Lagged` error and can resume.
    pub fn subscribe(&self) -> broadcast::Receiver<Alert> {
        self.inner.tx.subscribe()
    }
}

// ─── Config drift detection ────────────────────────────────────────────────

/// A config snapshot read back from an instance (`GET /configs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSnapshot {
    /// Rendered config content hash (sha256) reported by the instance.
    pub hash: String,
}

/// Reads an instance's live config hash. `actuator::HttpConfigFetcher` is the
/// production implementation (real HTTP read-back); the in-memory default is
/// for tests.
pub trait ConfigFetcher: Send + Sync + std::fmt::Debug {
    fn read_config(&self, instance_id: &str) -> Option<ConfigSnapshot>;
}

/// In-memory config fetcher. Holds a settable map of instance → live hash.
#[derive(Debug, Default)]
pub struct RecordingConfigFetcher {
    live: DashMap<String, String>,
}

impl RecordingConfigFetcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the config hash an instance currently reports.
    pub fn set(&self, instance_id: &str, hash: impl Into<String>) {
        self.live.insert(instance_id.into(), hash.into());
    }

    /// Remove an instance's read-back (simulates an unreachable instance).
    pub fn remove(&self, instance_id: &str) {
        self.live.remove(instance_id);
    }
}

impl ConfigFetcher for RecordingConfigFetcher {
    fn read_config(&self, instance_id: &str) -> Option<ConfigSnapshot> {
        self.live.get(instance_id).map(|h| ConfigSnapshot {
            hash: h.value().clone(),
        })
    }
}

/// One detected drift: expected vs actual hash for an instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Drift {
    pub instance_id: String,
    pub expected_hash: String,
    pub actual_hash: Option<String>,
}

/// Detects config drift by comparing a registered expected hash against the
/// live hash read back from each instance. Report-only: `check` never writes
/// back to instances.
#[derive(Debug)]
pub struct DriftDetector {
    fetcher: Arc<dyn ConfigFetcher>,
    expected: DashMap<String, String>,
}

impl DriftDetector {
    pub fn new<F: ConfigFetcher + 'static>(fetcher: Arc<F>) -> Self {
        Self {
            fetcher,
            expected: DashMap::new(),
        }
    }

    /// Register the expected config hash for an instance (called when a
    /// rollout applies a version successfully).
    pub fn expect(&self, instance_id: &str, hash: impl Into<String>) {
        self.expected.insert(instance_id.into(), hash.into());
    }

    /// Forget the expected hash (e.g. instance removed).
    pub fn forget(&self, instance_id: &str) {
        self.expected.remove(instance_id);
    }

    pub fn expected_hash(&self, instance_id: &str) -> Option<String> {
        self.expected.get(instance_id).map(|e| e.value().clone())
    }

    /// Compare every registered instance's expected hash with its live hash.
    /// An unreachable instance (no read-back) is reported with `actual_hash =
    /// None`. No config is ever overwritten.
    pub fn check(&self) -> Vec<Drift> {
        let mut out = Vec::new();
        for entry in &self.expected {
            let instance_id = entry.key().clone();
            let expected_hash = entry.value().clone();
            let actual_hash = self.fetcher.read_config(&instance_id).map(|s| s.hash);
            if actual_hash.as_deref() != Some(expected_hash.as_str()) {
                out.push(Drift {
                    instance_id,
                    expected_hash,
                    actual_hash,
                });
            }
        }
        out.sort_by(|a, b| a.instance_id.cmp(&b.instance_id));
        out
    }
}

// ─── Fleet aggregation ─────────────────────────────────────────────────────

/// One batched sample derived from an instance's `/statistics` + `/traffic`
/// (never `/metrics`, which returns 501 on some targets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetSample {
    pub ts_ms: u64,
    pub instance_id: String,
    /// Bytes uploaded in the sample window.
    pub traffic_up: u64,
    /// Bytes downloaded in the sample window.
    pub traffic_down: u64,
    /// Active connections from `/connections`.
    pub active_connections: u64,
}

/// Aggregated fleet totals over all instances in a sample window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FleetTotals {
    pub ts_ms: u64,
    pub instances: usize,
    pub traffic_up: u64,
    pub traffic_down: u64,
    pub active_connections: u64,
}

/// Per-instance carry aggregated over retained history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FleetNode {
    pub instance_id: String,
    pub traffic_up: u64,
    pub traffic_down: u64,
    pub samples: usize,
}

/// Bounded time-series of fleet samples, with aggregated views. Batched
/// samples are recorded by the agent metrics path; a real deployment can
/// flush `history()` to Prometheus/VictoriaMetrics.
#[derive(Debug, Default)]
pub struct FleetAggregator {
    samples: parking_lot::RwLock<VecDeque<FleetSample>>,
}

impl FleetAggregator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one sample, evicting the oldest when at capacity.
    pub fn record(&self, sample: FleetSample) {
        let mut samples = self.samples.write();
        if samples.len() == FLEET_HISTORY_CAPACITY {
            samples.pop_front();
        }
        samples.push_back(sample);
    }

    /// Retained samples, oldest first.
    pub fn history(&self) -> Vec<FleetSample> {
        self.samples.read().iter().cloned().collect()
    }

    /// Totals over the most recent sample per instance (the current fleet
    /// state), so a node that reports more often does not dominate.
    pub fn totals(&self) -> FleetTotals {
        let samples = self.samples.read();
        let mut latest: Vec<&FleetSample> = Vec::new();
        for s in samples.iter() {
            match latest.iter().position(|e| e.instance_id == s.instance_id) {
                Some(idx) if latest[idx].ts_ms <= s.ts_ms => latest[idx] = s,
                Some(_) => {}
                None => latest.push(s),
            }
        }
        let mut totals = FleetTotals {
            ts_ms: 0,
            instances: latest.len(),
            traffic_up: 0,
            traffic_down: 0,
            active_connections: 0,
        };
        for s in latest {
            totals.ts_ms = totals.ts_ms.max(s.ts_ms);
            totals.traffic_up = totals.traffic_up.saturating_add(s.traffic_up);
            totals.traffic_down = totals.traffic_down.saturating_add(s.traffic_down);
            totals.active_connections = totals
                .active_connections
                .saturating_add(s.active_connections);
        }
        totals
    }

    /// Per-instance carry summed over all retained samples.
    pub fn per_instance(&self) -> Vec<FleetNode> {
        let samples = self.samples.read();
        let mut nodes: Vec<FleetNode> = Vec::new();
        for s in samples.iter() {
            match nodes.iter_mut().find(|n| n.instance_id == s.instance_id) {
                Some(n) => {
                    n.traffic_up = n.traffic_up.saturating_add(s.traffic_up);
                    n.traffic_down = n.traffic_down.saturating_add(s.traffic_down);
                    n.samples += 1;
                }
                None => nodes.push(FleetNode {
                    instance_id: s.instance_id.clone(),
                    traffic_up: s.traffic_up,
                    traffic_down: s.traffic_down,
                    samples: 1,
                }),
            }
        }
        nodes.sort_by(|a, b| a.instance_id.cmp(&b.instance_id));
        nodes
    }
}

/// OBS-07: render control-plane fleet diagnostics as Prometheus text
/// exposition (v0.0.4). Inputs are snapshots taken by the caller; this
/// function is pure and never blocks the data path. Instance ids are treated
/// as opaque labels and alert payloads are reduced to their category only —
/// no config hashes, provider names, or secrets are emitted.
pub fn render_prometheus(
    alerts: &[Alert],
    totals: &FleetTotals,
    per_instance: &[FleetNode],
    history_len: usize,
) -> String {
    use std::fmt::Write as _;
    fn esc(s: &str) -> String {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "# HELP meow_fleet_instances Instances reporting in the latest sample window."
    );
    let _ = writeln!(out, "# TYPE meow_fleet_instances gauge");
    let _ = writeln!(out, "meow_fleet_instances {}", totals.instances);
    let _ = writeln!(
        out,
        "# HELP meow_fleet_traffic_up Fleet bytes uploaded (latest per instance)."
    );
    let _ = writeln!(out, "# TYPE meow_fleet_traffic_up gauge");
    let _ = writeln!(out, "meow_fleet_traffic_up {}", totals.traffic_up);
    let _ = writeln!(
        out,
        "# HELP meow_fleet_traffic_down Fleet bytes downloaded (latest per instance)."
    );
    let _ = writeln!(out, "# TYPE meow_fleet_traffic_down gauge");
    let _ = writeln!(out, "meow_fleet_traffic_down {}", totals.traffic_down);
    let _ = writeln!(
        out,
        "# HELP meow_fleet_active_connections Active connections across the fleet."
    );
    let _ = writeln!(out, "# TYPE meow_fleet_active_connections gauge");
    let _ = writeln!(
        out,
        "meow_fleet_active_connections {}",
        totals.active_connections
    );

    let _ = writeln!(out, "# HELP meow_fleet_node_traffic_up Per-instance bytes uploaded (summed over retained history).");
    let _ = writeln!(out, "# TYPE meow_fleet_node_traffic_up counter");
    let _ = writeln!(out, "# HELP meow_fleet_node_traffic_down Per-instance bytes downloaded (summed over retained history).");
    let _ = writeln!(out, "# TYPE meow_fleet_node_traffic_down counter");
    for node in per_instance {
        let label = esc(&node.instance_id);
        let _ = writeln!(
            out,
            "meow_fleet_node_traffic_up{{instance=\"{label}\"}} {}",
            node.traffic_up
        );
        let _ = writeln!(
            out,
            "meow_fleet_node_traffic_down{{instance=\"{label}\"}} {}",
            node.traffic_down
        );
    }

    let mut counts: HashMap<&'static str, usize> = HashMap::new();
    for a in alerts {
        *counts.entry(a.kind.metric_name()).or_insert(0) += 1;
    }
    let _ = writeln!(
        out,
        "# HELP meow_cp_alert_total Control-plane alerts by kind (bounded in-memory window)."
    );
    let _ = writeln!(out, "# TYPE meow_cp_alert_total counter");
    let mut kinds: Vec<_> = counts.into_iter().collect();
    kinds.sort_by_key(|(k, _)| *k);
    for (kind, count) in kinds {
        let _ = writeln!(out, "meow_cp_alert_total{{kind=\"{kind}\"}} {count}");
    }

    let _ = writeln!(
        out,
        "# HELP meow_fleet_history_len Retained fleet samples (in-memory bounded ring)."
    );
    let _ = writeln!(out, "# TYPE meow_fleet_history_len gauge");
    let _ = writeln!(out, "meow_fleet_history_len {history_len}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drift_detector() -> (DriftDetector, Arc<RecordingConfigFetcher>) {
        let fetcher = Arc::new(RecordingConfigFetcher::new());
        let d = DriftDetector::new(Arc::clone(&fetcher));
        (d, fetcher)
    }

    fn sample(ts: u64, id: &str, up: u64, down: u64) -> FleetSample {
        FleetSample {
            ts_ms: ts,
            instance_id: id.into(),
            traffic_up: up,
            traffic_down: down,
            active_connections: 1,
        }
    }

    #[test]
    fn alert_log_is_bounded_and_subscribable() {
        let log = AlertLog::new();
        let mut rx = log.subscribe();
        let id = log.emit(
            1,
            Severity::Warning,
            AlertKind::InstanceOffline {
                instance_id: "i1".into(),
                previous_state: "online".into(),
            },
        );
        assert_eq!(id, 1);
        assert_eq!(log.len(), 1);
        let received = rx.try_recv().unwrap();
        assert_eq!(received.id, 1);
        assert!(matches!(received.kind, AlertKind::InstanceOffline { .. }));
    }

    #[test]
    fn drift_detected_when_hash_differs() {
        let (d, fetcher) = drift_detector();
        d.expect("i1", "expected-hash");
        fetcher.set("i1", "actual-hash");
        let drifts = d.check();
        assert_eq!(drifts.len(), 1);
        assert_eq!(drifts[0].instance_id, "i1");
        assert_eq!(drifts[0].actual_hash.as_deref(), Some("actual-hash"));
    }

    #[test]
    fn drift_absent_when_hash_matches() {
        let (d, fetcher) = drift_detector();
        d.expect("i1", "same");
        fetcher.set("i1", "same");
        assert!(d.check().is_empty());
    }

    #[test]
    fn unreachable_instance_is_drift_with_none() {
        let (d, _) = drift_detector();
        d.expect("i1", "hash");
        let drifts = d.check();
        assert_eq!(drifts.len(), 1);
        assert_eq!(drifts[0].actual_hash, None);
    }

    #[test]
    fn check_is_report_only() {
        let (d, fetcher) = drift_detector();
        d.expect("i1", "expected");
        fetcher.set("i1", "drifted");
        d.check();
        // The live hash is untouched — detection never writes back.
        assert_eq!(fetcher.read_config("i1").unwrap().hash, "drifted");
        assert_eq!(d.expected_hash("i1").as_deref(), Some("expected"));
    }

    #[test]
    fn fleet_totals_use_latest_per_instance() {
        let agg = FleetAggregator::new();
        agg.record(sample(100, "i1", 10, 20));
        agg.record(sample(200, "i1", 30, 40)); // later sample supersedes for totals
        agg.record(sample(150, "i2", 5, 6));
        let totals = agg.totals();
        assert_eq!(totals.instances, 2);
        assert_eq!(totals.traffic_up, 35); // 30 (i1 latest) + 5 (i2)
        assert_eq!(totals.traffic_down, 46); // 40 + 6
    }

    #[test]
    fn fleet_per_instance_sums_history() {
        let agg = FleetAggregator::new();
        agg.record(sample(100, "i1", 10, 20));
        agg.record(sample(200, "i1", 30, 40));
        let nodes = agg.per_instance();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].traffic_up, 40);
        assert_eq!(nodes[0].samples, 2);
    }

    #[test]
    fn render_prometheus_contains_fleet_and_alert_metrics() {
        let agg = FleetAggregator::new();
        agg.record(sample(100, "node-1", 10, 20));
        let alerts = vec![Alert {
            id: 1,
            ts_ms: 100,
            severity: Severity::Warning,
            kind: AlertKind::DriftDetected {
                instance_id: "node-1".into(),
                expected_hash: "deadbeef".into(),
                actual_hash: "cafebabe".into(),
            },
        }];
        let text = render_prometheus(
            &alerts,
            &agg.totals(),
            &agg.per_instance(),
            agg.history().len(),
        );
        assert!(text.contains("# TYPE meow_fleet_instances gauge"));
        assert!(text.contains("meow_fleet_traffic_up 10"));
        assert!(text.contains("meow_fleet_node_traffic_up{instance=\"node-1\"} 10"));
        assert!(text.contains("meow_cp_alert_total{kind=\"drift_detected\"} 1"));
        // Alert payloads (hashes) must not be emitted, only the category.
        assert!(!text.contains("deadbeef"));
        assert!(!text.contains("cafebabe"));
    }
}
