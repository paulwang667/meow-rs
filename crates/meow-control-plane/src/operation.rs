//! CP-03: bulk operation engine (spec §6).
//!
//! An operation is `(action, target group, payload, concurrency,
//! stop-on-error)`. The engine fans out over selected instances with **bounded
//! concurrency**, records a per-instance result (`ok` / `error` + message),
//! and never assumes atomicity across the fleet — instances already in flight
//! finish even after stop-on-error trips.
//!
//! Actual execution is abstracted behind [`OperationActuator`]. The kernel is
//! unchanged; a real actuator maps each [`OperationAction`] to its
//! `external-controller` endpoint (see [`OperationAction::kernel_endpoint`]).
//! Until real-node validation, [`RecordingOperationActuator`] is the in-memory
//! default, so the whole fan-out state machine is unit-testable offline.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Maximum permitted concurrency for a single operation (guards against a
/// caller accidentally requesting a fleet-wide thundering herd).
pub const MAX_CONCURRENCY: usize = 64;

fn default_concurrency() -> usize {
    4
}

/// Bulk operation kinds, each mapped to a real kernel endpoint (spec §5.4/§6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationAction {
    /// Switch routing mode (`PATCH /configs`).
    ModeSwitch,
    /// Select a node in a proxy group (`PUT /api/proxy-groups/{name}/select`).
    GroupSelect,
    /// Flush the DNS cache (`POST /cache/dns/flush`).
    DnsFlush,
    /// Flush the fake-IP pool (`POST /cache/fakeip/flush`).
    FakeIpFlush,
    /// Refresh a proxy provider (`PUT /providers/proxies/{name}`).
    ProviderRefresh,
    /// Refresh a subscription (`POST /api/subscriptions/{name}/refresh`).
    SubscriptionRefresh,
    /// Close active connections (`DELETE /connections`).
    ConnectionClose,
    /// Apply a rendered config (`PUT /configs`).
    ConfigApply,
    /// Change the log level (`PATCH /configs`).
    LogLevel,
}

impl OperationAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ModeSwitch => "mode_switch",
            Self::GroupSelect => "group_select",
            Self::DnsFlush => "dns_flush",
            Self::FakeIpFlush => "fake_ip_flush",
            Self::ProviderRefresh => "provider_refresh",
            Self::SubscriptionRefresh => "subscription_refresh",
            Self::ConnectionClose => "connection_close",
            Self::ConfigApply => "config_apply",
            Self::LogLevel => "log_level",
        }
    }

    /// The kernel REST endpoint a real actuator would call.
    pub fn kernel_endpoint(self) -> &'static str {
        match self {
            Self::ModeSwitch | Self::LogLevel => "PATCH /configs",
            Self::GroupSelect => "PUT /api/proxy-groups/{name}/select",
            Self::DnsFlush => "POST /cache/dns/flush",
            Self::FakeIpFlush => "POST /cache/fakeip/flush",
            Self::ProviderRefresh => "PUT /providers/proxies/{name}",
            Self::SubscriptionRefresh => "POST /api/subscriptions/{name}/refresh",
            Self::ConnectionClose => "DELETE /connections",
            Self::ConfigApply => "PUT /configs",
        }
    }
}

impl fmt::Display for OperationAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// payload accepted by `POST /api/v1/operations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRequest {
    pub action: OperationAction,
    /// Target group tag (region/role). Empty means all eligible instances.
    #[serde(default)]
    pub group: String,
    /// Action-specific payload forwarded to the actuator.
    #[serde(default)]
    pub payload: Value,
    /// Max instances in flight at once (clamped to `MAX_CONCURRENCY`).
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    /// Stop dispatching new instances after the first failure. In-flight
    /// instances are NOT cancelled (no cross-fleet atomicity).
    #[serde(default)]
    pub stop_on_error: bool,
}

/// Outcome of executing one action on one instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpOutcome {
    pub ok: bool,
    pub message: String,
}

impl OpOutcome {
    fn ok() -> Self {
        Self {
            ok: true,
            message: "ok".into(),
        }
    }
}

/// Executes one action against one instance. A real actuator performs a REST
/// call to the instance's `external-controller` (or forwards via the agent).
pub trait OperationActuator: Send + Sync + fmt::Debug {
    fn execute(&self, instance_id: &str, action: OperationAction, payload: &Value) -> OpOutcome;
}

/// In-memory actuator. Records each call and optionally fails configured
/// instances, so tests can drive success, partial failure and stop-on-error
/// paths deterministically.
#[derive(Debug, Default)]
pub struct RecordingOperationActuator {
    calls: DashMap<String, Vec<String>>,
    fail_on: DashMap<String, String>,
}

impl RecordingOperationActuator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Make execution fail for an instance with the given reason.
    pub fn fail_instance(&self, id: &str, reason: impl Into<String>) {
        self.fail_on.insert(id.into(), reason.into());
    }

    /// Actions executed against an instance, in dispatch order.
    pub fn calls(&self, instance_id: &str) -> Vec<String> {
        self.calls
            .get(instance_id)
            .map(|v| v.value().clone())
            .unwrap_or_default()
    }
}

impl OperationActuator for RecordingOperationActuator {
    fn execute(&self, instance_id: &str, action: OperationAction, _payload: &Value) -> OpOutcome {
        self.calls
            .entry(instance_id.to_owned())
            .or_default()
            .push(action.as_str().to_owned());
        match self.fail_on.get(instance_id) {
            Some(reason) => OpOutcome {
                ok: false,
                message: reason.value().clone(),
            },
            None => OpOutcome::ok(),
        }
    }
}

/// Per-instance outcome within an operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OperationResult {
    pub instance_id: String,
    pub ok: bool,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationStatus {
    /// Still dispatching (only visible transiently).
    Running,
    /// Every instance succeeded.
    Completed,
    /// Some instances failed (no stop-on-error, or failures unrelated).
    PartialFailure,
    /// Stopped dispatching new instances after a failure.
    StoppedEarly,
}

/// An operation record with per-instance results and observed concurrency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Operation {
    pub id: String,
    pub action: OperationAction,
    pub group: String,
    pub concurrency: usize,
    pub stop_on_error: bool,
    pub status: OperationStatus,
    pub results: Vec<OperationResult>,
    /// Peak number of instances in flight (proves the concurrency bound).
    pub peak_concurrency: usize,
    pub created_at_ms: u64,
    pub finished_at_ms: Option<u64>,
}

/// The operation engine. Holds the actuator and all operation records.
#[derive(Debug)]
pub struct OperationEngine {
    actuator: Arc<dyn OperationActuator>,
    operations: DashMap<String, Operation>,
    seq: AtomicU64,
}

impl OperationEngine {
    pub fn new<A: OperationActuator + 'static>(actuator: Arc<A>) -> Self {
        Self {
            actuator,
            operations: DashMap::new(),
            seq: AtomicU64::new(1),
        }
    }

    pub fn get(&self, id: &str) -> Option<Operation> {
        self.operations.get(id).map(|o| o.value().clone())
    }

    pub fn list(&self) -> Vec<Operation> {
        let mut out: Vec<_> = self.operations.iter().map(|e| e.value().clone()).collect();
        out.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms).then(a.id.cmp(&b.id)));
        out
    }

    /// Fan out an operation over `targets` with bounded concurrency.
    ///
    /// Each task acquires a semaphore permit before dispatch; a
    /// `stop-on-error` failure flips a shared flag that prevents not-yet-
    /// dispatched instances from starting, but never cancels those in flight.
    /// Results are returned in target order for stable API output.
    pub async fn execute(
        &self,
        req: OperationRequest,
        targets: Vec<String>,
        now_ms: u64,
    ) -> Operation {
        let id = format!("op-{}", self.seq.fetch_add(1, Ordering::Relaxed));
        let concurrency = req.concurrency.clamp(1, MAX_CONCURRENCY);
        let semaphore = Arc::new(Semaphore::new(concurrency));
        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let mut set = JoinSet::new();
        for (idx, target) in targets.into_iter().enumerate() {
            if req.stop_on_error && stop.load(Ordering::SeqCst) {
                break;
            }
            let permit = Arc::clone(&semaphore);
            let stop = Arc::clone(&stop);
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            let actuator = Arc::clone(&self.actuator);
            let action = req.action;
            let payload = req.payload.clone();
            let stop_on_error = req.stop_on_error;

            set.spawn(async move {
                let _permit = permit.acquire().await.expect("semaphore closed");
                // Re-check after acquiring: an earlier failure may have tripped
                // stop-on-error while this task waited for a permit.
                if stop_on_error && stop.load(Ordering::SeqCst) {
                    return (
                        idx,
                        OperationResult {
                            instance_id: target,
                            ok: false,
                            message: "skipped: stop-on-error".into(),
                        },
                    );
                }
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                // Yield so concurrent tasks overlap and the bound is observable.
                tokio::task::yield_now().await;
                // The actuator may perform blocking HTTP I/O (the real
                // HttpOperationActuator). Run it on a blocking worker so a slow
                // instance cannot stall a tokio worker. A panicked worker is
                // recorded as a failed outcome instead of aborting the fleet.
                let exec_target = target.clone();
                let outcome = tokio::task::spawn_blocking(move || {
                    actuator.execute(&exec_target, action, &payload)
                })
                .await
                .unwrap_or_else(|_| OpOutcome {
                    ok: false,
                    message: "actuator task panicked".into(),
                });
                active.fetch_sub(1, Ordering::SeqCst);
                if !outcome.ok && stop_on_error {
                    stop.store(true, Ordering::SeqCst);
                }
                (
                    idx,
                    OperationResult {
                        instance_id: target,
                        ok: outcome.ok,
                        message: outcome.message,
                    },
                )
            });
        }

        let mut indexed: Vec<(usize, OperationResult)> = Vec::new();
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(result) => indexed.push(result),
                Err(_) => {
                    // A task panicked; record it without aborting the fleet.
                    // Index is unknown, so append at the end.
                    indexed.push((
                        usize::MAX,
                        OperationResult {
                            instance_id: String::new(),
                            ok: false,
                            message: "task panicked".into(),
                        },
                    ));
                }
            }
        }
        indexed.sort_by_key(|(idx, _)| *idx);
        let results: Vec<OperationResult> = indexed.into_iter().map(|(_, r)| r).collect();

        let all_ok = results.iter().all(|r| r.ok);
        let stopped = results.iter().any(|r| r.message.starts_with("skipped:"));
        let status = if all_ok {
            OperationStatus::Completed
        } else if stopped {
            OperationStatus::StoppedEarly
        } else {
            OperationStatus::PartialFailure
        };

        let operation = Operation {
            id: id.clone(),
            action: req.action,
            group: req.group,
            concurrency,
            stop_on_error: req.stop_on_error,
            status,
            results,
            peak_concurrency: peak.load(Ordering::SeqCst),
            created_at_ms: now_ms,
            finished_at_ms: Some(now_ms),
        };
        self.operations.insert(id, operation.clone());
        operation
    }
}

/// Shared operation engine handle.
pub type SharedOperationEngine = Arc<OperationEngine>;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn req(concurrency: usize, stop_on_error: bool) -> OperationRequest {
        OperationRequest {
            action: OperationAction::DnsFlush,
            group: String::new(),
            payload: json!({}),
            concurrency,
            stop_on_error,
        }
    }

    fn targets(n: usize) -> Vec<String> {
        (1..=n).map(|i| format!("i{i}")).collect()
    }

    #[test]
    fn action_endpoint_mapping() {
        assert_eq!(
            OperationAction::ModeSwitch.kernel_endpoint(),
            "PATCH /configs"
        );
        assert_eq!(
            OperationAction::ConnectionClose.kernel_endpoint(),
            "DELETE /connections"
        );
        assert_eq!(OperationAction::ConfigApply.as_str(), "config_apply");
    }

    #[tokio::test]
    async fn fanout_executes_all_and_records_results() {
        let act = Arc::new(RecordingOperationActuator::new());
        let engine = OperationEngine::new(Arc::clone(&act));
        let op = engine.execute(req(4, false), targets(6), 1000).await;
        assert_eq!(op.status, OperationStatus::Completed);
        assert_eq!(op.results.len(), 6);
        assert!(op.results.iter().all(|r| r.ok));
        assert_eq!(act.calls("i1"), vec!["dns_flush"]);
        assert!(op.peak_concurrency >= 1 && op.peak_concurrency <= 4);
        assert_eq!(engine.get(&op.id).unwrap().results.len(), 6);
    }

    #[tokio::test]
    async fn concurrency_is_bounded() {
        let act = Arc::new(RecordingOperationActuator::new());
        let engine = OperationEngine::new(act);
        // Many targets, tiny concurrency -> peak must not exceed the bound.
        let op = engine.execute(req(2, false), targets(20), 1000).await;
        assert_eq!(op.status, OperationStatus::Completed);
        assert!(op.peak_concurrency <= 2, "peak {} > 2", op.peak_concurrency);
    }

    #[tokio::test]
    async fn concurrency_clamped_to_max() {
        let act = Arc::new(RecordingOperationActuator::new());
        let engine = OperationEngine::new(act);
        let op = engine.execute(req(1000, false), targets(3), 1000).await;
        assert_eq!(op.concurrency, MAX_CONCURRENCY);
    }

    #[tokio::test]
    async fn partial_failure_is_recorded_not_atomic() {
        let act = Arc::new(RecordingOperationActuator::new());
        act.fail_instance("i3", "dial timeout");
        let engine = OperationEngine::new(act);
        let op = engine.execute(req(4, false), targets(5), 1000).await;
        assert_eq!(op.status, OperationStatus::PartialFailure);
        assert_eq!(op.results.len(), 5);
        let failed: Vec<_> = op.results.iter().filter(|r| !r.ok).collect();
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].instance_id, "i3");
        assert_eq!(failed[0].message, "dial timeout");
    }

    #[tokio::test]
    async fn stop_on_error_prevents_new_dispatches() {
        let act = Arc::new(RecordingOperationActuator::new());
        act.fail_instance("i1", "refused");
        let engine = OperationEngine::new(Arc::clone(&act));
        // concurrency=1 makes the ordering deterministic: i1 fails first,
        // subsequent instances are skipped before dispatch.
        let op = engine.execute(req(1, true), targets(5), 1000).await;
        assert_eq!(op.status, OperationStatus::StoppedEarly);
        assert!(act.calls("i2").is_empty(), "i2 must not be dispatched");
        assert!(act.calls("i5").is_empty());
        assert!(
            op.results.iter().any(|r| r.message.starts_with("skipped:")),
            "skipped instances recorded with a message"
        );
    }

    #[tokio::test]
    async fn empty_targets_completes_with_no_results() {
        let act = Arc::new(RecordingOperationActuator::new());
        let engine = OperationEngine::new(act);
        let op = engine.execute(req(4, false), vec![], 1000).await;
        assert_eq!(op.status, OperationStatus::Completed);
        assert!(op.results.is_empty());
        assert_eq!(op.peak_concurrency, 0);
    }
}
