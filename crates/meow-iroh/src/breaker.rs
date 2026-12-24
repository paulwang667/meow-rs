//! Per-edge circuit breaker (spec §6.2/Phase 3): stop routing to an edge that
//! is repeatedly failing to establish a tunnel, and let it recover via a
//! half-open probe after a cooldown.
//!
//! The breaker only observes **dial/handshake** failures (an edge that cannot
//! open a stream or whose OPEN is refused). It never sees application bytes,
//! so it cannot misclassify a legitimate upstream reset as an edge failure.
//! Each edge is an independent circuit: one bad edge never takes down the
//! whole pool.
//!
//! State machine (per `EndpointId`):
//!
//! ```text
//!   Closed ──failures >= threshold──> Open ──cooldown elapsed──> HalfOpen
//!     ^                                 |                          |
//!     |                                 |                          |
//!     └──────── success ────────────────┘        success ───────────┘
//!                                      (failure from HalfOpen -> Open)
//! ```
//!
//! `HalfOpen` admits exactly one probe at a time (`probe_inflight` flag);
//! concurrent callers during a probe are rejected so a recovering edge is
//! not flooded. Reads are lock-free via `DashMap`; `tokio::time::Instant` is
//! used so tests can advance time deterministically.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use iroh::EndpointId;
use tokio::time::Instant;

/// Phase of one edge's circuit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerPhase {
    /// Normal operation; failures are counted.
    Closed,
    /// Tripped; no traffic until the cooldown elapses.
    Open,
    /// Cooldown elapsed; one probe is allowed to decide recovery.
    HalfOpen,
}

/// Read-only view of one edge's breaker, for diagnostics / REST.
#[derive(Debug, Clone)]
pub struct BreakerInfo {
    pub endpoint_id: EndpointId,
    pub phase: BreakerPhase,
    pub failures: u32,
    /// Remaining cooldown when Open (zero otherwise).
    pub retry_in: Duration,
}

#[derive(Debug)]
struct Circuit {
    phase: BreakerPhase,
    failures: u32,
    /// When Open: the instant after which a probe may be attempted.
    open_until: Option<Instant>,
    /// Guards the single HalfOpen probe. `true` while a probe is in flight.
    probe_inflight: AtomicBool,
}

impl Circuit {
    fn new() -> Self {
        Self {
            phase: BreakerPhase::Closed,
            failures: 0,
            open_until: None,
            probe_inflight: AtomicBool::new(false),
        }
    }
}

/// Tunables for the breaker. All edges in one pool share the same policy.
#[derive(Debug, Clone)]
pub struct BreakerConfig {
    /// Consecutive dial failures before tripping to Open. `0` disables the
    /// breaker entirely (every edge is always treated as Closed).
    pub failure_threshold: u32,
    /// How long an Open circuit stays open before allowing a half-open probe.
    pub cooldown: Duration,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            cooldown: Duration::from_secs(30),
        }
    }
}

/// A dashmap of per-edge circuits. Cheap to clone (shares the map + config).
#[derive(Debug, Clone)]
pub struct EdgeBreaker {
    circuits: Arc<DashMap<EndpointId, Circuit>>,
    /// P1-2: soft busy cooldowns (`REPLY_BUSY`). Kept separate from
    /// `circuits` so a full edge never counts as a failure or opens a circuit.
    busy_until: Arc<DashMap<EndpointId, Instant>>,
    config: BreakerConfig,
}

impl EdgeBreaker {
    pub fn new(config: BreakerConfig) -> Self {
        Self {
            circuits: Arc::new(DashMap::new()),
            busy_until: Arc::new(DashMap::new()),
            config,
        }
    }

    pub fn config(&self) -> &BreakerConfig {
        &self.config
    }

    /// Whether this edge should be excluded from candidate selection right
    /// now. A disabled breaker (threshold 0) never excludes anything.
    ///
    /// This is **side-effect free** with respect to the probe slot: it only
    /// performs the lazy Open→HalfOpen transition. The caller must separately
    /// call [`Self::try_acquire_probe`] before actually dialing a HalfOpen
    /// edge, so a candidate that is filtered but never dialed cannot leak a
    /// probe slot.
    pub fn is_open(&self, id: &EndpointId) -> bool {
        if self.config.failure_threshold == 0 {
            return false;
        }
        let Some(mut circuit) = self.circuits.get_mut(id) else {
            return false;
        };
        self.refresh_phase(&mut circuit);
        circuit.phase == BreakerPhase::Open
    }

    /// Try to claim the single HalfOpen probe slot for `id`.
    ///
    /// Returns `true` when the caller may proceed with the dial (either the
    /// circuit is Closed, or it claimed the HalfOpen probe). Returns `false`
    /// when the circuit is Open or another probe is already in flight. Every
    /// successful claim MUST be resolved with [`Self::record_success`] or
    /// [`Self::record_failure`], which clears the slot.
    pub fn try_acquire_probe(&self, id: &EndpointId) -> bool {
        if self.config.failure_threshold == 0 {
            return true;
        }
        let mut circuit = self.circuits.entry(*id).or_insert_with(Circuit::new);
        self.refresh_phase(&mut circuit);
        match circuit.phase {
            BreakerPhase::Open => false,
            BreakerPhase::HalfOpen => circuit
                .probe_inflight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok(),
            BreakerPhase::Closed => true,
        }
    }

    /// Record a successful dial for `id`. Resets the circuit to Closed.
    pub fn record_success(&self, id: &EndpointId) {
        if self.config.failure_threshold == 0 {
            return;
        }
        let Some(mut circuit) = self.circuits.get_mut(id) else {
            return;
        };
        circuit.phase = BreakerPhase::Closed;
        circuit.failures = 0;
        circuit.open_until = None;
        circuit.probe_inflight.store(false, Ordering::Release);
    }

    /// Record a failed dial for `id`. Increments the consecutive failure
    /// count; tripping to Open when the threshold is reached. A failure while
    /// HalfOpen (the probe failed) re-opens the circuit for a fresh cooldown.
    pub fn record_failure(&self, id: &EndpointId) {
        if self.config.failure_threshold == 0 {
            return;
        }
        let mut circuit = self.circuits.entry(*id).or_insert_with(Circuit::new);
        self.refresh_phase(&mut circuit);
        let was_open = circuit.phase == BreakerPhase::Open;
        circuit.failures = circuit.failures.saturating_add(1);
        circuit.probe_inflight.store(false, Ordering::Release);
        if circuit.failures >= self.config.failure_threshold
            || circuit.phase == BreakerPhase::HalfOpen
        {
            let transitioned = !was_open;
            circuit.phase = BreakerPhase::Open;
            circuit.open_until = Some(Instant::now() + self.config.cooldown);
            // OBS-04: only alert on the Closed→Open / HalfOpen→Open transition,
            // not on every failure while already open.
            if transitioned {
                crate::observability::observability().emit(crate::observability::Alert {
                    ts_ms: crate::observability::observability_now_ms(),
                    trace_id: None,
                    kind: crate::observability::AlertKind::BreakerOpen { edge: *id },
                });
            }
        }
    }

    /// P1-2: mark `id` as temporarily busy after a `REPLY_BUSY` refusal. This
    /// is a soft preference signal for candidate ordering only: it never
    /// increments failures and never opens the circuit (the edge is healthy,
    /// only at its stream admission cap).
    pub fn record_busy(&self, id: &EndpointId, cooldown: Duration) {
        self.busy_until.insert(*id, Instant::now() + cooldown);
    }

    /// Whether `id` is still inside its soft busy cooldown.
    pub fn is_busy(&self, id: &EndpointId) -> bool {
        self.busy_until
            .get(id)
            .is_some_and(|until| Instant::now() < *until)
    }

    /// Clear a soft busy cooldown once the edge successfully carries a dial.
    pub fn clear_busy(&self, id: &EndpointId) {
        self.busy_until.remove(id);
    }

    /// Snapshot of all circuits that have state, for diagnostics / REST.
    pub fn snapshot(&self) -> Vec<BreakerInfo> {
        let now = Instant::now();
        let mut out: Vec<BreakerInfo> = self
            .circuits
            .iter()
            .map(|entry| {
                let c = entry.value();
                let mut phase = c.phase;
                let mut retry_in = Duration::ZERO;
                if phase == BreakerPhase::Open {
                    if let Some(until) = c.open_until {
                        if now >= until {
                            phase = BreakerPhase::HalfOpen;
                        } else {
                            retry_in = until.duration_since(now);
                        }
                    }
                }
                BreakerInfo {
                    endpoint_id: *entry.key(),
                    phase,
                    failures: c.failures,
                    retry_in,
                }
            })
            .collect();
        out.sort_by_key(|b| format!("{:?}", b.endpoint_id));
        out
    }

    /// Lazily move Open → HalfOpen when the cooldown has elapsed.
    fn refresh_phase(&self, circuit: &mut Circuit) {
        if circuit.phase == BreakerPhase::Open {
            if let Some(until) = circuit.open_until {
                if Instant::now() >= until {
                    circuit.phase = BreakerPhase::HalfOpen;
                    circuit.open_until = None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    fn id(byte: u8) -> EndpointId {
        SecretKey::from_bytes(&[byte; 32]).public()
    }

    #[test]
    fn disabled_breaker_never_opens() {
        let b = EdgeBreaker::new(BreakerConfig {
            failure_threshold: 0,
            cooldown: Duration::from_secs(1),
        });
        let e = id(1);
        for _ in 0..10 {
            b.record_failure(&e);
        }
        assert!(!b.is_open(&e));
        assert!(b.snapshot().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn trips_after_threshold_and_recovers_via_half_open() {
        let b = EdgeBreaker::new(BreakerConfig {
            failure_threshold: 2,
            cooldown: Duration::from_secs(10),
        });
        let e = id(2);
        assert!(!b.is_open(&e));
        b.record_failure(&e);
        assert!(!b.is_open(&e));
        b.record_failure(&e);
        assert!(b.is_open(&e), "second failure trips the circuit");
        assert_eq!(b.snapshot()[0].phase, BreakerPhase::Open);

        tokio::time::advance(Duration::from_secs(10)).await;
        // Cooldown elapsed -> HalfOpen. is_open is side-effect free.
        assert!(!b.is_open(&e), "half-open edge is not excluded");
        assert!(b.try_acquire_probe(&e), "first probe claim succeeds");
        assert!(
            !b.try_acquire_probe(&e),
            "second concurrent probe is rejected"
        );
        b.record_success(&e);
        assert!(!b.is_open(&e), "successful probe closes the circuit");
        assert_eq!(b.snapshot()[0].phase, BreakerPhase::Closed);
        assert_eq!(b.snapshot()[0].failures, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_half_open_probe_reopens() {
        let b = EdgeBreaker::new(BreakerConfig {
            failure_threshold: 1,
            cooldown: Duration::from_secs(5),
        });
        let e = id(3);
        b.record_failure(&e);
        assert!(b.is_open(&e));
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(!b.is_open(&e)); // half-open, not excluded
        assert!(b.try_acquire_probe(&e)); // probe admitted
        b.record_failure(&e); // probe failed
        assert!(b.is_open(&e), "failed probe re-opens for a fresh cooldown");
        let snap = b.snapshot();
        assert_eq!(snap[0].phase, BreakerPhase::Open);
        assert!(snap[0].retry_in > Duration::ZERO);
    }

    #[test]
    fn circuits_are_independent() {
        let b = EdgeBreaker::new(BreakerConfig {
            failure_threshold: 1,
            cooldown: Duration::from_secs(10),
        });
        let a = id(4);
        let c = id(5);
        b.record_failure(&a);
        assert!(b.is_open(&a));
        assert!(!b.is_open(&c), "one edge's failure must not affect another");
    }

    #[tokio::test(start_paused = true)]
    async fn busy_is_a_soft_signal_not_a_circuit_failure() {
        let b = EdgeBreaker::new(BreakerConfig {
            failure_threshold: 1,
            cooldown: Duration::from_secs(10),
        });
        let e = id(6);
        b.record_busy(&e, Duration::from_secs(2));
        assert!(b.is_busy(&e));
        assert!(!b.is_open(&e), "busy must not open the circuit");
        assert!(
            b.snapshot().is_empty(),
            "busy must not create circuit/failure state"
        );
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(!b.is_busy(&e), "busy cooldown expires");
        b.record_busy(&e, Duration::from_secs(5));
        b.clear_busy(&e);
        assert!(!b.is_busy(&e), "clear_busy removes the cooldown");
    }
}
