//! OBS-01/02/03/04: request-level audit, per-credential metering, egress
//! drift / duplicate-exit detection, and a lightweight alert channel.
//!
//! All state is process-global and in-memory (a bounded ring for audit, atomic
//! counters for metering, a DashMap for egress history, a broadcast channel for
//! alerts). It is designed for the residential edge pool's diagnostic surface:
//! the REST views read snapshots; nothing here blocks the data path beyond an
//! atomic increment or a bounded append.
//!
//! Nothing in this module logs a credential password, edge token, or target
//! payload. Credentials are recorded as the username prefix only (the
//! targeting/session suffix is parsed separately and may appear in audit as
//! the `session` field but never as a secret).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use meow_common::TrafficFlow;

use dashmap::DashMap;
use iroh::EndpointId;
use tokio::sync::broadcast;

/// Maximum number of retained audit events (ring buffer).
pub const AUDIT_CAPACITY: usize = 2048;
/// Default alert channel capacity.
pub const ALERT_CAPACITY: usize = 256;

/// Outcome of one proxied dial attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialOutcome {
    /// Tunnel established and handed to the client.
    Established,
    /// Open/handshake refused or failed.
    Failed,
    /// No candidate matched (targeting fail-closed / all edges open-circuit).
    NoCandidate,
    /// Sticky-bound edge failed in strict mode (fail-closed, no move).
    StickyFailClosed,
    /// Credential exceeded its byte quota. With `enforce=false` this is
    /// recorded as an alert/audit but the dial proceeds (warn-only).
    QuotaExceeded,
}

impl DialOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Established => "established",
            Self::Failed => "failed",
            Self::NoCandidate => "no_candidate",
            Self::StickyFailClosed => "sticky_fail_closed",
            Self::QuotaExceeded => "quota_exceeded",
        }
    }
}

/// One append-only audit record for a dial attempt.
#[derive(Debug, Clone)]
pub struct AuditEvent {
    /// Unix milliseconds when the dial was attempted.
    pub ts_ms: u64,
    /// Process-unique id correlating this audit record with the live tunnel's
    /// byte counters. Format `{boot_ms:hex}-{seq:hex}`.
    pub trace_id: String,
    /// Credential username (targeting/session suffix stripped).
    pub credential: String,
    /// Sticky session id, when present.
    pub session: Option<String>,
    /// Target host:port (no payload).
    pub target: String,
    /// Edge that was selected, if any.
    pub edge: Option<EndpointId>,
    pub outcome: DialOutcome,
    /// Human-readable error class (no secrets), if failed.
    pub error: Option<String>,
    /// Live byte counters for this dial. Shared with the tunnel so the REST
    /// snapshot reports final totals without mutating the append-only ring.
    pub flow: Arc<TrafficFlow>,
}

/// An audit record with the live byte counters materialized into plain
/// fields. This is the REST-facing shape; the ring itself keeps the `Arc`
/// so totals stay current for the whole tunnel lifetime.
#[derive(Debug, Clone)]
pub struct AuditView {
    pub ts_ms: u64,
    pub trace_id: String,
    pub credential: String,
    pub session: Option<String>,
    pub target: String,
    pub edge: Option<EndpointId>,
    pub outcome: DialOutcome,
    pub error: Option<String>,
    pub bytes_out: u64,
    pub bytes_in: u64,
}

impl AuditEvent {
    /// Materialize the current byte totals into a REST-facing view.
    pub fn view(&self) -> AuditView {
        let (bytes_out, bytes_in) = self.flow.totals();
        AuditView {
            ts_ms: self.ts_ms,
            trace_id: self.trace_id.clone(),
            credential: self.credential.clone(),
            session: self.session.clone(),
            target: self.target.clone(),
            edge: self.edge,
            outcome: self.outcome,
            error: self.error.clone(),
            bytes_out,
            bytes_in,
        }
    }
}

/// Per-credential byte counters.
#[derive(Debug, Default)]
pub struct MeterCounters {
    pub bytes_out: AtomicU64,
    pub bytes_in: AtomicU64,
    pub requests: AtomicU64,
}

impl MeterCounters {
    /// Count bytes flowing gateway → edge (client upload) and edge → gateway
    /// (client download). Relaxed atomics are sufficient: this is diagnostics,
    /// not billing-grade accounting.
    pub fn add_io(&self, bytes_out: usize, bytes_in: usize) {
        if bytes_out > 0 {
            self.bytes_out
                .fetch_add(bytes_out as u64, Ordering::Relaxed);
        }
        if bytes_in > 0 {
            self.bytes_in.fetch_add(bytes_in as u64, Ordering::Relaxed);
        }
    }
}

/// Snapshot of one credential's metering.
#[derive(Debug, Clone)]
pub struct MeterInfo {
    pub credential: String,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub requests: u64,
}

/// OBS-02: byte quota policy. A credential's observed traffic is
/// `bytes_out + bytes_in` from its [`MeterCounters`]. `default_limit` applies
/// to every credential without an explicit override; `None` means unlimited.
/// `enforce=false` (the default) makes a breach warn-only (alert + audit,
/// dial proceeds); `enforce=true` makes the pool refuse the dial.
#[derive(Debug, Clone, Default)]
pub struct QuotaConfig {
    pub default_limit: Option<u64>,
    pub per_credential: HashMap<String, u64>,
    pub enforce: bool,
}

/// Result of checking one credential against the quota policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaDecision {
    /// Whether the dial may proceed under the current policy.
    pub allowed: bool,
    /// Whether the credential is over its byte limit (independent of policy).
    pub exceeded: bool,
    pub used: u64,
    pub limit: Option<u64>,
}

/// Observed egress history for drift detection.
#[derive(Debug, Clone)]
pub struct EgressObservation {
    pub ip: String,
    pub observed_at_ms: u64,
    pub changed_at_ms: u64,
    pub changes: u64,
    /// Whether another edge reported the same public IP at last observation.
    pub duplicate_of: Vec<EndpointId>,
}

/// Kinds of operational alerts.
#[derive(Debug, Clone, PartialEq)]
pub enum AlertKind {
    /// An edge connection was lost.
    EdgeOffline { edge: EndpointId },
    /// An edge's self-observed public IP changed.
    ExitDrift {
        edge: EndpointId,
        from: String,
        to: String,
    },
    /// Two edges share a public IP (likely same NAT / duplicate exit).
    DuplicateExit { edges: Vec<EndpointId>, ip: String },
    /// A circuit breaker opened for an edge.
    BreakerOpen { edge: EndpointId },
    /// The relay-fallback ratio for an edge crossed a threshold.
    HighRelayRatio { edge: EndpointId, ratio: f64 },
    /// A sticky-bound edge failed to dial. In strict mode the session stays
    /// pinned (fail-closed); in availability-first mode the binding is cleared
    /// for a later re-pick. Either way an operator should see it.
    StickyFailClosed {
        edge: EndpointId,
        credential: String,
    },
    /// A credential exceeded its byte quota (OBS-02).
    QuotaExceeded {
        credential: String,
        used: u64,
        limit: u64,
    },
}

/// One alert event.
#[derive(Debug, Clone)]
pub struct Alert {
    pub ts_ms: u64,
    pub kind: AlertKind,
}

/// Bounded audit ring + meters + egress history + alert broadcaster.
#[derive(Debug)]
pub struct Observability {
    audit: parking_lot::Mutex<Vec<AuditEvent>>,
    meters: DashMap<String, Arc<MeterCounters>>,
    egress: DashMap<EndpointId, EgressObservation>,
    alerts: broadcast::Sender<Alert>,
    /// Bounded history so REST snapshots can show recent alerts even when
    /// nobody was subscribed at the time they fired.
    alert_log: parking_lot::Mutex<Vec<Alert>>,
    /// OBS-02: byte quota policy, replaceable at runtime.
    quota: parking_lot::RwLock<QuotaConfig>,
}

impl Default for Observability {
    fn default() -> Self {
        let (alerts, _) = broadcast::channel(ALERT_CAPACITY);
        Self {
            audit: parking_lot::Mutex::new(Vec::with_capacity(AUDIT_CAPACITY)),
            meters: DashMap::new(),
            egress: DashMap::new(),
            alerts,
            alert_log: parking_lot::Mutex::new(Vec::with_capacity(ALERT_CAPACITY)),
            quota: parking_lot::RwLock::new(QuotaConfig::default()),
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis() as u64
}

/// Public timestamp helper for other modules recording audit events.
pub fn observability_now_ms() -> u64 {
    now_ms()
}

// Process-unique trace id: boot timestamp fixes a stable prefix, the atomic
// sequence guarantees uniqueness within the process. No new dependency and
// no coordination across threads is needed.
static TRACE_BOOT_MS: OnceLock<u64> = OnceLock::new();
static TRACE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Generate a process-unique trace id of the form `{boot_ms:hex}-{seq:hex}`.
pub fn new_trace_id() -> String {
    let boot = *TRACE_BOOT_MS.get_or_init(now_ms);
    let seq = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{boot:x}-{seq:x}")
}

impl Observability {
    /// Record one dial attempt in the audit ring.
    pub fn record_audit(&self, event: AuditEvent) {
        let mut ring = self.audit.lock();
        if ring.len() == AUDIT_CAPACITY {
            ring.remove(0);
        }
        ring.push(event);
    }

    /// Snapshot of the audit ring, oldest first, with live byte totals
    /// materialized into plain fields.
    pub fn audit_snapshot(&self) -> Vec<AuditView> {
        self.audit.lock().iter().map(AuditEvent::view).collect()
    }

    /// Fetch (creating if needed) the meter counters for a credential.
    pub fn meter(&self, credential: &str) -> Arc<MeterCounters> {
        self.meters
            .entry(credential.to_owned())
            .or_insert_with(|| Arc::new(MeterCounters::default()))
            .clone()
    }

    /// Replace the byte quota policy wholesale.
    pub fn set_quota(&self, config: QuotaConfig) {
        *self.quota.write() = config;
    }

    /// Snapshot of the current quota policy (per-credential limits included).
    pub fn quota_snapshot(&self) -> QuotaConfig {
        self.quota.read().clone()
    }

    /// OBS-02: check a credential's observed traffic against the quota policy.
    /// Pure decision: the caller emits alerts / refuses the dial as policy
    /// dictates. `used` is `bytes_out + bytes_in` (saturating).
    pub fn check_quota(&self, credential: &str) -> QuotaDecision {
        let (limit, enforce) = {
            let q = self.quota.read();
            let limit = q
                .per_credential
                .get(credential)
                .copied()
                .or(q.default_limit);
            (limit, q.enforce)
        };
        let m = self.meter(credential);
        let bytes_out = m.bytes_out.load(Ordering::Relaxed);
        let bytes_in = m.bytes_in.load(Ordering::Relaxed);
        let used = bytes_out.saturating_add(bytes_in);
        let exceeded = limit.is_some_and(|limit| used > limit);
        QuotaDecision {
            allowed: !(exceeded && enforce),
            exceeded,
            used,
            limit,
        }
    }

    /// Snapshot of all credential meters, sorted by credential.
    pub fn meter_snapshot(&self) -> Vec<MeterInfo> {
        let mut out: Vec<MeterInfo> = self
            .meters
            .iter()
            .map(|e| MeterInfo {
                credential: e.key().clone(),
                bytes_out: e.value().bytes_out.load(Ordering::Relaxed),
                bytes_in: e.value().bytes_in.load(Ordering::Relaxed),
                requests: e.value().requests.load(Ordering::Relaxed),
            })
            .collect();
        out.sort_by(|a, b| a.credential.cmp(&b.credential));
        out
    }

    /// Observe an edge's egress IP. Returns true if the IP changed from the
    /// previous observation (exit drift), firing an alert in that case.
    pub fn observe_egress(&self, edge: EndpointId, ip: &str) -> bool {
        if ip.is_empty() {
            return false;
        }
        let ts = now_ms();
        let mut entry = self
            .egress
            .entry(edge)
            .or_insert_with(|| EgressObservation {
                ip: ip.to_owned(),
                observed_at_ms: ts,
                changed_at_ms: ts,
                changes: 0,
                duplicate_of: Vec::new(),
            });
        let changed = entry.ip != ip;
        if changed {
            let from = entry.ip.clone();
            entry.ip = ip.to_owned();
            entry.changed_at_ms = ts;
            entry.changes += 1;
            drop(entry);
            self.emit(Alert {
                ts_ms: ts,
                kind: AlertKind::ExitDrift {
                    edge,
                    from,
                    to: ip.to_owned(),
                },
            });
        }
        changed
    }

    /// Recompute duplicate exits: edges that reported the same public IP.
    /// Fires a `DuplicateExit` alert for each IP shared by >1 edge.
    pub fn recompute_duplicates(&self) {
        let mut by_ip: HashMap<String, Vec<EndpointId>> = HashMap::new();
        for e in &self.egress {
            by_ip
                .entry(e.value().ip.clone())
                .or_default()
                .push(*e.key());
        }
        for (ip, edges) in by_ip {
            if edges.len() > 1 {
                for edge in &edges {
                    if let Some(mut obs) = self.egress.get_mut(edge) {
                        obs.duplicate_of = edges.iter().copied().filter(|e| e != edge).collect();
                    }
                }
                self.emit(Alert {
                    ts_ms: now_ms(),
                    kind: AlertKind::DuplicateExit {
                        edges: edges.clone(),
                        ip,
                    },
                });
            }
        }
    }

    /// Snapshot of egress observations, sorted by edge id.
    pub fn egress_snapshot(&self) -> Vec<(EndpointId, EgressObservation)> {
        let mut out: Vec<_> = self
            .egress
            .iter()
            .map(|e| (*e.key(), e.value().clone()))
            .collect();
        out.sort_by_key(|(id, _)| format!("{id:?}"));
        out
    }

    /// Emit an operational alert: append to the bounded history and fan out
    /// to live subscribers (a missing subscriber is not an error).
    pub fn emit(&self, alert: Alert) {
        {
            let mut log = self.alert_log.lock();
            if log.len() == ALERT_CAPACITY {
                log.remove(0);
            }
            log.push(alert.clone());
        }
        let _ = self.alerts.send(alert);
    }

    /// Snapshot of recent alerts, oldest first.
    pub fn alert_snapshot(&self) -> Vec<Alert> {
        self.alert_log.lock().clone()
    }

    /// Subscribe to the alert channel.
    pub fn subscribe_alerts(&self) -> broadcast::Receiver<Alert> {
        self.alerts.subscribe()
    }
}

// ─── Process-global recorder ────────────────────────────────────────────────

static OBSERVABILITY: OnceLock<Arc<Observability>> = OnceLock::new();

/// Process-global observability recorder. Always available (no config needed).
pub fn observability() -> &'static Arc<Observability> {
    OBSERVABILITY.get_or_init(|| Arc::new(Observability::default()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    fn edge(b: u8) -> EndpointId {
        SecretKey::from_bytes(&[b; 32]).public()
    }

    #[test]
    fn audit_ring_is_bounded_and_ordered() {
        let obs = Observability::default();
        for i in 0..AUDIT_CAPACITY + 10 {
            obs.record_audit(AuditEvent {
                ts_ms: i as u64,
                trace_id: new_trace_id(),
                credential: format!("u{i}"),
                session: None,
                target: "example.com:443".into(),
                edge: None,
                outcome: DialOutcome::Established,
                error: None,
                flow: Arc::new(TrafficFlow::default()),
            });
        }
        let snap = obs.audit_snapshot();
        assert_eq!(snap.len(), AUDIT_CAPACITY);
        assert_eq!(snap[0].credential, "u10", "oldest entries evicted first");
        assert_eq!(
            snap.last().unwrap().credential,
            format!("u{}", AUDIT_CAPACITY + 9)
        );
    }

    #[test]
    fn audit_view_exposes_trace_id_and_live_bytes() {
        let obs = Observability::default();
        let flow = Arc::new(TrafficFlow::default());
        obs.record_audit(AuditEvent {
            ts_ms: 7,
            trace_id: "abc-1".into(),
            credential: "u".into(),
            session: None,
            target: "example.com:443".into(),
            edge: None,
            outcome: DialOutcome::Established,
            error: None,
            flow: Arc::clone(&flow),
        });
        flow.add_io(11, 22);
        let snap = obs.audit_snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].trace_id, "abc-1");
        assert_eq!(snap[0].bytes_out, 11);
        assert_eq!(snap[0].bytes_in, 22);
        // Bytes are live: a later write is reflected without re-appending.
        flow.add_io(3, 0);
        assert_eq!(obs.audit_snapshot()[0].bytes_out, 14);
    }

    #[test]
    fn trace_ids_are_process_unique() {
        let a = super::new_trace_id();
        let b = super::new_trace_id();
        assert_ne!(a, b);
        assert!(a.contains('-') && b.contains('-'));
    }

    #[test]
    fn metering_accumulates_per_credential() {
        let obs = Observability::default();
        let m = obs.meter("acme");
        m.bytes_out.fetch_add(100, Ordering::Relaxed);
        m.bytes_in.fetch_add(50, Ordering::Relaxed);
        m.requests.fetch_add(1, Ordering::Relaxed);
        let snap = obs.meter_snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].bytes_out, 100);
        assert_eq!(snap[0].bytes_in, 50);
        assert_eq!(snap[0].requests, 1);
    }

    #[test]
    fn quota_checks_default_override_and_enforce() {
        let obs = Observability::default();
        // Unlimited by default.
        let d = obs.check_quota("u");
        assert!(d.allowed && !d.exceeded && d.limit.is_none());
        obs.meter("u").bytes_out.fetch_add(60, Ordering::Relaxed);
        obs.meter("u").bytes_in.fetch_add(40, Ordering::Relaxed);

        // Default limit 200: not exceeded (used=100).
        obs.set_quota(QuotaConfig {
            default_limit: Some(200),
            enforce: true,
            ..Default::default()
        });
        let d = obs.check_quota("u");
        assert!(d.allowed && !d.exceeded && d.used == 100 && d.limit == Some(200));

        // Per-credential override 80: exceeded and enforced → refused.
        obs.set_quota(QuotaConfig {
            default_limit: Some(200),
            per_credential: HashMap::from([("u".to_owned(), 80)]),
            enforce: true,
        });
        let d = obs.check_quota("u");
        assert!(!d.allowed && d.exceeded && d.limit == Some(80));

        // Warn-only: exceeded but still allowed.
        obs.set_quota(QuotaConfig {
            default_limit: Some(80),
            enforce: false,
            ..Default::default()
        });
        let d = obs.check_quota("u");
        assert!(d.allowed && d.exceeded);
    }

    #[test]
    fn egress_drift_raises_alert() {
        let obs = Observability::default();
        let mut rx = obs.subscribe_alerts();
        let e = edge(1);
        assert!(!obs.observe_egress(e, "203.0.113.1"));
        assert!(obs.observe_egress(e, "203.0.113.2"), "IP change is drift");
        let alert = rx.try_recv().expect("drift alert emitted");
        assert!(matches!(alert.kind, AlertKind::ExitDrift { .. }));
    }

    #[test]
    fn duplicate_exit_detected() {
        let obs = Observability::default();
        let mut rx = obs.subscribe_alerts();
        let (a, b) = (edge(2), edge(3));
        obs.observe_egress(a, "203.0.113.9");
        obs.observe_egress(b, "203.0.113.9");
        obs.recompute_duplicates();
        let alert = rx.try_recv().expect("duplicate alert emitted");
        assert!(matches!(alert.kind, AlertKind::DuplicateExit { .. }));
        let obs_a = obs
            .egress_snapshot()
            .into_iter()
            .find(|(id, _)| *id == a)
            .unwrap()
            .1;
        assert_eq!(obs_a.duplicate_of, vec![b]);
    }

    #[test]
    fn sticky_fail_closed_alert_reaches_log_and_subscribers() {
        let obs = Observability::default();
        let mut rx = obs.subscribe_alerts();
        let e = edge(4);
        obs.emit(Alert {
            ts_ms: now_ms(),
            kind: AlertKind::StickyFailClosed {
                edge: e,
                credential: "tenant".into(),
            },
        });
        let live = rx.try_recv().expect("subscriber got the alert");
        assert!(matches!(live.kind, AlertKind::StickyFailClosed { .. }));
        let snapshot = obs.alert_snapshot();
        assert_eq!(snapshot.len(), 1);
        assert!(matches!(
            &snapshot[0].kind,
            AlertKind::StickyFailClosed { edge, credential }
                if *edge == e && credential == "tenant"
        ));
    }
}
