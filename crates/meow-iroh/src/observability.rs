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
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};

use crate::sticky::StickyStore;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use meow_common::{BillingSink, TrafficFlow};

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
    /// Target domain is on the P2-5 compliance blocklist; dial refused.
    Blocked,
}

impl DialOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Established => "established",
            Self::Failed => "failed",
            Self::NoCandidate => "no_candidate",
            Self::StickyFailClosed => "sticky_fail_closed",
            Self::QuotaExceeded => "quota_exceeded",
            Self::Blocked => "blocked",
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
    /// A source IP was temporarily banned after too many auth failures
    /// (OBS-04). `source` is already masked by the emitter.
    AuthBanned { source: String, ban_secs: u64 },
    /// Billing settlement queue is full; the event was dropped rather than
    /// blocking the data path (P1 §7: under-bill, never stall traffic).
    BillingBackpressure { trace_id: String },
    /// Billing sink failed on reserve/finalize/release; traffic proceeds
    /// without charging when safe to do so.
    BillingUnavailable { trace_id: String },
}

impl AlertKind {
    /// Stable Prometheus label value for this alert category (OBS-07).
    pub fn metric_name(&self) -> &'static str {
        match self {
            Self::EdgeOffline { .. } => "edge_offline",
            Self::ExitDrift { .. } => "exit_drift",
            Self::DuplicateExit { .. } => "duplicate_exit",
            Self::BreakerOpen { .. } => "breaker_open",
            Self::HighRelayRatio { .. } => "high_relay_ratio",
            Self::StickyFailClosed { .. } => "sticky_fail_closed",
            Self::QuotaExceeded { .. } => "quota_exceeded",
            Self::AuthBanned { .. } => "auth_banned",
            Self::BillingBackpressure { .. } => "billing_backpressure",
            Self::BillingUnavailable { .. } => "billing_unavailable",
        }
    }
}

/// One alert event.
#[derive(Debug, Clone)]
pub struct Alert {
    pub ts_ms: u64,
    /// OBS-08: correlates this alert with the request-level audit record that
    /// triggered it. `None` for alerts with no request context.
    pub trace_id: Option<String>,
    pub kind: AlertKind,
}

impl Alert {
    /// Construct an alert with no request context.
    pub fn new(kind: AlertKind) -> Self {
        Self {
            ts_ms: observability_now_ms(),
            trace_id: None,
            kind,
        }
    }

    /// Attach the trace id of the request that triggered this alert.
    pub fn with_trace(mut self, trace_id: impl Into<String>) -> Self {
        self.trace_id = Some(trace_id.into());
        self
    }
}

/// One buffered alert together with its process-stable id and operator
/// acknowledgement flag (exposed to the console).
#[derive(Debug, Clone)]
pub struct AlertRecord {
    pub id: u64,
    pub alert: Alert,
    pub acked: bool,
}

#[derive(Debug, Clone)]
struct LoggedAlert {
    id: u64,
    alert: Alert,
    acked: bool,
}

/// OBS-04: relay-ratio alerting policy.
#[derive(Debug, Clone, Copy)]
pub struct RelayPolicy {
    /// Minimum samples before a relay-ratio alert is considered.
    pub window: usize,
    /// Relay ratio above which an alert fires.
    pub threshold: f64,
}

impl Default for RelayPolicy {
    fn default() -> Self {
        Self {
            window: 20,
            threshold: 0.5,
        }
    }
}

/// OBS-04: bounded sliding window of recent link types for one edge.
#[derive(Debug)]
struct LinkWindow {
    /// Ring of recent samples: `true` = relay, `false` = direct.
    samples: Vec<bool>,
    next: usize,
    /// Whether the high-relay alert already fired for the current window,
    /// so a sustained high ratio does not emit on every sample.
    alerted: bool,
}

impl LinkWindow {
    fn new(capacity: usize) -> Self {
        Self {
            samples: Vec::with_capacity(capacity),
            next: 0,
            alerted: false,
        }
    }

    fn push(&mut self, via_relay: bool) -> f64 {
        if self.samples.len() < self.samples.capacity() {
            self.samples.push(via_relay);
        } else {
            self.samples[self.next] = via_relay;
            self.next = (self.next + 1) % self.samples.len();
        }
        let relay = self.samples.iter().filter(|&&v| v).count();
        relay as f64 / self.samples.len() as f64
    }

    fn reset_alert(&mut self) {
        self.alerted = false;
    }
}

/// Bounded audit ring + meters + egress history + alert broadcaster.
#[derive(Debug)]
pub struct Observability {
    audit: parking_lot::Mutex<Vec<AuditEvent>>,
    meters: DashMap<String, Arc<MeterCounters>>,
    egress: DashMap<EndpointId, EgressObservation>,
    /// OBS-03: recent link-type samples per edge for relay-ratio alerting.
    link_windows: DashMap<EndpointId, LinkWindow>,
    /// P1-2: live tunnel streams per edge (gateway-side load signal used by
    /// pool selection and `/api/iroh/edges`).
    active_streams: DashMap<EndpointId, Arc<AtomicUsize>>,
    /// P1-2: `REPLY_BUSY` refusals observed per edge.
    edge_busy_replies: DashMap<EndpointId, AtomicU64>,
    /// Minimum samples + relay ratio threshold for the alert.
    relay_policy: parking_lot::RwLock<RelayPolicy>,
    /// OBS-03: weak refs to sticky stores of live pools. On exit drift the
    /// recorder invalidates bindings for the drifted edge. Weak refs avoid
    /// keeping dropped pools alive.
    sticky_stores: parking_lot::Mutex<Vec<(u64, Weak<StickyStore>)>>,
    alerts: broadcast::Sender<Alert>,
    /// Bounded history so REST snapshots can show recent alerts even when
    /// nobody was subscribed at the time they fired.
    alert_log: parking_lot::Mutex<Vec<LoggedAlert>>,
    /// Monotonic id source for alert acknowledgements; ids are never reused.
    next_alert_id: AtomicU64,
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
            link_windows: DashMap::new(),
            active_streams: DashMap::new(),
            edge_busy_replies: DashMap::new(),
            relay_policy: parking_lot::RwLock::new(RelayPolicy::default()),
            sticky_stores: parking_lot::Mutex::new(Vec::new()),
            alerts,
            alert_log: parking_lot::Mutex::new(Vec::with_capacity(ALERT_CAPACITY)),
            next_alert_id: AtomicU64::new(0),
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

/// Mask a source IP for operator-facing alerts: keep the routing prefix,
/// zero out the host part (IPv4 /24, IPv6 /64). No full address is logged.
pub fn mask_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

/// OBS-04: emit an auth-ban alert from the app-layer `FailureLimiter` hook.
/// The source IP is masked before it enters the alert log.
pub fn emit_auth_banned(ip: IpAddr, ban: Duration) {
    observability().emit(Alert {
        ts_ms: now_ms(),
        trace_id: None,
        kind: AlertKind::AuthBanned {
            source: mask_ip(ip),
            ban_secs: ban.as_secs(),
        },
    });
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
                trace_id: None,
                kind: AlertKind::ExitDrift {
                    edge,
                    from,
                    to: ip.to_owned(),
                },
            });
            // OBS-03: the old IP's sticky bindings must not survive a drift —
            // a session pinned to the previous exit would leak to a new geo.
            self.invalidate_sticky_for(edge);
        }
        changed
    }

    /// OBS-03: register a pool's sticky store so drift can invalidate its
    /// bindings. Uses weak refs and prunes dead pools on each registration.
    pub fn register_sticky_store(&self, store: &Arc<StickyStore>) {
        let mut stores = self.sticky_stores.lock();
        stores.retain(|(_, weak)| weak.strong_count() > 0);
        let id = Arc::as_ptr(store) as usize as u64;
        if !stores.iter().any(|(k, _)| *k == id) {
            stores.push((id, Arc::downgrade(store)));
        }
    }

    /// Invalidate all sticky bindings for an edge across live pools.
    fn invalidate_sticky_for(&self, edge: EndpointId) {
        let stores: Vec<Weak<StickyStore>> = self
            .sticky_stores
            .lock()
            .iter()
            .map(|(_, weak)| Weak::clone(weak))
            .collect();
        for weak in stores {
            if let Some(store) = weak.upgrade() {
                store.invalidate_edge(edge);
            }
        }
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
                    trace_id: None,
                    kind: AlertKind::DuplicateExit {
                        edges: edges.clone(),
                        ip,
                    },
                });
            }
        }
    }

    /// OBS-04: configure the relay-ratio alerting window and threshold.
    pub fn set_relay_policy(&self, policy: RelayPolicy) {
        *self.relay_policy.write() = policy;
    }

    /// Current relay-ratio policy.
    pub fn relay_policy(&self) -> RelayPolicy {
        *self.relay_policy.read()
    }

    /// OBS-04: record one link observation for an edge. The data source is
    /// injected by the caller (real iroh connection-type reporting is wired
    /// in the live gateway; offline tests feed it directly). When enough
    /// samples exist and the relay ratio crosses the threshold, a single
    /// `HighRelayRatio` alert fires until the ratio drops below threshold.
    pub fn record_edge_link(&self, edge: EndpointId, via_relay: bool) -> f64 {
        let (window, threshold) = {
            let p = *self.relay_policy.read();
            (p.window.max(1), p.threshold)
        };
        let mut entry = self
            .link_windows
            .entry(edge)
            .or_insert_with(|| LinkWindow::new(window));
        // If the configured window grew, grow the backing ring too.
        if entry.samples.capacity() < window {
            let mut fresh = LinkWindow::new(window);
            for &s in &entry.samples {
                fresh.samples.push(s);
            }
            *entry = fresh;
        }
        let ratio = entry.push(via_relay);
        let should_alert = entry.samples.len() >= window && ratio > threshold;
        if should_alert && !entry.alerted {
            entry.alerted = true;
            drop(entry);
            self.emit(Alert {
                ts_ms: now_ms(),
                trace_id: None,
                kind: AlertKind::HighRelayRatio { edge, ratio },
            });
        } else if !should_alert && entry.alerted {
            entry.reset_alert();
        }
        ratio
    }

    /// Relay ratio per edge with sample count, for REST/diagnostics.
    pub fn relay_ratio_snapshot(&self) -> Vec<(EndpointId, f64, usize)> {
        let mut out: Vec<_> = self
            .link_windows
            .iter()
            .map(|e| {
                let relay = e.value().samples.iter().filter(|&&v| v).count();
                let n = e.value().samples.len();
                let ratio = if n == 0 { 0.0 } else { relay as f64 / n as f64 };
                (*e.key(), ratio, n)
            })
            .collect();
        out.sort_by_key(|(id, _, _)| format!("{id:?}"));
        out
    }

    /// P1-2: fetch (creating if needed) the active-stream counter for `edge`.
    /// The shared `Arc` is owned by an [`ActiveStreamGuard`] for each live
    /// tunnel so the count returns to zero when the tunnel closes.
    pub fn edge_stream_counter(&self, edge: EndpointId) -> Arc<AtomicUsize> {
        let entry = self
            .active_streams
            .entry(edge)
            .or_insert_with(|| Arc::new(AtomicUsize::new(0)));
        Arc::clone(entry.value())
    }

    /// P1-2: live tunnel streams currently open through `edge`.
    pub fn edge_active_streams(&self, edge: &EndpointId) -> usize {
        self.active_streams
            .get(edge)
            .map_or(0, |counter| counter.load(Ordering::Acquire))
    }

    /// Snapshot of every edge's active stream count, sorted by edge id.
    pub fn active_stream_snapshot(&self) -> Vec<(EndpointId, usize)> {
        let mut out: Vec<_> = self
            .active_streams
            .iter()
            .map(|e| (*e.key(), e.value().load(Ordering::Acquire)))
            .collect();
        out.sort_by_key(|(id, _)| format!("{id:?}"));
        out
    }

    /// P1-2: record a `REPLY_BUSY` refusal from `edge` (admission full).
    pub fn record_edge_busy(&self, edge: EndpointId) {
        self.edge_busy_replies
            .entry(edge)
            .or_default()
            .fetch_add(1, Ordering::Relaxed);
    }

    /// P1-2: total `REPLY_BUSY` refusals observed from `edge`.
    pub fn edge_busy_replies(&self, edge: &EndpointId) -> u64 {
        self.edge_busy_replies
            .get(edge)
            .map_or(0, |count| count.load(Ordering::Relaxed))
    }

    /// Snapshot of per-edge busy refusals, sorted by edge id.
    pub fn edge_busy_snapshot(&self) -> Vec<(EndpointId, u64)> {
        let mut out: Vec<_> = self
            .edge_busy_replies
            .iter()
            .map(|e| (*e.key(), e.value().load(Ordering::Relaxed)))
            .collect();
        out.sort_by_key(|(id, _)| format!("{id:?}"));
        out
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
        let id = self.next_alert_id.fetch_add(1, Ordering::Relaxed) + 1;
        {
            let mut log = self.alert_log.lock();
            if log.len() == ALERT_CAPACITY {
                log.remove(0);
            }
            log.push(LoggedAlert {
                id,
                alert: alert.clone(),
                acked: false,
            });
        }
        let _ = self.alerts.send(alert);
    }

    /// Snapshot of recent alerts, oldest first.
    pub fn alert_snapshot(&self) -> Vec<Alert> {
        self.alert_log
            .lock()
            .iter()
            .map(|entry| entry.alert.clone())
            .collect()
    }

    /// Snapshot of recent alerts with ids and acknowledgement flags, oldest
    /// first.
    pub fn alert_records(&self) -> Vec<AlertRecord> {
        self.alert_log
            .lock()
            .iter()
            .map(|entry| AlertRecord {
                id: entry.id,
                alert: entry.alert.clone(),
                acked: entry.acked,
            })
            .collect()
    }

    /// Mark one buffered alert as acknowledged. Returns false when the id is
    /// unknown or has already been evicted from the ring.
    pub fn ack_alert(&self, id: u64) -> bool {
        let mut log = self.alert_log.lock();
        match log.iter_mut().find(|entry| entry.id == id) {
            Some(entry) => {
                entry.acked = true;
                true
            }
            None => false,
        }
    }

    /// Subscribe to the alert channel.
    pub fn subscribe_alerts(&self) -> broadcast::Receiver<Alert> {
        self.alerts.subscribe()
    }

    /// OBS-07: render the data-plane diagnostic surface as Prometheus text
    /// exposition (v0.0.4). Credentials are hashed to an opaque short label
    /// and edge ids are shortened, so no token, username, or full endpoint
    /// id leaves the process via the metrics endpoint.
    pub fn prometheus_text(&self) -> String {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;

        fn cred_label(credential: &str) -> String {
            let digest = Sha256::digest(credential.as_bytes());
            let hex = hex::encode(digest);
            format!("cred_{}", &hex[..8])
        }
        fn esc(s: &str) -> String {
            s.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
        }

        let mut out = String::new();
        let _ = writeln!(
            out,
            "# HELP meow_credential_bytes_out Bytes uploaded by a credential (gateway direction)."
        );
        let _ = writeln!(out, "# TYPE meow_credential_bytes_out counter");
        let _ = writeln!(
            out,
            "# HELP meow_credential_bytes_in Bytes downloaded by a credential (edge direction)."
        );
        let _ = writeln!(out, "# TYPE meow_credential_bytes_in counter");
        let _ = writeln!(
            out,
            "# HELP meow_credential_requests Dial requests by a credential."
        );
        let _ = writeln!(out, "# TYPE meow_credential_requests counter");
        for m in self.meter_snapshot() {
            let label = esc(&cred_label(&m.credential));
            let _ = writeln!(
                out,
                "meow_credential_bytes_out{{credential=\"{label}\"}} {}",
                m.bytes_out
            );
            let _ = writeln!(
                out,
                "meow_credential_bytes_in{{credential=\"{label}\"}} {}",
                m.bytes_in
            );
            let _ = writeln!(
                out,
                "meow_credential_requests{{credential=\"{label}\"}} {}",
                m.requests
            );
        }

        let quota = self.quota_snapshot();
        let _ = writeln!(
            out,
            "# HELP meow_quota_used Observed bytes (out+in) for quota evaluation."
        );
        let _ = writeln!(out, "# TYPE meow_quota_used gauge");
        let _ = writeln!(
            out,
            "# HELP meow_quota_limit Effective byte limit for a credential (0 = unlimited)."
        );
        let _ = writeln!(out, "# TYPE meow_quota_limit gauge");
        for m in self.meter_snapshot() {
            let label = esc(&cred_label(&m.credential));
            let limit = quota
                .per_credential
                .get(&m.credential)
                .copied()
                .or(quota.default_limit)
                .unwrap_or(0);
            let _ = writeln!(
                out,
                "meow_quota_used{{credential=\"{label}\"}} {}",
                m.bytes_out.saturating_add(m.bytes_in)
            );
            let _ = writeln!(out, "meow_quota_limit{{credential=\"{label}\"}} {limit}");
        }

        let mut alert_counts: HashMap<&'static str, usize> = HashMap::new();
        for a in self.alert_snapshot() {
            *alert_counts.entry(a.kind.metric_name()).or_insert(0) += 1;
        }
        let _ = writeln!(
            out,
            "# HELP meow_alert_total Alerts observed by kind (bounded in-memory window)."
        );
        let _ = writeln!(out, "# TYPE meow_alert_total counter");
        let mut kinds: Vec<_> = alert_counts.into_iter().collect();
        kinds.sort_by_key(|(k, _)| *k);
        for (kind, count) in kinds {
            let _ = writeln!(out, "meow_alert_total{{kind=\"{kind}\"}} {count}");
        }

        let _ = writeln!(
            out,
            "# HELP meow_egress_changes Observed egress IP changes for an edge."
        );
        let _ = writeln!(out, "# TYPE meow_egress_changes counter");
        for (edge, obs) in self.egress_snapshot() {
            let _ = writeln!(
                out,
                "meow_egress_changes{{edge=\"{}\"}} {}",
                edge.fmt_short(),
                obs.changes
            );
        }

        let _ = writeln!(
            out,
            "# HELP meow_relay_ratio Recent relay-link ratio for an edge (0-1)."
        );
        let _ = writeln!(out, "# TYPE meow_relay_ratio gauge");
        for (edge, ratio, _samples) in self.relay_ratio_snapshot() {
            let _ = writeln!(
                out,
                "meow_relay_ratio{{edge=\"{}\"}} {ratio:.6}",
                edge.fmt_short()
            );
        }

        // P1-2: per-edge live stream load and REPLY_BUSY refusals.
        let _ = writeln!(
            out,
            "# HELP meow_edge_active_streams Live tunneled streams per edge (gateway side)."
        );
        let _ = writeln!(out, "# TYPE meow_edge_active_streams gauge");
        for (edge, active) in self.active_stream_snapshot() {
            let _ = writeln!(
                out,
                "meow_edge_active_streams{{edge=\"{}\"}} {active}",
                edge.fmt_short()
            );
        }
        let _ = writeln!(
            out,
            "# HELP meow_edge_busy_replies_total Streams refused with REPLY_BUSY per edge."
        );
        let _ = writeln!(out, "# TYPE meow_edge_busy_replies_total counter");
        for (edge, count) in self.edge_busy_snapshot() {
            let _ = writeln!(
                out,
                "meow_edge_busy_replies_total{{edge=\"{}\"}} {count}",
                edge.fmt_short()
            );
        }

        // P2-6: remote ingest backlog and failure counters from the gateway's
        // spooling sink (all zeros when remote billing is not installed).
        let ingest = crate::remote_billing::global_stats().unwrap_or_default();
        let _ = writeln!(
            out,
            "# HELP meow_billing_ingest_pending Spooled gateway settlements awaiting delivery (ingest backlog)."
        );
        let _ = writeln!(out, "# TYPE meow_billing_ingest_pending gauge");
        let _ = writeln!(out, "meow_billing_ingest_pending {}", ingest.pending);
        let _ = writeln!(
            out,
            "# HELP meow_billing_ingest_spooled_total Settlements spooled after a transient ingest failure."
        );
        let _ = writeln!(out, "# TYPE meow_billing_ingest_spooled_total counter");
        let _ = writeln!(
            out,
            "meow_billing_ingest_spooled_total {}",
            ingest.spooled_total
        );
        let _ = writeln!(
            out,
            "# HELP meow_billing_ingest_delivered_total Successful ingest deliveries (direct and replayed)."
        );
        let _ = writeln!(out, "# TYPE meow_billing_ingest_delivered_total counter");
        let _ = writeln!(
            out,
            "meow_billing_ingest_delivered_total {}",
            ingest.delivered_total
        );
        let _ = writeln!(
            out,
            "# HELP meow_billing_ingest_dropped_total Permanently rejected ingest operations dropped without replay."
        );
        let _ = writeln!(out, "# TYPE meow_billing_ingest_dropped_total counter");
        let _ = writeln!(
            out,
            "meow_billing_ingest_dropped_total {}",
            ingest.dropped_permanent
        );
        let _ = writeln!(
            out,
            "# HELP meow_billing_ingest_errors_total Spool write failures and overflow rejections."
        );
        let _ = writeln!(out, "# TYPE meow_billing_ingest_errors_total counter");
        let _ = writeln!(
            out,
            "meow_billing_ingest_errors_total {}",
            ingest.spool_errors
        );
        out
    }
}

// ─── Process-global recorder ────────────────────────────────────────────────

static OBSERVABILITY: OnceLock<Arc<Observability>> = OnceLock::new();

/// Process-global observability recorder. Always available (no config needed).
pub fn observability() -> &'static Arc<Observability> {
    OBSERVABILITY.get_or_init(|| Arc::new(Observability::default()))
}

/// P1-2: RAII guard for one live edge tunnel. Acquiring it increments the
/// edge's active-stream counter; dropping it — normal close, stream reset,
/// copy error or task cancellation — decrements the counter exactly once.
#[derive(Debug)]
pub struct ActiveStreamGuard {
    edge: EndpointId,
    counter: Arc<AtomicUsize>,
}

impl ActiveStreamGuard {
    /// Increment `edge`'s active-stream counter and return its guard.
    pub fn acquire(edge: EndpointId) -> Self {
        let counter = observability().edge_stream_counter(edge);
        counter.fetch_add(1, Ordering::AcqRel);
        Self { edge, counter }
    }

    /// Edge this guard was acquired for.
    pub fn edge(&self) -> EndpointId {
        self.edge
    }

    /// Current value of the shared per-edge counter.
    pub fn count(&self) -> usize {
        self.counter.load(Ordering::Acquire)
    }
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        let prev = self.counter.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "edge active stream counter underflow");
    }
}

// ─── Injected billing sink ─────────────────────────────────────────────────

static BILLING_SINK: OnceLock<parking_lot::RwLock<Option<Arc<dyn BillingSink>>>> = OnceLock::new();

/// Install (or remove with `None`) the process-wide billing sink used by the
/// residential pool. Startup wiring injects a channel-backed `Ledger` sink;
/// when absent, the data plane runs unmetered and never blocks on billing.
pub fn set_billing_sink(sink: Option<Arc<dyn BillingSink>>) {
    *BILLING_SINK
        .get_or_init(|| parking_lot::RwLock::new(None))
        .write() = sink;
}

/// Current billing sink, if billing is enabled.
pub fn billing_sink() -> Option<Arc<dyn BillingSink>> {
    BILLING_SINK.get().and_then(|lock| lock.read().clone())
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
    fn egress_drift_invalidates_registered_sticky_bindings() {
        use crate::sticky::StickyStore;
        use smol_str::SmolStr;

        let obs = Observability::default();
        let store = Arc::new(StickyStore::new(Duration::from_secs(60)));
        obs.register_sticky_store(&store);
        let e = edge(5);
        let key = (SmolStr::from("tenant"), SmolStr::from("session"));
        store.bind(key.clone(), e);
        assert!(store.get(&key).is_some(), "binding present before drift");

        obs.observe_egress(e, "203.0.113.10"); // initial
        assert!(obs.observe_egress(e, "203.0.113.11"), "drift detected");
        assert!(store.get(&key).is_none(), "binding invalidated after drift");
    }

    #[test]
    fn high_relay_ratio_fires_once_and_recovers() {
        let obs = Observability::default();
        obs.set_relay_policy(RelayPolicy {
            window: 4,
            threshold: 0.5,
        });
        let mut rx = obs.subscribe_alerts();
        let e = edge(9);
        // 3 relay / 4 samples = 0.75 > 0.5 → alert on the 4th sample.
        for via in [true, true, true, false] {
            obs.record_edge_link(e, via);
        }
        let fired = rx.try_recv().expect("high relay alert emitted");
        assert!(matches!(fired.kind, AlertKind::HighRelayRatio { .. }));
        // Sustained high ratio does not emit again.
        obs.record_edge_link(e, true);
        assert!(
            rx.try_recv().is_err(),
            "no duplicate alert while above threshold"
        );
        // Dropping below threshold resets the latch.
        for _ in 0..4 {
            obs.record_edge_link(e, false);
        }
        for via in [true, true, true, false] {
            obs.record_edge_link(e, via);
        }
        assert!(rx.try_recv().is_ok(), "alert fires again after recovery");
    }

    #[test]
    fn mask_ip_keeps_prefix_only() {
        let v4: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(super::mask_ip(v4), "198.51.100.0/24");
        let v6: IpAddr = "2001:db8:abcd:1234:5678::1".parse().unwrap();
        let masked = super::mask_ip(v6);
        assert!(masked.starts_with("2001:db8:abcd:1234::") && masked.ends_with("/64"));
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
    fn alert_acknowledgement_marks_only_the_target_and_survives_snapshot() {
        let obs = Observability::default();
        let e = edge(4);
        obs.emit(Alert::new(AlertKind::EdgeOffline { edge: e }));
        obs.emit(Alert::new(AlertKind::BreakerOpen { edge: e }));
        let records = obs.alert_records();
        assert_eq!(records.len(), 2);
        let first = records[0].id;
        let second = records[1].id;
        assert_ne!(first, second);
        assert!(records.iter().all(|record| !record.acked));

        assert!(obs.ack_alert(first));
        assert!(!obs.ack_alert(u64::MAX), "unknown id is rejected");
        let after = obs.alert_records();
        assert!(after[0].acked);
        assert!(!after[1].acked);
        assert_eq!(after[0].id, first);
        // The legacy snapshot API stays unchanged (alerts only, no ack state).
        assert_eq!(obs.alert_snapshot().len(), 2);
        // Ids are never reused after acks.
        obs.emit(Alert::new(AlertKind::BreakerOpen { edge: e }));
        let third = obs.alert_records().pop().unwrap();
        assert!(third.id > second);
        assert!(!third.acked);
    }

    #[test]
    fn sticky_fail_closed_alert_reaches_log_and_subscribers() {
        let obs = Observability::default();
        let mut rx = obs.subscribe_alerts();
        let e = edge(4);
        obs.emit(Alert {
            ts_ms: now_ms(),
            trace_id: None,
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

    #[test]
    fn alert_trace_id_links_to_request_audit() {
        let trace = new_trace_id();
        let alert = Alert::new(AlertKind::StickyFailClosed {
            edge: edge(7),
            credential: "tenant".into(),
        })
        .with_trace(&trace);
        assert_eq!(alert.trace_id.as_deref(), Some(trace.as_str()));
        assert!(Alert::new(AlertKind::BreakerOpen { edge: edge(8) })
            .trace_id
            .is_none());
    }

    #[test]
    fn prometheus_text_is_scrapeable_and_redacted() {
        let obs = Observability::default();
        obs.meter("tenant-secret-user").add_io(12, 34);
        obs.meter("tenant-secret-user")
            .requests
            .store(2, Ordering::Relaxed);
        obs.emit(Alert {
            ts_ms: 1,
            trace_id: None,
            kind: AlertKind::QuotaExceeded {
                credential: "tenant-secret-user".into(),
                used: 46,
                limit: 40,
            },
        });
        let text = obs.prometheus_text();
        assert!(text.contains("# TYPE meow_credential_bytes_out counter"));
        assert!(text.contains("meow_credential_bytes_out{credential=\"cred_"));
        assert!(text.contains("# TYPE meow_alert_total counter"));
        assert!(text.contains("meow_alert_total{kind=\"quota_exceeded\"} 1"));
        assert!(text.contains("# TYPE meow_billing_ingest_pending gauge"));
        assert!(text.contains("meow_billing_ingest_pending "));
        assert!(text.contains("meow_billing_ingest_errors_total "));
        // No raw credential or secret material may appear in the exposition.
        assert!(!text.contains("tenant-secret-user"));
        assert!(!text.contains("secret"));
    }
}
