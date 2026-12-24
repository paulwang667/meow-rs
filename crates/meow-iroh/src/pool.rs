//! `residential-pool` outbound group (spec §6.2/§6.4): the one genuinely new
//! routing layer meow's generic groups cannot express — geo targeting plus
//! per-(credential, session) sticky edges.
//!
//! The group holds a strong-typed list of [`IrohAdapter`] members (each is one
//! residential edge) so it can read their declared [`EdgeTags`]. On every dial
//! it:
//!
//! 1. parses the proxy username (`Metadata.in_user`) into [`Targeting`],
//! 2. filters members by online health + matching geo tags (**fail-closed**),
//! 3. looks up a sticky binding for `(credential, session)` and reuses it if
//!    that edge is still a live candidate,
//! 4. otherwise picks an edge (P1-2: lowest active-stream load wins, ties
//!    resolved by a round-robin cursor; edges in a soft busy cooldown sort
//!    last),
//! 5. binds the session to the pick and dials through it.
//!
//! `REPLY_BUSY` is treated as a healthy-but-full edge: it never trips the
//! circuit breaker, only sets a short soft cooldown, and a non-sticky dial
//! moves on to the next candidate without consuming the `retry_max` budget.
//!
//! The group itself is a `ProxyAdapter`/`Proxy` so the rest of the kernel —
//! rule engine, selector/url-test parents, REST API, dashboard — treats it
//! like any other outbound.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::adapter::IrohAdapter;
use crate::billing::{BillingConn, BillingContext, ReservationGuard};
use crate::breaker::{BreakerConfig, BreakerInfo, EdgeBreaker};
use crate::observability::{Alert, AlertKind};
use crate::sticky::{StickyBindingInfo, StickyStore};
use crate::targeting::{self, Targeting};
use async_trait::async_trait;
use iroh::EndpointId;
use meow_common::{
    AdapterType, BillingError, BillingSink, DelayHistory, GroupDisplay, MeowError, Metadata, Proxy,
    ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result, TrafficFlow,
    DEFAULT_RESERVE_POINTS,
};
use smol_str::SmolStr;

/// P1-2: soft deprioritization window after an edge replies `REPLY_BUSY`.
/// Long enough to steer new dials elsewhere, short enough that a transient
/// admission spike does not strand flows on a full edge.
const BUSY_COOLDOWN: Duration = Duration::from_secs(1);

/// Configuration of a `residential-pool` group.
#[derive(Debug, Clone)]
pub struct PoolConfig {
    pub name: String,
    /// Enforce fail-closed geo filtering. Always true in v1; kept as a field
    /// so a future "strict=false" can opt into best-effort fallback without
    /// changing the call site.
    pub targeting: bool,
    /// Sticky TTL; zero disables stickiness (every dial re-picks).
    pub sticky_ttl: Duration,
    /// Maximum number of edges to try for one non-sticky dial before giving
    /// up. `1` disables transparent retry. Bounded by the candidate count.
    pub retry_max: usize,
    /// Per-edge circuit-breaker policy. `failure_threshold: 0` disables it.
    pub breaker: BreakerConfig,
    /// ROUTE-02: when a sticky session's bound edge is offline or fails to
    /// dial, fail closed (return an error, keep the binding) rather than
    /// silently re-picking to a different exit IP. Default false keeps the
    /// availability-first behavior; spec §6.2 recommends true for login/cart
    /// flows where a wrong-geo switch breaks continuity.
    pub sticky_strict: bool,
    pub display: GroupDisplay,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            targeting: true,
            sticky_ttl: Duration::from_secs(600),
            // Keep the default conservative: one attempt, no behavior change
            // for existing configs unless retry is explicitly enabled.
            retry_max: 1,
            breaker: BreakerConfig::default(),
            sticky_strict: false,
            display: GroupDisplay::default(),
        }
    }
}

/// Read-only diagnostic view of one pool's sticky table.
#[derive(Debug, Clone)]
pub struct PoolStickyInfo {
    pub name: String,
    pub targeting: bool,
    pub sticky_ttl: Duration,
    pub retry_max: usize,
    pub sticky_strict: bool,
    pub bindings: Vec<StickyBindingInfo>,
}

/// Read-only diagnostic view of one pool's circuit breakers.
#[derive(Debug, Clone)]
pub struct PoolBreakerInfo {
    pub name: String,
    pub circuits: Vec<BreakerInfo>,
}

/// A residential edge pool group.
pub struct ResidentialPoolGroup {
    config: PoolConfig,
    members: Vec<Arc<IrohAdapter>>,
    sticky: Arc<StickyStore>,
    breaker: EdgeBreaker,
    /// Round-robin cursor for non-sticky picks.
    cursor: AtomicUsize,
    health: ProxyHealth,
}

impl std::fmt::Debug for ResidentialPoolGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResidentialPoolGroup")
            .field("name", &self.config.name)
            .field("members", &self.members.len())
            .finish_non_exhaustive()
    }
}

/// P2-2: pool selection only considers edges with an active owner agreement
/// once the controller has installed an authorization set.
fn member_authorized(member: &IrohAdapter) -> bool {
    crate::authorization::is_edge_authorized(&crate::billing::edge_id_hex(member.endpoint_id()))
}

impl ResidentialPoolGroup {
    pub fn new(config: PoolConfig, members: Vec<Arc<IrohAdapter>>) -> Self {
        // Config parsing is synchronous (no Tokio runtime), so we do NOT
        // spawn a background reaper here. StickyStore reaps lazily on lookup;
        // `start_reaper` can be called from the async startup path if desired.
        let sticky = Arc::new(StickyStore::new(config.sticky_ttl));
        // OBS-03: register with the global recorder so an exit-IP drift
        // invalidates this pool's bindings for the drifted edge.
        crate::observability::observability().register_sticky_store(&sticky);
        let breaker = EdgeBreaker::new(config.breaker.clone());
        Self {
            config,
            members,
            sticky,
            breaker,
            cursor: AtomicUsize::new(0),
            health: ProxyHealth::new(),
        }
    }

    /// Start a background reaper for expired sticky bindings. Call from an
    /// async context (e.g. startup); the returned handle is detached if
    /// dropped. Reaping also happens lazily on lookup regardless.
    pub fn start_reaper(&self, period: Duration) -> tokio::task::JoinHandle<()> {
        StickyStore::spawn_reaper(&self.sticky, period)
    }

    /// The sticky store, exposed for diagnostics/tests.
    pub fn sticky_store(&self) -> &Arc<StickyStore> {
        &self.sticky
    }

    /// Snapshot of the pool's sticky table for REST/diagnostics. Purely
    /// read-only: no TTL refresh, no reaping, no candidate re-pick.
    pub fn sticky_snapshot(&self) -> PoolStickyInfo {
        PoolStickyInfo {
            name: self.config.name.clone(),
            targeting: self.config.targeting,
            sticky_ttl: self.config.sticky_ttl,
            retry_max: self.config.retry_max,
            sticky_strict: self.config.sticky_strict,
            bindings: self.sticky.snapshot(),
        }
    }

    /// Snapshot of the pool's circuit breakers for REST/diagnostics.
    pub fn breaker_snapshot(&self) -> PoolBreakerInfo {
        PoolBreakerInfo {
            name: self.config.name.clone(),
            circuits: self.breaker.snapshot(),
        }
    }

    /// The breaker, exposed for diagnostics/tests.
    pub fn breaker(&self) -> &EdgeBreaker {
        &self.breaker
    }

    /// ROUTE-01: invalidate one `(credential, session)` sticky binding.
    /// Returns true if a binding existed.
    pub fn invalidate_sticky(&self, credential: &str, session: &str) -> bool {
        self.sticky
            .remove(&(SmolStr::from(credential), SmolStr::from(session)))
    }

    /// ROUTE-01: invalidate every sticky binding pinned to `edge`.
    pub fn invalidate_sticky_edge(&self, edge: EndpointId) -> usize {
        let before = self.sticky.len();
        self.sticky.invalidate_edge(edge);
        before - self.sticky.len()
    }

    /// Resolve the candidate member set for a flow: online edges whose
    /// declared tags satisfy the targeting, whose circuit is not open and,
    /// when a controller authorization set is installed, whose owner
    /// agreement is active (P2-2). Fail-closed when nothing matches.
    fn candidates(&self, targeting: &Targeting) -> Result<Vec<Arc<IrohAdapter>>> {
        let mut out: Vec<Arc<IrohAdapter>> = self
            .members
            .iter()
            .filter(|m| {
                m.is_online()
                    && (!self.config.targeting || targeting::tags_match(m.tags(), targeting))
                    && !self.breaker.is_open(&m.endpoint_id())
                    && member_authorized(m)
            })
            .cloned()
            .collect();

        if out.is_empty() && targeting.has_geo() {
            return Err(MeowError::Proxy(format!(
                "residential-pool '{}': no online edge matches targeting \
                 (region={:?}, city={:?}, isp={:?})",
                self.config.name,
                targeting.region.as_deref(),
                targeting.city.as_deref(),
                targeting.isp.as_deref(),
            )));
        }
        if out.is_empty() {
            let suffix = if crate::authorization::enforcement_enabled() {
                " (authorization enforced)"
            } else {
                ""
            };
            return Err(MeowError::Proxy(format!(
                "residential-pool '{}': no online edge available{suffix}",
                self.config.name
            )));
        }
        out.sort_by(|a, b| a.name().cmp(b.name()));
        Ok(out)
    }

    /// Pick one edge for a flow. Sticky wins over load-aware selection when the
    /// bound edge is still a live candidate; a stale/dead binding is replaced.
    fn pick(&self, targeting: &Targeting, candidates: &[Arc<IrohAdapter>]) -> Arc<IrohAdapter> {
        if let Some(key) = targeting.sticky_key() {
            if let Some(bound) = self.sticky.get(&key) {
                if let Some(m) = candidates.iter().find(|m| m.endpoint_id() == bound) {
                    return Arc::clone(m);
                }
                // Bound edge gone from candidates: drop the binding and fall
                // through to a fresh pick. `invalidate_edge` already removes
                // bindings on disconnect; this also covers a health-only
                // dead-mark.
                self.sticky.remove(&key);
            }
        }

        let ordered = self.ordered_candidates(candidates);
        let chosen = ordered
            .first()
            .expect("candidates are non-empty (checked by candidates())");
        if let Some(key) = targeting.sticky_key() {
            self.sticky.bind(key, chosen.endpoint_id());
        }
        Arc::clone(chosen)
    }

    /// P1-2: order candidates for one pick/dial.
    ///
    /// Primary keys are soft-busy (edges that recently replied `REPLY_BUSY`
    /// sort last) and live active-stream load (lowest load first). Equal-load
    /// edges are ordered by a fresh round-robin rotation so a uniformly idle
    /// pool keeps the historical alternating behavior.
    fn ordered_candidates(&self, candidates: &[Arc<IrohAdapter>]) -> Vec<Arc<IrohAdapter>> {
        let n = candidates.len();
        if n == 0 {
            return Vec::new();
        }
        if n == 1 {
            return vec![Arc::clone(&candidates[0])];
        }
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % n;
        let mut keyed: Vec<(u8, usize, usize, usize)> = candidates
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let busy = u8::from(self.breaker.is_busy(&m.endpoint_id()));
                let active = m.active_streams();
                let distance = (i + n - start) % n;
                (busy, active, distance, i)
            })
            .collect();
        keyed.sort_unstable();
        keyed
            .into_iter()
            .map(|(_, _, _, i)| Arc::clone(&candidates[i]))
            .collect()
    }

    /// Parse targeting from metadata: the authenticated username is the
    /// carrier. Internal health probes carry no user and are unrestricted.
    fn targeting_of(&self, metadata: &Metadata) -> Targeting {
        match metadata.in_user.as_deref() {
            Some(u) if !u.is_empty() => targeting::parse_username(u),
            _ => Targeting::default(),
        }
    }

    /// OBS-01/02: append one audit event, bump the credential's request
    /// counter, and return the per-request byte flow to stamp on the tunnel.
    /// `error` carries only an error class, never a token/payload. The caller
    /// attaches the returned flow to a successful conn via
    /// [`ProxyConn::set_traffic_flow`]; failed dials simply drop it (bytes=0).
    ///
    /// `trace_id` is generated once at the start of `dial_tcp` so quota,
    /// reservation, audit, alerts and the eventual `BillingEvent` all share
    /// the same idempotency key (P1 §6.1).
    fn audit(
        &self,
        targeting: &Targeting,
        metadata: &Metadata,
        edge: Option<EndpointId>,
        outcome: crate::observability::DialOutcome,
        error: Option<String>,
        trace_id: &str,
    ) -> Arc<TrafficFlow> {
        let obs = crate::observability::observability();
        let credential = if targeting.credential.is_empty() {
            "anonymous".to_owned()
        } else {
            targeting.credential.to_string()
        };
        obs.meter(&credential)
            .requests
            .fetch_add(1, Ordering::Relaxed);
        // OBS-04: a sticky-bound edge failing to dial is operator-visible,
        // whether strict mode pinned it or availability-first cleared it.
        if outcome == crate::observability::DialOutcome::StickyFailClosed {
            if let Some(edge) = edge {
                obs.emit(Alert {
                    ts_ms: crate::observability::observability_now_ms(),
                    trace_id: Some(trace_id.to_owned()),
                    kind: AlertKind::StickyFailClosed {
                        edge,
                        credential: credential.clone(),
                    },
                });
            }
        }
        // The shared flow lets the audit REST view report live byte totals for
        // the whole tunnel.
        let flow = Arc::new(TrafficFlow::default());
        obs.record_audit(crate::observability::AuditEvent {
            ts_ms: crate::observability::observability_now_ms(),
            trace_id: trace_id.to_owned(),
            credential,
            session: targeting.session.as_ref().map(ToString::to_string),
            target: format!("{}:{}", metadata.host, metadata.dst_port),
            edge,
            outcome,
            error,
            flow: Arc::clone(&flow),
        });
        flow
    }

    /// Refuse a dial after a billing authorization failure, recording the
    /// same `QuotaExceeded` audit/alert category as OBS-02.
    fn reject_billing(
        &self,
        targeting: &Targeting,
        metadata: &Metadata,
        quota_credential: &str,
        trace_id: &str,
        reason: &str,
    ) -> MeowError {
        let obs = crate::observability::observability();
        self.audit(
            targeting,
            metadata,
            None,
            crate::observability::DialOutcome::QuotaExceeded,
            Some(reason.to_owned()),
            trace_id,
        );
        obs.emit(Alert {
            ts_ms: crate::observability::observability_now_ms(),
            trace_id: Some(trace_id.to_owned()),
            kind: AlertKind::QuotaExceeded {
                credential: quota_credential.to_owned(),
                used: 0,
                limit: 0,
            },
        });
        MeowError::Proxy(format!("residential-pool '{}': {reason}", self.config.name))
    }

    /// Stamp metering/audit hooks and wrap the conn in [`BillingConn`] when a
    /// reservation was successfully frozen for this dial.
    #[allow(clippy::too_many_arguments)]
    fn finish_dial(
        &self,
        mut conn: Box<dyn ProxyConn>,
        flow: Arc<TrafficFlow>,
        targeting: &Targeting,
        edge: EndpointId,
        trace_id: &str,
        start_ts_ms: u64,
        credential_hash: &str,
        sink: Option<Arc<dyn BillingSink>>,
        reservation: &mut Option<ReservationGuard>,
    ) -> Box<dyn ProxyConn> {
        if !targeting.credential.is_empty() {
            conn.set_credential(targeting.credential.as_str());
        }
        conn.set_traffic_flow(Arc::clone(&flow));
        let Some(sink) = sink else {
            return conn;
        };
        if reservation.is_none() {
            // Billing was degraded on this dial; never emit an unbacked event.
            return conn;
        }
        if let Some(guard) = reservation.as_mut() {
            guard.disarm();
        }
        Box::new(BillingConn::new(
            conn,
            BillingContext {
                trace_id: trace_id.to_owned(),
                credential_hash: credential_hash.to_owned(),
                edge_id: crate::billing::edge_id_hex(edge),
                start_ts_ms,
                flow,
                sink,
            },
        ))
    }

    /// Validate at config-load time that every member carries tags when
    /// targeting is enabled.
    pub fn validate(&self) -> std::result::Result<(), MeowError> {
        if !self.config.targeting {
            return Ok(());
        }
        for m in &self.members {
            targeting::validate_edge_tags(m.tags(), true)?;
        }
        Ok(())
    }
}

#[async_trait]
impl ProxyAdapter for ResidentialPoolGroup {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::ResidentialPool
    }

    fn addr(&self) -> &str {
        ""
    }

    fn support_udp(&self) -> bool {
        // No member supports UDP in v1; conservative intersection.
        self.members.iter().all(|m| m.support_udp())
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let targeting = self.targeting_of(metadata);
        // P1 §6.1: one trace id from quota → reserve → audit → settlement.
        let trace_id = crate::observability::new_trace_id();
        let start_ts_ms = crate::observability::observability_now_ms();

        // P2-5: the compliance target-domain blocklist is enforced before any
        // quota or billing reservation, so a blocked target never freezes or
        // charges points.
        if crate::compliance::is_target_blocked(&metadata.host) {
            let _ = self.audit(
                &targeting,
                metadata,
                None,
                crate::observability::DialOutcome::Blocked,
                Some("target domain blocked by compliance policy".to_owned()),
                &trace_id,
            );
            return Err(MeowError::Proxy(format!(
                "residential-pool '{}': target domain blocked by compliance policy",
                self.config.name
            )));
        }

        // OBS-02: byte-quota gate before any edge is dialed. Warn-only by
        // default (alert + audit, dial proceeds); `enforce=true` refuses the
        // dial with a 502-class error. Unmetered/anonymous flows use the
        // "anonymous" bucket so a shared default limit still applies.
        let obs = crate::observability::observability();
        let quota_credential = if targeting.credential.is_empty() {
            "anonymous"
        } else {
            targeting.credential.as_str()
        };
        let decision = obs.check_quota(quota_credential);
        // OBS-08: a quota alert shares the trace id of its audit record.
        if decision.exceeded {
            if !decision.allowed {
                // enforce=true: refuse the dial. limit is guaranteed Some
                // when exceeded is true.
                let limit = decision.limit.unwrap_or(0);
                obs.record_audit(crate::observability::AuditEvent {
                    ts_ms: crate::observability::observability_now_ms(),
                    trace_id: trace_id.clone(),
                    credential: quota_credential.to_owned(),
                    session: targeting.session.as_ref().map(ToString::to_string),
                    target: format!("{}:{}", metadata.host, metadata.dst_port),
                    edge: None,
                    outcome: crate::observability::DialOutcome::QuotaExceeded,
                    error: Some(format!("quota {limit} exceeded (used {})", decision.used)),
                    flow: Arc::new(TrafficFlow::default()),
                });
                obs.emit(Alert {
                    ts_ms: crate::observability::observability_now_ms(),
                    trace_id: Some(trace_id.clone()),
                    kind: AlertKind::QuotaExceeded {
                        credential: quota_credential.to_owned(),
                        used: decision.used,
                        limit,
                    },
                });
                return Err(MeowError::Proxy(format!(
                    "residential-pool '{}': credential quota exceeded (used {} > {})",
                    self.config.name, decision.used, limit
                )));
            }
            // Warn-only: alert once per dial but keep the request flowing.
            if let Some(limit) = decision.limit {
                obs.emit(Alert {
                    ts_ms: crate::observability::observability_now_ms(),
                    trace_id: Some(trace_id.clone()),
                    kind: AlertKind::QuotaExceeded {
                        credential: quota_credential.to_owned(),
                        used: decision.used,
                        limit,
                    },
                });
            }
        }

        // P1 §6.1: freeze the default point authorization before touching an
        // edge. Suspended / insufficient points refuse the dial; any other
        // sink failure degrades to unmetered forwarding with an alert (§7).
        //
        // `reserve` may perform a blocking controller round trip (remote
        // sink), so it runs on the blocking pool instead of a Tokio worker.
        // The guard is created inside the blocking task: if this dial future
        // is cancelled while the reservation is in flight, the discarded task
        // output drops the armed guard and releases the hold immediately
        // rather than leaving it for the reservation TTL sweep.
        // P0-1: when the controller has installed a consumer authorization
        // set, resolve the authoritative `credential_hash` from it instead of
        // re-hashing the proxy username. Unknown/revoked credentials are
        // refused before any billing reservation or edge dial. Legacy static
        // users keep the `SHA-256` 8-hex path when no set is installed.
        let credential_hash =
            match meow_common::consumer_auth::resolve_credential_hash(quota_credential) {
                Some(hash) => hash,
                None if meow_common::consumer_auth::consumer_auth_enabled() => {
                    return Err(self.reject_billing(
                        &targeting,
                        metadata,
                        quota_credential,
                        &trace_id,
                        "billing authorization rejected: credential revoked",
                    ));
                }
                None => crate::billing::credential_hash(quota_credential),
            };
        let active_sink = crate::observability::billing_sink();
        let mut reservation = match &active_sink {
            Some(sink) => {
                let trace = trace_id.clone();
                let credential = credential_hash.clone();
                let reserve_sink = Arc::clone(sink);
                let reserved = tokio::task::spawn_blocking(move || {
                    reserve_sink
                        .reserve(&trace, &credential, DEFAULT_RESERVE_POINTS)
                        .map(|()| ReservationGuard::new(trace, reserve_sink))
                })
                .await
                .unwrap_or_else(|_| Err(BillingError::Unavailable));
                match reserved {
                    Ok(guard) => Some(guard),
                    Err(
                        BillingError::InsufficientPoints
                        | BillingError::Suspended(_)
                        | BillingError::RiskRejected(_),
                    ) => {
                        let err = self.reject_billing(
                            &targeting,
                            metadata,
                            quota_credential,
                            &trace_id,
                            &format!("billing authorization rejected for {credential_hash}"),
                        );
                        return Err(err);
                    }
                    Err(e) => {
                        if sink.fail_closed() {
                            let reason = format!(
                                "billing authorization unavailable for {credential_hash} (fail-closed)"
                            );
                            return Err(self.reject_billing(
                                &targeting,
                                metadata,
                                quota_credential,
                                &trace_id,
                                &reason,
                            ));
                        }
                        crate::billing::emit_billing_error(&trace_id, &e);
                        None
                    }
                }
            }
            None => None,
        };

        // STICKY flows: a bound session must keep its exit IP. If the bound
        // edge exists but fails to dial, return the error — do NOT silently
        // move the session to another edge (spec §6.2, avoids breaking
        // login/cart continuity and wrong-geo leaks). Clear the stale binding
        // so a later dial can re-pick.
        if let Some(key) = targeting.sticky_key() {
            if let Some(bound) = self.sticky.get(&key) {
                let member = self
                    .members
                    .iter()
                    .find(|m| m.endpoint_id() == bound)
                    .filter(|m| m.is_online() && member_authorized(m));
                if let Some(member) = member {
                    return match member.dial_tcp(metadata).await {
                        Ok(conn) => {
                            self.breaker.record_success(&bound);
                            self.breaker.clear_busy(&bound);
                            self.health().set_alive(true);
                            let flow = self.audit(
                                &targeting,
                                metadata,
                                Some(bound),
                                crate::observability::DialOutcome::Established,
                                None,
                                &trace_id,
                            );
                            Ok(self.finish_dial(
                                conn,
                                flow,
                                &targeting,
                                bound,
                                &trace_id,
                                start_ts_ms,
                                &credential_hash,
                                active_sink,
                                &mut reservation,
                            ))
                        }
                        Err(e) => {
                            if e.is_edge_busy() {
                                // P1-2: a busy edge is healthy; never count
                                // it as a breaker failure. Keep the session's
                                // exit pinned for this request (a retry can
                                // reuse the same edge without a wrong-geo
                                // switch); availability-first still clears
                                // the binding below like any other failure.
                                tracing::debug!(
                                    edge = %bound.fmt_short(),
                                    "residential-pool: sticky edge busy"
                                );
                                self.breaker.record_success(&bound);
                                self.breaker.record_busy(&bound, BUSY_COOLDOWN);
                            } else {
                                self.breaker.record_failure(&bound);
                            }
                            let outcome = if self.config.sticky_strict {
                                crate::observability::DialOutcome::StickyFailClosed
                            } else {
                                crate::observability::DialOutcome::Failed
                            };
                            self.audit(
                                &targeting,
                                metadata,
                                Some(bound),
                                outcome,
                                Some(e.to_string()),
                                &trace_id,
                            );
                            // ROUTE-02: strict mode keeps the binding pinned
                            // to the failed edge. A later dial retries the
                            // same exit (never silently moving the session);
                            // availability-first mode clears it to re-pick.
                            if !self.config.sticky_strict {
                                self.sticky.remove(&key);
                            }
                            Err(e)
                        }
                    };
                }
                // Bound edge gone/offline. Strict mode fails closed instead of
                // re-picking, so the session never leaks to a different geo.
                if self.config.sticky_strict {
                    let err = MeowError::Proxy(format!(
                        "residential-pool '{}': sticky edge {} is offline or unauthorized (strict mode)",
                        self.config.name,
                        bound.fmt_short()
                    ));
                    self.audit(
                        &targeting,
                        metadata,
                        Some(bound),
                        crate::observability::DialOutcome::StickyFailClosed,
                        Some(err.to_string()),
                        &trace_id,
                    );
                    return Err(err);
                }
                // Availability-first: drop the binding and fall through to a
                // fresh non-sticky pick below.
                self.sticky.remove(&key);
            }
        }

        // NON-STICKY flows: transparent retry across distinct candidates.
        // Retry happens only in the OPEN→REPLY handshake before any
        // application byte is committed, so it is safe regardless of the
        // HTTP method (which is not even visible at the SOCKS5 layer).
        let candidates = match self.candidates(&targeting) {
            Ok(c) => c,
            Err(e) => {
                self.audit(
                    &targeting,
                    metadata,
                    None,
                    crate::observability::DialOutcome::NoCandidate,
                    Some(e.to_string()),
                    &trace_id,
                );
                return Err(e);
            }
        };
        let n = candidates.len();
        let ordered = self.ordered_candidates(&candidates);
        // `retry_max` bounds regular dial-failure attempts. A `REPLY_BUSY`
        // refusal is not a failure: it never consumes this budget, so even
        // `retry_max = 1` moves past a full edge to the next candidate (each
        // candidate is still tried at most once).
        let attempts = self.config.retry_max.clamp(1, n);
        let mut regular_attempts = 0usize;
        let mut last_err: Option<MeowError> = None;

        for member in &ordered {
            if regular_attempts >= attempts {
                break;
            }
            let id = member.endpoint_id();
            // Claim the single half-open probe slot when the circuit is
            // half-open; skip the edge if another probe is in flight.
            if !self.breaker.try_acquire_probe(&id) {
                continue;
            }
            match member.dial_tcp(metadata).await {
                Ok(conn) => {
                    self.breaker.record_success(&id);
                    self.breaker.clear_busy(&id);
                    self.health().set_alive(true);
                    let flow = self.audit(
                        &targeting,
                        metadata,
                        Some(id),
                        crate::observability::DialOutcome::Established,
                        None,
                        &trace_id,
                    );
                    return Ok(self.finish_dial(
                        conn,
                        flow,
                        &targeting,
                        id,
                        &trace_id,
                        start_ts_ms,
                        &credential_hash,
                        active_sink,
                        &mut reservation,
                    ));
                }
                Err(e) if e.is_edge_busy() => {
                    tracing::debug!(
                        edge = %id.fmt_short(),
                        err = %e,
                        "residential-pool: edge busy, trying next candidate"
                    );
                    // Healthy but full: recover any half-open probe slot,
                    // deprioritize briefly, and do NOT record a failure.
                    self.breaker.record_success(&id);
                    self.breaker.record_busy(&id, BUSY_COOLDOWN);
                    last_err = Some(e);
                }
                Err(e) => {
                    tracing::debug!(
                        edge = %id.fmt_short(),
                        attempt = regular_attempts + 1,
                        attempts,
                        err = %e,
                        "residential-pool: dial failed, retrying"
                    );
                    self.breaker.record_failure(&id);
                    regular_attempts += 1;
                    last_err = Some(e);
                }
            }
        }

        let err = last_err.unwrap_or_else(|| {
            MeowError::Proxy(format!(
                "residential-pool '{}': no candidate available for dial",
                self.config.name
            ))
        });
        self.audit(
            &targeting,
            metadata,
            None,
            crate::observability::DialOutcome::Failed,
            Some(err.to_string()),
            &trace_id,
        );
        Err(err)
    }

    async fn dial_udp(&self, _metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        Err(MeowError::NotSupported(
            "residential-pool does not support UDP in v1".into(),
        ))
    }

    fn unwrap_proxy(&self, metadata: &Metadata, _touch: bool) -> Option<Arc<dyn Proxy>> {
        let targeting = self.targeting_of(metadata);
        let candidates = self.candidates(&targeting).ok()?;
        let member = self.pick(&targeting, &candidates);
        Some(member as Arc<dyn Proxy>)
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

impl Proxy for ResidentialPoolGroup {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn alive(&self) -> bool {
        self.health.alive() && self.members.iter().any(|m| m.health().alive())
    }

    fn alive_for_url(&self, _url: &str) -> bool {
        self.alive()
    }

    fn last_delay(&self) -> u16 {
        self.members
            .iter()
            .filter(|m| m.health().alive())
            .map(|m| m.health().last_delay())
            .min()
            .unwrap_or(0)
    }

    fn last_delay_for_url(&self, url: &str) -> u16 {
        let _ = url;
        self.last_delay()
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.members
            .first()
            .map(|m| m.health().delay_history())
            .unwrap_or_default()
    }

    fn members(&self) -> Option<Vec<String>> {
        Some(self.members.iter().map(|m| m.name().to_string()).collect())
    }

    fn member_proxies(&self) -> Option<Vec<Arc<dyn Proxy>>> {
        Some(
            self.members
                .iter()
                .map(|m| Arc::clone(m) as Arc<dyn Proxy>)
                .collect(),
        )
    }

    fn current(&self) -> Option<String> {
        // No single current member — the pick is per-flow. Report the first
        // live member for dashboards; sticky/geo picks are reflected per
        // connection via `unwrap_proxy`.
        self.members
            .iter()
            .find(|m| m.health().alive())
            .map(|m| m.name().into())
    }

    fn group_display(&self) -> Option<&GroupDisplay> {
        Some(&self.config.display)
    }

    fn test_url(&self) -> Option<&str> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::IrohGateway;
    use crate::targeting::EdgeTags;
    use smol_str::SmolStr;
    use std::collections::{HashMap, HashSet};

    fn adapter(name: &str, byte: u8, region: Option<&str>, city: Option<&str>) -> Arc<IrohAdapter> {
        let gw = IrohGateway::new([0x11; 32], Some(HashMap::new()), Duration::from_secs(1));
        let ep = iroh::SecretKey::from_bytes(&[byte; 32]).public();
        let tags = EdgeTags {
            region: region.map(SmolStr::from),
            city: city.map(SmolStr::from),
            isp: None,
        };
        let adapter = IrohAdapter::new(
            crate::adapter::IrohAdapterConfig {
                name: name.into(),
                endpoint_id: ep,
                open_timeout: None,
                tags,
            },
            gw,
        );
        // Unit tests have no bound gateway; force the edge online.
        adapter.set_online_override(Some(true));
        Arc::new(adapter)
    }

    fn test_guard() -> std::sync::MutexGuard<'static, ()> {
        crate::authorization::TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[test]
    fn candidates_fail_closed_on_unmatched_geo() {
        let _guard = test_guard();
        let g = ResidentialPoolGroup::new(
            PoolConfig::default(),
            vec![adapter("la", 1, Some("us"), Some("la"))],
        );
        let t = targeting::parse_username("acme-region-jp");
        assert!(g.candidates(&t).is_err());
    }

    #[test]
    fn candidates_match_geo() {
        let _guard = test_guard();
        let g = ResidentialPoolGroup::new(
            PoolConfig::default(),
            vec![
                adapter("la", 1, Some("us"), Some("la")),
                adapter("ny", 2, Some("us"), Some("ny")),
            ],
        );
        let t = targeting::parse_username("acme-region-us-city-la");
        let c = g.candidates(&t).unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name(), "la");
    }

    #[test]
    fn sticky_reuses_same_edge_across_picks() {
        let _guard = test_guard();
        let g = ResidentialPoolGroup::new(
            PoolConfig::default(),
            vec![
                adapter("a", 1, Some("us"), None),
                adapter("b", 2, Some("us"), None),
            ],
        );
        let t = targeting::parse_username("tenant-session-s1");
        let c = g.candidates(&t).unwrap();
        let first = g.pick(&t, &c);
        let second = g.pick(&t, &c);
        assert_eq!(first.name(), second.name(), "sticky must keep one edge");
    }

    #[test]
    fn no_session_round_robins() {
        let _guard = test_guard();
        let g = ResidentialPoolGroup::new(
            PoolConfig::default(),
            vec![
                adapter("a", 1, Some("us"), None),
                adapter("b", 2, Some("us"), None),
            ],
        );
        let t = targeting::parse_username("acme");
        let c = g.candidates(&t).unwrap();
        let picks: Vec<String> = (0..4).map(|_| g.pick(&t, &c).name().to_string()).collect();
        assert_eq!(picks, vec!["a", "b", "a", "b"]);
    }

    #[test]
    fn validate_rejects_untagged_member_when_targeting() {
        let _guard = test_guard();
        let g = ResidentialPoolGroup::new(PoolConfig::default(), vec![adapter("a", 1, None, None)]);
        assert!(g.validate().is_err());
    }

    #[test]
    fn member_proxies_and_members_agree() {
        let _guard = test_guard();
        let g = ResidentialPoolGroup::new(
            PoolConfig::default(),
            vec![
                adapter("a", 1, Some("us"), None),
                adapter("b", 2, Some("jp"), None),
            ],
        );
        let names: Vec<String> = g.members().unwrap();
        assert_eq!(names, vec!["a", "b"]);
        assert_eq!(g.member_proxies().unwrap().len(), 2);
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn blocked_target_domain_is_refused_before_billing() {
        let _guard = test_guard();
        crate::compliance::set_blocked_domains(Some(
            std::iter::once("blocked.example".to_owned()).collect(),
        ));
        let g = ResidentialPoolGroup::new(
            PoolConfig::default(),
            vec![adapter("a", 1, Some("us"), None)],
        );
        let md = Metadata {
            host: SmolStr::from("api.blocked.example"),
            dst_port: 443,
            ..Default::default()
        };
        let err = match g.dial_tcp(&md).await {
            Ok(_) => panic!("blocked target must not dial"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("blocked by compliance policy"), "{err}");
        let obs = crate::observability::observability();
        assert!(obs
            .audit_snapshot()
            .iter()
            .any(|e| e.outcome == crate::observability::DialOutcome::Blocked));
        crate::compliance::set_blocked_domains(None);
    }

    #[test]
    fn unauthorized_edges_are_excluded_from_selection() {
        let _guard = test_guard();
        let a = adapter("a", 1, Some("us"), None);
        let b = adapter("b", 2, Some("us"), None);
        let a_id = crate::billing::edge_id_hex(a.endpoint_id());
        let b_id = crate::billing::edge_id_hex(b.endpoint_id());
        let g = ResidentialPoolGroup::new(PoolConfig::default(), vec![a, b]);
        let t = targeting::parse_username("acme");

        // Enforcement off: both edges are candidates.
        crate::authorization::set_authorized_edges(None);
        let names: Vec<String> = g
            .candidates(&t)
            .unwrap()
            .iter()
            .map(|m| m.name().to_string())
            .collect();
        assert_eq!(names, vec!["a", "b"]);

        // Only `a` is authorized: `b` can never be picked.
        let mut set = HashSet::new();
        set.insert(a_id);
        crate::authorization::set_authorized_edges(Some(set));
        let c = g.candidates(&t).unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name(), "a");

        // Revoking the last authorized edge leaves no dispatchable candidate.
        let mut set = HashSet::new();
        set.insert(b_id);
        crate::authorization::set_authorized_edges(Some(set));
        let names: Vec<String> = g
            .candidates(&t)
            .unwrap()
            .iter()
            .map(|m| m.name().to_string())
            .collect();
        assert_eq!(names, vec!["b"]);
        crate::authorization::set_authorized_edges(Some(HashSet::new()));
        assert!(g.candidates(&t).is_err());

        crate::authorization::set_authorized_edges(None);
    }

    #[test]
    fn pick_prefers_edge_with_fewer_active_streams() {
        let _guard = test_guard();
        let a = adapter("a", 1, Some("us"), None);
        let b = adapter("b", 2, Some("us"), None);
        let a_id = a.endpoint_id();
        let g =
            ResidentialPoolGroup::new(PoolConfig::default(), vec![Arc::clone(&a), Arc::clone(&b)]);
        let t = targeting::parse_username("acme");
        let c = g.candidates(&t).unwrap();

        // Hold two live streams on `a`; idle `b` must win even though the
        // rotation cursor would otherwise offer `a` first.
        let held = vec![
            crate::observability::ActiveStreamGuard::acquire(a_id),
            crate::observability::ActiveStreamGuard::acquire(a_id),
        ];
        assert_eq!(a.active_streams(), 2);
        for _ in 0..3 {
            assert_eq!(g.pick(&t, &c).name(), "b");
        }

        // Once the streams close, the count drops and equal-load rotation
        // resumes (over two picks both edges appear).
        drop(held);
        assert_eq!(a.active_streams(), 0);
        let picks: Vec<String> = (0..2).map(|_| g.pick(&t, &c).name().to_string()).collect();
        assert_ne!(picks[0], picks[1], "round robin resumes: {picks:?}");
    }

    #[test]
    fn pick_deprioritizes_busy_edge() {
        let _guard = test_guard();
        let a = adapter("a", 1, Some("us"), None);
        let b = adapter("b", 2, Some("us"), None);
        let a_id = a.endpoint_id();
        let g = ResidentialPoolGroup::new(PoolConfig::default(), vec![a, b]);
        let t = targeting::parse_username("acme");
        let c = g.candidates(&t).unwrap();

        g.breaker.record_busy(&a_id, Duration::from_secs(60));
        for _ in 0..4 {
            assert_eq!(g.pick(&t, &c).name(), "b");
        }
        // The busy edge stays a candidate (it is healthy, just full) and
        // becomes usable again once the soft cooldown is cleared.
        assert_eq!(c.len(), 2);
        g.breaker().clear_busy(&a_id);
        let picks: Vec<String> = (0..2).map(|_| g.pick(&t, &c).name().to_string()).collect();
        assert_ne!(picks[0], picks[1], "rotation resumes: {picks:?}");
    }
}
