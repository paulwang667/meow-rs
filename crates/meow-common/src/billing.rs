//! Workspace-level billing contract (spec `docs/specs/meow-billing-p1.md` §3).
//!
//! This module holds only primitive types and a trait so `meow-iroh` (the
//! gateway data plane) never depends on `meow-billing` (the ledger). The
//! startup binary injects the concrete `BillingSink` implementation.
//!
//! `BillingEvent` is the immutable gateway-side fact for one completed tunnel.
//! `trace_id` is the idempotency key shared with `meow-iroh::AuditEvent`; no
//! plaintext credential, target, or payload ever crosses this boundary.

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, OnceLock,
};
use std::time::{SystemTime, UNIX_EPOCH};

/// Dial outcome value that is eligible for settlement.
pub const BILLABLE_OUTCOME: &str = "established";
/// Default pre-dial point authorization: 16 MiB × 10 pts/MiB (P1 `p1-flat`).
pub const DEFAULT_RESERVE_POINTS: i64 = 160;

/// Gateway-side immutable fact for one completed tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BillingEvent {
    pub trace_id: String,
    pub start_ts_ms: u64,
    pub end_ts_ms: u64,
    /// `cred_<8hex>` derived from the credential username; no plaintext.
    pub credential_hash: String,
    /// Edge EndpointId in lowercase hex.
    pub edge_id: String,
    /// `DialOutcome::as_str()` value; only `"established"` can bill.
    pub outcome: String,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub billable_bytes: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum BillingError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("account {0} is suspended")]
    Suspended(String),
    #[error("insufficient points for reservation")]
    InsufficientPoints,
    #[error("duplicate billing event {0}")]
    Duplicate(String),
    #[error("reservation {0} does not exist or was already settled")]
    MissingReservation(String),
    #[error("reservation conflict for {0}")]
    ReservationConflict(String),
    #[error("invalid amount: {0}")]
    InvalidAmount(String),
    #[error("ledger invariant violated: {0}")]
    Invariant(String),
    #[error("billing channel is full")]
    Backpressure,
    #[error("billing sink unavailable")]
    Unavailable,
    #[error("risk control rejected: {0}")]
    RiskRejected(String),
    #[error("transfer limit exceeded: {0}")]
    TransferLimitExceeded(String),
}

/// Sink injected into the gateway data plane for pre-dial authorization and
/// post-tunnel settlement.
///
/// `reserve` is on the synchronous dial path and must return before the tunnel
/// is opened (I6). `finalize` and `release` are also synchronous at the trait
/// boundary; production wiring uses `ChannelBillingSink` to move them off the
/// data path onto a bounded queue so a slow ledger never blocks traffic.
pub trait BillingSink: Send + Sync + 'static {
    /// Freeze `hold` points for `trace_id` before dialing an edge.
    fn reserve(&self, trace_id: &str, credential_hash: &str, hold: i64)
        -> Result<(), BillingError>;

    /// Settle one completed tunnel, keyed by `event.trace_id` (I2).
    fn finalize(&self, event: BillingEvent) -> Result<(), BillingError>;

    /// Release a reservation that never produced a billable tunnel.
    fn release(&self, trace_id: &str) -> Result<(), BillingError>;

    /// Whether a non-authorization sink failure on `reserve` must refuse the
    /// dial instead of degrading to unmetered forwarding (P2-1). Defaults to
    /// `false`, preserving the P1 fail-open degradation; a remote sink can
    /// opt into fail-closed authorization.
    fn fail_closed(&self) -> bool {
        false
    }
}

/// Process-wide billing sink installed by the startup binary (or by tests).
/// Kept in `meow-common` so both the residential pool (`meow-iroh`) and the
/// tunnel layer (`meow-tunnel`) settle through the same authorization and
/// ledger feed without a crate cycle.
static BILLING_SINK: OnceLock<RwLock<Option<Arc<dyn BillingSink>>>> = OnceLock::new();

pub fn set_billing_sink(sink: Option<Arc<dyn BillingSink>>) {
    *BILLING_SINK.get_or_init(|| RwLock::new(None)).write() = sink;
}

pub fn billing_sink() -> Option<Arc<dyn BillingSink>> {
    BILLING_SINK.get().and_then(|lock| lock.read().clone())
}

static TRACE_BOOT_MS: OnceLock<u64> = OnceLock::new();
static TRACE_SEQ: AtomicU64 = AtomicU64::new(0);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Generate a process-unique trace id shared by reservation, settlement and
/// diagnostics.
pub fn new_trace_id() -> String {
    let boot = *TRACE_BOOT_MS.get_or_init(now_ms);
    let seq = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{boot:x}-{seq:x}")
}

/// RAII guard for an in-flight pre-dial point reservation. Dropping it
/// without `disarm()` releases the hold, so every failed dial path (including
/// task cancellation) releases points automatically.
pub struct BillingReservation {
    trace_id: String,
    sink: Arc<dyn BillingSink>,
    armed: bool,
}

impl BillingReservation {
    pub fn new(trace_id: String, sink: Arc<dyn BillingSink>) -> Self {
        Self {
            trace_id,
            sink,
            armed: true,
        }
    }

    /// Transfer settlement responsibility to a live connection wrapper.
    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for BillingReservation {
    fn drop(&mut self) {
        if self.armed {
            if let Err(err) = self.sink.release(&self.trace_id) {
                tracing::warn!(trace_id = %self.trace_id, error = %err, "billing release error");
            }
        }
    }
}

/// Owner id assigned to platform-owned datacenter egress edges in the
/// controller's ownership store. The gateway recognizes its own settlement
/// edge from this owner label in the authorized-edge feed instead of requiring
/// a hand-written environment variable.
pub const PLATFORM_EGRESS_OWNER: &str = "platform-datacenter";

static SYNCED_EGRESS_EDGE_ID: OnceLock<RwLock<Option<String>>> = OnceLock::new();

/// Install the platform egress edge id learned from the controller's
/// authorized-edge feed. `None` clears a previously synced value (for example
/// when no eligible platform-owned edge is currently authorized).
pub fn set_synced_egress_edge_id(edge_id: Option<String>) {
    *SYNCED_EGRESS_EDGE_ID
        .get_or_init(|| RwLock::new(None))
        .write() = edge_id;
}

/// Platform egress edge id currently authorized by the controller.
pub fn synced_egress_edge_id() -> Option<String> {
    SYNCED_EGRESS_EDGE_ID
        .get()
        .and_then(|lock| lock.read().clone())
}
