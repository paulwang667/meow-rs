//! Immutable data model for the P1 double-entry points ledger.
//!
//! All amounts are integer points (`i64`); balances are derived from entries,
//! never stored or mutated in place (spec §4).

use serde::{Deserialize, Serialize};

/// Gateway-side immutable fact for one completed tunnel. `trace_id` is the
/// idempotency key shared with `AuditEvent` (I2).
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

/// One immutable ledger entry. A batch of entries is written atomically in a
/// single WAL frame (spec §6.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerEntry {
    pub seq: u64,
    pub event_id: String,
    pub account_id: String,
    pub kind: EntryKind,
    /// Signed points: negative debits / freezes, positive credits / releases.
    pub amount: i64,
    pub ts_ms: u64,
    pub trace_id: String,
    pub credential_hash: String,
    pub edge_id: String,
    pub rate_id: String,
    pub billable_bytes: u64,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// Freeze points before a dial (`amount <= 0`, increases `hold`).
    Reservation,
    /// Convert frozen points into a settled debit (`amount <= 0`).
    Capture,
    /// Return unused frozen points (`amount >= 0`, decreases `hold`).
    Release,
    /// Provider reward (`amount >= 0`).
    Credit,
    /// Platform spread / risk reserve (`amount >= 0`).
    PlatformFee,
    /// Manual admin adjustment; requires `reason`.
    Reversal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerType {
    Consumer,
    Provider,
    Platform,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    Active,
    Suspended,
}

/// Static account metadata. Balances are derived, never persisted here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub id: String,
    pub owner_type: OwnerType,
    pub status: AccountStatus,
    pub created_ts_ms: u64,
}

/// Derived account state after replaying all entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountSnapshot {
    pub balance: i64,
    pub hold: i64,
    pub available: i64,
}

/// A pre-dial point reservation. `captured` is set once a settlement has
/// consumed the hold; expired reservations are released by `sweep_expired`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    pub event_id: String,
    pub consumer_account: String,
    pub provider_account: Option<String>,
    pub hold_amount: i64,
    pub captured: bool,
    pub expires_ts_ms: u64,
}

/// Result of a successful double-entry settlement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settlement {
    pub debit: i64,
    pub credit: i64,
    pub fee: i64,
    pub consumer_account: String,
    pub provider_account: String,
    pub billable_bytes: u64,
}

/// Audit-vs-ledger reconciliation report (report-only in P1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileDiff {
    /// Successful, billable audit traces with no ledger settlement.
    pub missing: Vec<String>,
    /// Settled events with no matching audit trace.
    pub extra: Vec<String>,
    /// Events whose settled byte count differs from the audit record.
    pub bytes_mismatch: Vec<(String, u64, u64)>,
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
}
