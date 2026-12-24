//! Immutable data model for the P1 double-entry points ledger.
//!
//! All amounts are integer points (`i64`); balances are derived from entries,
//! never stored or mutated in place (spec §4).

use serde::{Deserialize, Serialize};

pub use meow_common::{BillingError, BillingEvent};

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
    /// P2-3: provider credits earned by untrusted/new accounts or edges stay
    /// `pending` until `mature_ts_ms`, then become spendable. Legacy WAL
    /// entries omit these fields and replay as mature (backward compatible).
    #[serde(default)]
    pub state: EntryState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mature_ts_ms: Option<u64>,
    /// For [`EntryKind::Mature`]: the pending credit entry being released.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_seq: Option<u64>,
    /// P2-4: rate-card version applied when this entry was produced. Legacy
    /// P1 entries omit these fields and replay as the `p1-flat` card at 1.0x.
    #[serde(default = "default_rate_version")]
    pub rate_version: u32,
    #[serde(default = "default_coeff_bps")]
    pub consumer_coeff_bps: u32,
    #[serde(default = "default_coeff_bps")]
    pub provider_coeff_bps: u32,
    /// Bytes actually priced by the rate card (total or downlink).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rated_bytes: Option<u64>,
}

pub(crate) fn default_rate_version() -> u32 {
    1
}

pub(crate) fn default_coeff_bps() -> u32 {
    crate::rates::BPS_SCALE
}

/// Trust state of a credit entry (P2-3). Defaults to `Mature` so entries
/// written before the freeze existed replay unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EntryState {
    #[default]
    Mature,
    Pending,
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
    /// Release a pending provider credit into the spendable balance once its
    /// trust freeze expires (P2-3). Does not change the account balance.
    Mature,
    /// Internal transfer leg between `provider:<owner>` (negative) and
    /// `consumer:<cred>` (positive), written in one atomic WAL frame (P0-2).
    /// Does not count as newly contributed or consumed traffic.
    Transfer,
    /// Optional platform fee leg of an internal transfer (`amount >= 0`).
    TransferFee,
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
    /// Total owned points including pending credits.
    pub balance: i64,
    /// Points frozen by open pre-dial reservations.
    pub hold: i64,
    /// Immature provider credits included in `balance` but not spendable.
    pub pending: i64,
    /// Spendable points: `balance - hold - pending`.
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
    /// P2-4 pricing decision recorded on the settlement entries.
    pub rate_id: String,
    pub rate_version: u32,
    pub rated_bytes: u64,
    pub consumer_coeff_bps: u32,
    pub provider_coeff_bps: u32,
}

/// Configurable transfer policy injected by the controller (P0-2). Per-call
/// injection keeps the ledger free of hard-coded production limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferPolicy {
    pub max_per_tx: i64,
    pub max_per_day: i64,
    pub fee_bps: u16,
}

impl TransferPolicy {
    pub fn validate(&self) -> Result<(), BillingError> {
        if self.max_per_tx <= 0 || self.max_per_day < self.max_per_tx || self.fee_bps >= 10_000 {
            return Err(BillingError::Invariant("invalid transfer policy".into()));
        }
        Ok(())
    }

    pub fn fee_for(&self, amount: i64) -> i64 {
        (amount as i128 * self.fee_bps as i128 / 10_000) as i64
    }
}

/// Immutable receipt of one `provider:<owner>` → `consumer:<cred>` transfer,
/// keyed by `event_id` for idempotency. Rebuilt from WAL entries on replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferReceipt {
    pub transfer_id: String,
    pub from: String,
    pub to: String,
    pub amount: i64,
    pub fee: i64,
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

impl ReconcileDiff {
    /// `true` when audit and ledger agree on every trace and byte total.
    pub fn is_clean(&self) -> bool {
        self.missing.is_empty() && self.extra.is_empty() && self.bytes_mismatch.is_empty()
    }
}
