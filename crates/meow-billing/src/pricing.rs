//! P1 fixed integer pricing (spec §5). No floating point. P2-4 adds versioned
//! rate cards, region/time/quality modifiers and consumer tiers in
//! [`crate::rates`]; `settlement_amounts` below remains the P1-compatible
//! flat calculation used by tests and legacy tooling.

use crate::model::BillingEvent;

pub const MIB: u128 = 1_048_576;
pub const POINTS_PER_MIB: u128 = 10;
pub const R_CONSUMER: u128 = 10;
pub const R_PROVIDER: u128 = 7;
pub const RATE_ID: &str = "p1-flat";

/// Frames below this size (handshakes, probes, failed dials) are never billed.
pub const MIN_BILLABLE_BYTES: u64 = 4096;
/// Default pre-dial point authorization (16 MiB × 10 pts/MiB = 160 pts).
pub const DEFAULT_RESERVE_MIB: u64 = 16;
/// Reservations without a matching finalize are released after this TTL.
pub const RESERVATION_TTL_MS: u64 = 300_000;
/// Shared workspace contract constants: `DialOutcome::Established.as_str()`
/// is the only billable outcome, and the default hold is 160 points.
pub use meow_common::{BILLABLE_OUTCOME, DEFAULT_RESERVE_POINTS};

/// Convert bytes to integer points, rounded down, saturating at `i64::MAX`.
pub fn points(bytes: u64, points_per_mib: u128) -> i64 {
    let raw = (bytes as u128).saturating_mul(points_per_mib) / MIB;
    i64::try_from(raw).unwrap_or(i64::MAX)
}

/// Convert whole MiB to integer points (used for pre-dial reservations).
pub fn points_from_mib(mib: u64, points_per_mib: u128) -> i64 {
    points(
        (mib as u128).saturating_mul(MIB).min(u64::MAX as u128) as u64,
        points_per_mib,
    )
}

pub fn default_reserve_points() -> i64 {
    debug_assert_eq!(
        points_from_mib(DEFAULT_RESERVE_MIB, R_CONSUMER),
        DEFAULT_RESERVE_POINTS
    );
    DEFAULT_RESERVE_POINTS
}

/// `(debit, credit, platform_fee)` with `debit == credit + platform_fee`.
/// Both sides use the same byte count, so down-rounding preserves conservation.
pub fn settlement_amounts(bytes: u64) -> (i64, i64, i64) {
    let debit = points(bytes, R_CONSUMER);
    let credit = points(bytes, R_PROVIDER);
    let fee = debit.saturating_sub(credit);
    debug_assert!(debit == credit.saturating_add(fee));
    (debit, credit, fee)
}

/// Whether an event is eligible for double-entry settlement.
pub fn is_billable(event: &BillingEvent) -> bool {
    event.outcome == BILLABLE_OUTCOME && event.billable_bytes >= MIN_BILLABLE_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(outcome: &str, bytes: u64) -> BillingEvent {
        BillingEvent {
            trace_id: "t1".into(),
            start_ts_ms: 1,
            end_ts_ms: 2,
            credential_hash: "cred_12345678".into(),
            edge_id: "ab".repeat(32),
            outcome: outcome.into(),
            bytes_out: bytes / 2,
            bytes_in: bytes - bytes / 2,
            billable_bytes: bytes,
        }
    }

    #[test]
    fn integer_points_round_down_and_saturate() {
        assert_eq!(points(0, R_CONSUMER), 0);
        assert_eq!(points(MIB as u64 - 1, R_CONSUMER), 9);
        assert_eq!(points(MIB as u64, R_CONSUMER), 10);
        assert_eq!(points(MIB as u64 + MIB as u64 / 2, R_PROVIDER), 10);
        assert_eq!(
            points(u64::MAX, R_CONSUMER),
            (u64::MAX as u128 * R_CONSUMER / MIB) as i64
        );
        assert_eq!(default_reserve_points(), 160);
    }

    #[test]
    fn settlement_conserves_points() {
        for bytes in [
            0,
            1,
            4095,
            4096,
            10_000,
            MIB as u64,
            100 * MIB as u64,
            u64::MAX,
        ] {
            let (debit, credit, fee) = settlement_amounts(bytes);
            assert_eq!(debit, credit + fee);
            assert!(debit >= credit);
        }
    }

    #[test]
    fn only_established_above_threshold_bills() {
        assert!(!is_billable(&event("failed", MIB as u64)));
        assert!(!is_billable(&event("established", MIN_BILLABLE_BYTES - 1)));
        assert!(is_billable(&event("established", MIN_BILLABLE_BYTES)));
    }
}
