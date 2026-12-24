//! P2-6 daily close reports computed deterministically from ledger entries.
//!
//! A report is a pure function of the immutable entries on one UTC day, so
//! operators can recompute and reproduce it from the WAL at any time. No
//! separate report state is stored or mutated.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::model::{EntryKind, LedgerEntry};

/// Maximum number of top provider / consumer rows in a daily report.
pub const REPORT_TOP_N: usize = 10;

const DAY_MS: u64 = 86_400_000;

/// Half-open `[start, end)` millisecond bounds for one UTC day number
/// (days since 1970-01-01).
pub fn utc_day_bounds(day: u64) -> (u64, u64) {
    (
        day.saturating_mul(DAY_MS),
        day.saturating_add(1).saturating_mul(DAY_MS),
    )
}

/// Format a UTC day number as `YYYY-MM-DD` (proleptic Gregorian calendar).
pub fn utc_date(day: u64) -> String {
    let z = day as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let mut year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day_of_month = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day_of_month:02}")
}

/// Parse a strict `YYYY-MM-DD` UTC date into a UTC day number.
pub fn parse_utc_date(date: &str) -> Option<u64> {
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let digits = |range: std::ops::Range<usize>| -> Option<u32> {
        let s = date.get(range)?;
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    let year = digits(0..4)? as i64;
    let month = digits(5..7)?;
    let day = digits(8..10)?;
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day > max_day {
        return None;
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + day as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    u64::try_from(days).ok()
}

/// One ranked account row inside a daily report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportRank {
    pub account_id: String,
    pub points: i64,
    pub events: u64,
}

/// Deterministic daily close report (P2-6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DailyReport {
    /// UTC day number (days since 1970-01-01).
    pub day: u64,
    /// `YYYY-MM-DD` UTC date.
    pub date: String,
    pub start_ts_ms: u64,
    pub end_ts_ms: u64,
    /// Distinct settled billing events captured on this day.
    pub settled_events: u64,
    /// Consumer points debited (`Capture` entries) on this day.
    pub total_debits: i64,
    /// Provider points credited (`Credit` entries, including pending) on this day.
    pub total_credits: i64,
    /// Platform spread / risk reserve (`PlatformFee` entries) on this day.
    pub platform_fees: i64,
    /// Pending provider credits matured (`Mature` entries) on this day.
    pub matured_points: i64,
    /// Number of maturity lots released on this day.
    pub matured_lots: u64,
    /// `total_debits == total_credits + platform_fees`.
    pub balanced: bool,
    pub top_providers: Vec<ReportRank>,
    pub top_consumers: Vec<ReportRank>,
}

#[derive(Default)]
struct RankAccum {
    points: i64,
    events: u64,
}

fn rank(acc: BTreeMap<String, RankAccum>) -> Vec<ReportRank> {
    let mut rows: Vec<ReportRank> = acc
        .into_iter()
        .map(|(account_id, a)| ReportRank {
            account_id,
            points: a.points,
            events: a.events,
        })
        .collect();
    rows.sort_by(|a, b| {
        b.points
            .cmp(&a.points)
            .then_with(|| a.account_id.cmp(&b.account_id))
    });
    rows.truncate(REPORT_TOP_N);
    rows
}

/// Compute the daily report for `day` from immutable entries. Entries are
/// attributed by their ledger `ts_ms` (UTC day), so the result is stable and
/// reproducible from the WAL.
pub fn build_daily_report(day: u64, entries: &[LedgerEntry]) -> DailyReport {
    let (start_ts_ms, end_ts_ms) = utc_day_bounds(day);
    let mut settled = BTreeSet::new();
    let mut total_debits = 0i64;
    let mut total_credits = 0i64;
    let mut platform_fees = 0i64;
    let mut matured_points = 0i64;
    let mut matured_lots = 0u64;
    let mut providers: BTreeMap<String, RankAccum> = BTreeMap::new();
    let mut consumers: BTreeMap<String, RankAccum> = BTreeMap::new();

    for entry in entries {
        if entry.ts_ms < start_ts_ms || entry.ts_ms >= end_ts_ms {
            continue;
        }
        match entry.kind {
            EntryKind::Capture => {
                let debit = entry.amount.unsigned_abs() as i64;
                total_debits = total_debits.saturating_add(debit);
                let consumer = consumers.entry(entry.account_id.clone()).or_default();
                consumer.points = consumer.points.saturating_add(debit);
                consumer.events = consumer.events.saturating_add(1);
                settled.insert(entry.event_id.as_str());
            }
            EntryKind::Credit => {
                let credit = entry.amount.max(0);
                total_credits = total_credits.saturating_add(credit);
                if entry.account_id.starts_with("provider:") {
                    let provider = providers.entry(entry.account_id.clone()).or_default();
                    provider.points = provider.points.saturating_add(credit);
                    provider.events = provider.events.saturating_add(1);
                }
            }
            EntryKind::PlatformFee => {
                platform_fees = platform_fees.saturating_add(entry.amount.max(0));
            }
            EntryKind::Mature => {
                matured_points = matured_points.saturating_add(entry.amount.max(0));
                matured_lots = matured_lots.saturating_add(1);
            }
            EntryKind::Reservation
            | EntryKind::Release
            | EntryKind::Reversal
            | EntryKind::Transfer
            | EntryKind::TransferFee => {}
        }
    }

    DailyReport {
        day,
        date: utc_date(day),
        start_ts_ms,
        end_ts_ms,
        settled_events: settled.len() as u64,
        total_debits,
        total_credits,
        platform_fees,
        matured_points,
        matured_lots,
        balanced: total_debits == total_credits.saturating_add(platform_fees),
        top_providers: rank(providers),
        top_consumers: rank(consumers),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_conversion_roundtrips_and_matches_known_days() {
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(parse_utc_date("1970-01-01"), Some(0));
        assert_eq!(utc_date(10_957), "2000-01-01");
        assert_eq!(parse_utc_date("2000-01-01"), Some(10_957));
        assert_eq!(utc_date(11_016), "2000-02-29");
        assert_eq!(parse_utc_date("2000-02-29"), Some(11_016));
        assert_eq!(utc_date(19_782), "2024-02-29");
        assert_eq!(parse_utc_date("2024-02-29"), Some(19_782));
        for day in [0u64, 1, 365, 10_957, 19_782, 20_000, 20_817] {
            let date = utc_date(day);
            assert_eq!(parse_utc_date(&date), Some(day), "{date}");
        }
    }

    #[test]
    fn invalid_dates_are_rejected() {
        for bad in [
            "",
            "2026-1-01",
            "2026-01-1",
            "2026/01/01",
            "2026-13-01",
            "2026-00-10",
            "2026-02-29",
            "2026-04-31",
            "2025-02-29",
            "1969-12-31",
            "abcd-01-01",
            "2026-01-01T00:00:00Z",
        ] {
            assert_eq!(parse_utc_date(bad), None, "{bad}");
        }
        assert_eq!(parse_utc_date("2024-02-29"), Some(19_782));
    }

    #[test]
    fn empty_day_report_is_balanced_and_zeroed() {
        let report = build_daily_report(20_000, &[]);
        assert_eq!(report.settled_events, 0);
        assert_eq!(report.total_debits, 0);
        assert_eq!(report.total_credits, 0);
        assert_eq!(report.platform_fees, 0);
        assert!(report.balanced);
        assert!(report.top_providers.is_empty());
        assert!(report.top_consumers.is_empty());
    }
}
