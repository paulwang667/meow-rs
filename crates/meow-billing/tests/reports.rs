//! P2-6 daily close report and ingest metrics acceptance tests: deterministic
//! totals, top provider/consumer ranking, maturity attribution, WAL replay
//! reproducibility and ingest failure counters.

use meow_billing::{
    consumer_account, provider_account, utc_date, BillingEvent, IdentityGraph, Ledger,
    MemoryLedger, RiskPolicy, MIB,
};

const CRED1: &str = "cred_11111111";
const CRED2: &str = "cred_22222222";
const CRED3: &str = "cred_33333333";
const EDGE_A: &str = "abababababababababababababababababababababababababababababababab";
const EDGE_B: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
const OWNER_A: &str = "owner-a";
const OWNER_B: &str = "owner-b";

const DAY_MS: u64 = 86_400_000;
const DAY: u64 = 20_000;

fn event_at(trace: &str, cred: &str, edge: &str, start: u64, end: u64, mib: u64) -> BillingEvent {
    let bytes = mib * MIB as u64;
    BillingEvent {
        trace_id: trace.into(),
        start_ts_ms: start,
        end_ts_ms: end,
        credential_hash: cred.into(),
        edge_id: edge.into(),
        outcome: meow_common::BILLABLE_OUTCOME.into(),
        bytes_out: bytes / 2,
        bytes_in: bytes - bytes / 2,
        billable_bytes: bytes,
    }
}

fn open_ledger(path: Option<&std::path::Path>) -> Ledger {
    let store: Box<dyn meow_billing::LedgerStore> = match path {
        Some(p) => Box::new(meow_billing::WalLedger::open(p).unwrap()),
        None => Box::new(MemoryLedger::default()),
    };
    let ledger = Ledger::with_store_and_risk_and_rates(
        store,
        RiskPolicy::default(),
        std::sync::Arc::new(IdentityGraph::new()),
        std::sync::Arc::new(meow_billing::RateTable::new()),
    )
    .unwrap();
    ledger.link_edge(EDGE_A, OWNER_A);
    ledger.link_edge(EDGE_B, OWNER_B);
    for cred in [CRED1, CRED2, CRED3] {
        ledger
            .adjust(&consumer_account(cred), 1000, "initial grant", 1)
            .unwrap();
    }
    ledger
}

#[test]
fn daily_report_totals_ranking_maturity_and_wal_replay_reproduce() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.wal");
    let ledger = open_ledger(Some(&path));

    let start = DAY * DAY_MS + 1_000;
    // Day D: three settlements across two owners and two consumers.
    ledger.reserve_default("t1", CRED1, start).unwrap();
    ledger
        .finalize(&event_at("t1", CRED1, EDGE_A, start, start + 100, 2))
        .unwrap()
        .expect("t1 settles"); // debit 20, credit 14, fee 6
    ledger.reserve_default("t2", CRED2, start + 200).unwrap();
    ledger
        .finalize(&event_at("t2", CRED2, EDGE_A, start + 200, start + 300, 4))
        .unwrap()
        .expect("t2 settles"); // debit 40, credit 28, fee 12
    ledger.reserve_default("t3", CRED1, start + 400).unwrap();
    ledger
        .finalize(&event_at("t3", CRED1, EDGE_B, start + 400, start + 500, 1))
        .unwrap()
        .expect("t3 settles"); // debit 10, credit 7, fee 3

    // Day D+1: one more settlement that must not leak into the day D report.
    let next_day = start + DAY_MS;
    ledger.reserve_default("t4", CRED3, next_day).unwrap();
    ledger
        .finalize(&event_at("t4", CRED3, EDGE_B, next_day, next_day + 100, 1))
        .unwrap()
        .expect("t4 settles"); // debit 10, credit 7, fee 3

    let day = ledger.daily_report(DAY);
    assert_eq!(day.date, utc_date(DAY));
    assert_eq!(day.start_ts_ms, DAY * DAY_MS);
    assert_eq!(day.end_ts_ms, (DAY + 1) * DAY_MS);
    assert_eq!(day.settled_events, 3);
    assert_eq!(day.total_debits, 70);
    assert_eq!(day.total_credits, 49);
    assert_eq!(day.platform_fees, 21);
    assert_eq!(day.total_debits, day.total_credits + day.platform_fees);
    assert!(day.balanced);
    assert_eq!(day.matured_lots, 0);
    assert_eq!(day.matured_points, 0);
    assert_eq!(
        day.top_providers,
        vec![
            meow_billing::ReportRank {
                account_id: provider_account(OWNER_A),
                points: 42,
                events: 2,
            },
            meow_billing::ReportRank {
                account_id: provider_account(OWNER_B),
                points: 7,
                events: 1,
            },
        ]
    );
    assert_eq!(
        day.top_consumers,
        vec![
            meow_billing::ReportRank {
                account_id: consumer_account(CRED2),
                points: 40,
                events: 1,
            },
            meow_billing::ReportRank {
                account_id: consumer_account(CRED1),
                points: 30,
                events: 2,
            },
        ]
    );

    // The next day is isolated.
    let next = ledger.daily_report(DAY + 1);
    assert_eq!(next.settled_events, 1);
    assert_eq!(
        (next.total_debits, next.total_credits, next.platform_fees),
        (10, 7, 3)
    );
    assert!(next.balanced);

    // Provider credits are pending under the default trust freeze; the sweeper
    // records maturity entries and counters on the day they mature.
    assert_eq!(ledger.total_pending_points(), 56);
    let matured = ledger.mature_pending(next_day + 500).unwrap();
    assert_eq!(matured.lots, 3);
    assert_eq!(matured.points, 49);
    let counters = ledger.counters();
    assert_eq!(counters.matured_lots, 3);
    assert_eq!(counters.matured_points, 49);
    let after_maturity = ledger.daily_report(DAY + 1);
    assert_eq!(after_maturity.matured_lots, 3);
    assert_eq!(after_maturity.matured_points, 49);
    assert_eq!(after_maturity.total_debits, 10);
    assert_eq!(after_maturity.total_credits, 7);

    // Reopening the WAL yields identical reports and maturity metrics.
    drop(ledger);
    let reopened = open_ledger(Some(&path));
    assert_eq!(reopened.daily_report(DAY), day);
    assert_eq!(reopened.daily_report(DAY + 1), after_maturity);
    assert_eq!(reopened.counters().matured_lots, 3);
    assert_eq!(reopened.counters().matured_points, 49);
}

#[test]
fn ingest_metrics_count_requests_failures_and_auth_rejections() {
    let ledger = open_ledger(None);
    assert_eq!(
        ledger.ingest_metrics(),
        meow_billing::IngestMetrics::default()
    );
    ledger.record_ingest_status(200);
    ledger.record_ingest_status(401);
    ledger.record_ingest_status(400);
    ledger.record_ingest_status(500);
    let metrics = ledger.ingest_metrics();
    assert_eq!(metrics.requests, 4);
    assert_eq!(metrics.failures, 3);
    assert_eq!(metrics.auth_failures, 1);
}
