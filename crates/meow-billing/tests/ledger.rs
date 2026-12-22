//! P1 ledger acceptance tests: conservation, idempotency, WAL recovery,
//! reservation lifecycle, rejection paths and reconciliation.

use meow_billing::{
    consumer_account, provider_account, AccountStatus, BillingError, BillingEvent, EntryKind,
    Ledger, LedgerCounters, MIB, MIN_BILLABLE_BYTES, PLATFORM_ACCOUNT, RESERVATION_TTL_MS,
};
use proptest::prelude::*;

const CRED: &str = "cred_12345678";
const EDGE: &str = "abababababababababababababababababababababababababababababababab";
const OWNER: &str = "owner-a";

fn event(trace: &str, cred: &str, edge: &str, outcome: &str, bytes: u64) -> BillingEvent {
    let bytes_out = bytes / 2;
    BillingEvent {
        trace_id: trace.into(),
        start_ts_ms: 100,
        end_ts_ms: 200,
        credential_hash: cred.into(),
        edge_id: edge.into(),
        outcome: outcome.into(),
        bytes_out,
        bytes_in: bytes - bytes_out,
        billable_bytes: bytes,
    }
}

fn granted_ledger(grant: i64) -> Ledger {
    let ledger = Ledger::with_store(Box::new(meow_billing::MemoryLedger::default())).unwrap();
    ledger.link_edge(EDGE, OWNER);
    ledger
        .adjust(&consumer_account(CRED), grant, "initial grant", 1)
        .unwrap();
    ledger
}

#[test]
fn double_entry_conserves_points_and_releases_unused_hold() {
    let ledger = granted_ledger(1000);
    ledger.reserve_default("t1", CRED, 100).unwrap();
    let (_, snap) = ledger.account(&consumer_account(CRED)).unwrap();
    assert_eq!((snap.balance, snap.hold, snap.available), (1000, 160, 840));

    let settlement = ledger
        .finalize(&event("t1", CRED, EDGE, "established", 10 * MIB as u64))
        .unwrap()
        .expect("billable settlement");
    assert_eq!(
        (settlement.debit, settlement.credit, settlement.fee),
        (100, 70, 30)
    );
    assert_eq!(settlement.debit, settlement.credit + settlement.fee);
    assert_eq!(settlement.consumer_account, consumer_account(CRED));
    assert_eq!(settlement.provider_account, provider_account(OWNER));

    let (_, snap) = ledger.account(&consumer_account(CRED)).unwrap();
    assert_eq!((snap.balance, snap.hold, snap.available), (900, 0, 900));
    assert_eq!(
        ledger.account(&provider_account(OWNER)).unwrap().1.balance,
        70
    );
    assert_eq!(ledger.account(PLATFORM_ACCOUNT).unwrap().1.balance, 30);
    assert_eq!(ledger.reservation("t1"), None);

    let entries = ledger.event("t1").unwrap();
    let kinds: Vec<EntryKind> = entries.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        vec![
            EntryKind::Reservation,
            EntryKind::Capture,
            EntryKind::Release,
            EntryKind::Credit,
            EntryKind::PlatformFee,
        ]
    );
    assert_eq!(
        ledger.counters(),
        LedgerCounters {
            seq: entries.last().unwrap().seq + 1,
            entries: entries.len() as u64 + 1,
            settled_events: 1,
            open_reservations: 0,
            total_debits: 100,
            total_credits: 70,
            total_fees: 30,
            risk_rejected: 0,
            compliance_rejected: 0,
            matured_lots: 0,
            matured_points: 0,
        }
    );
}

#[test]
fn finalize_and_reserve_are_idempotent() {
    let ledger = granted_ledger(1000);
    let ev = event("t1", CRED, EDGE, "established", MIB as u64);
    ledger.reserve_default("t1", CRED, 100).unwrap();
    ledger.reserve_default("t1", CRED, 100).unwrap();
    assert!(matches!(
        ledger.reserve("t1", CRED, 200, 100),
        Err(BillingError::ReservationConflict(_))
    ));
    assert!(ledger.finalize(&ev).unwrap().is_some());
    assert!(ledger.finalize(&ev).unwrap().is_none());
    assert!(matches!(
        ledger.reserve_default("t1", CRED, 100),
        Err(BillingError::Duplicate(_))
    ));
    assert_eq!(
        ledger.account(&provider_account(OWNER)).unwrap().1.balance,
        7
    );
}

#[test]
fn reservation_release_and_ttl_sweep() {
    let ledger = granted_ledger(1000);
    ledger.reserve_default("t1", CRED, 100).unwrap();
    assert!(ledger.release("t1", 150).unwrap());
    assert!(!ledger.release("t1", 150).unwrap());
    assert_eq!(
        ledger.account(&consumer_account(CRED)).unwrap().1.available,
        1000
    );

    ledger.reserve_default("t2", CRED, 100).unwrap();
    assert_eq!(
        ledger.sweep_expired(100 + RESERVATION_TTL_MS - 1).unwrap(),
        0
    );
    assert_eq!(ledger.sweep_expired(100 + RESERVATION_TTL_MS).unwrap(), 1);
    assert_eq!(ledger.account(&consumer_account(CRED)).unwrap().1.hold, 0);
}

#[test]
fn wal_restart_restores_balances_and_idempotency() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("billing.wal");
    {
        let ledger = Ledger::open(&path).unwrap();
        ledger.link_edge(EDGE, OWNER);
        ledger
            .adjust(&consumer_account(CRED), 1000, "initial grant", 1)
            .unwrap();
        ledger.reserve_default("t1", CRED, 100).unwrap();
        assert_eq!(
            ledger
                .finalize(&event("t1", CRED, EDGE, "established", 10 * MIB as u64))
                .unwrap()
                .unwrap()
                .fee,
            30
        );
    }
    {
        let ledger = Ledger::open(&path).unwrap();
        ledger.link_edge(EDGE, OWNER);
        assert_eq!(
            ledger.account(&consumer_account(CRED)).unwrap().1.balance,
            900
        );
        assert_eq!(
            ledger.account(&provider_account(OWNER)).unwrap().1.balance,
            70
        );
        assert_eq!(ledger.account(PLATFORM_ACCOUNT).unwrap().1.balance, 30);
        assert!(ledger
            .finalize(&event("t1", CRED, EDGE, "established", 10 * MIB as u64))
            .unwrap()
            .is_none());
        assert!(matches!(
            ledger.reserve_default("t1", CRED, 100),
            Err(BillingError::Duplicate(_))
        ));
    }
}

#[test]
fn rejected_paths_release_hold_without_minting_points() {
    // Unbound edge (no link_edge call).
    let ledger = Ledger::with_store(Box::new(meow_billing::MemoryLedger::default())).unwrap();
    ledger
        .adjust(&consumer_account(CRED), 1000, "initial grant", 1)
        .unwrap();
    ledger.reserve_default("t1", CRED, 100).unwrap();
    assert!(ledger
        .finalize(&event("t1", CRED, EDGE, "established", MIB as u64))
        .unwrap()
        .is_none());
    assert_eq!(
        ledger.account(&consumer_account(CRED)).unwrap().1.available,
        1000
    );
    assert!(ledger.account(&provider_account(OWNER)).is_none());

    // Self-trade: provider owner equals credential hash.
    let ledger = granted_ledger(1000);
    ledger.link_edge(EDGE, CRED);
    ledger.reserve_default("t1", CRED, 100).unwrap();
    assert!(ledger
        .finalize(&event("t1", CRED, EDGE, "established", MIB as u64))
        .unwrap()
        .is_none());
    assert_eq!(
        ledger.account(&consumer_account(CRED)).unwrap().1.balance,
        1000
    );

    // Failed outcome and below-threshold bytes.
    let ledger = granted_ledger(1000);
    for (trace, outcome, bytes) in [
        ("t1", "failed", MIB as u64),
        ("t2", "established", MIN_BILLABLE_BYTES - 1),
    ] {
        ledger.reserve_default(trace, CRED, 100).unwrap();
        assert!(ledger
            .finalize(&event(trace, CRED, EDGE, outcome, bytes))
            .unwrap()
            .is_none());
    }
    assert_eq!(ledger.counters().settled_events, 0);
    assert_eq!(
        ledger.account(&consumer_account(CRED)).unwrap().1.available,
        1000
    );
}

#[test]
fn provider_credit_follows_owner_at_event_start() {
    let ledger = Ledger::with_store(Box::new(meow_billing::MemoryLedger::default())).unwrap();
    ledger
        .adjust(&consumer_account(CRED), 1000, "initial grant", 1)
        .unwrap();
    ledger.bind_edge_at(EDGE, "owner-a", 1_000);
    ledger.reserve("t1", CRED, 100, 1_500).unwrap();
    let mut first = event("t1", CRED, EDGE, "established", 10 * MIB as u64);
    first.start_ts_ms = 1_600;
    first.end_ts_ms = 1_700;
    // Reassign the edge before the in-flight event settles: attribution is
    // bound to the owner at the event start, not the settlement time.
    ledger.bind_edge_at(EDGE, "owner-b", 1_800);
    let settlement = ledger.finalize(&first).unwrap().expect("billable");
    assert_eq!(
        settlement.provider_account,
        provider_account("owner-a"),
        "in-flight event stays with the owner at its start"
    );
    assert_eq!(
        ledger
            .account(&provider_account("owner-a"))
            .unwrap()
            .1
            .balance,
        70
    );
    assert!(ledger.account(&provider_account("owner-b")).is_none());

    // New events after the reassignment credit the new owner.
    ledger.reserve("t2", CRED, 100, 1_900).unwrap();
    let mut second = event("t2", CRED, EDGE, "established", 10 * MIB as u64);
    second.start_ts_ms = 2_000;
    second.end_ts_ms = 2_100;
    let settlement = ledger.finalize(&second).unwrap().expect("billable");
    assert_eq!(settlement.provider_account, provider_account("owner-b"));
    assert_eq!(
        ledger
            .account(&provider_account("owner-a"))
            .unwrap()
            .1
            .balance,
        70,
        "historical settled entries are not rewritten by ownership changes"
    );
    assert_eq!(
        ledger
            .account(&provider_account("owner-b"))
            .unwrap()
            .1
            .balance,
        70
    );
    assert_eq!(
        ledger.edge_owner_at(EDGE, 1_600).as_deref(),
        Some("owner-a")
    );
    assert_eq!(
        ledger.edge_owner_at(EDGE, 1_800).as_deref(),
        Some("owner-b")
    );
    assert_eq!(ledger.edge_owner_at(EDGE, 999), None);
}

#[test]
fn revoked_edge_releases_events_that_start_after_revocation() {
    let ledger = granted_ledger(1000);
    ledger.revoke_edge_at(EDGE, 150);

    // Event started at ts 100, before revocation, keeps its attribution.
    ledger.reserve_default("t1", CRED, 100).unwrap();
    let settlement = ledger
        .finalize(&event("t1", CRED, EDGE, "established", MIB as u64))
        .unwrap()
        .expect("started before revocation");
    assert_eq!(settlement.provider_account, provider_account(OWNER));
    assert_eq!(
        ledger.account(&provider_account(OWNER)).unwrap().1.balance,
        7
    );

    // Event started after revocation releases the hold without minting points.
    ledger.reserve_default("t2", CRED, 100).unwrap();
    let mut late = event("t2", CRED, EDGE, "established", MIB as u64);
    late.start_ts_ms = 200;
    late.end_ts_ms = 300;
    assert!(ledger.finalize(&late).unwrap().is_none());
    assert_eq!(
        ledger.account(&provider_account(OWNER)).unwrap().1.balance,
        7,
        "revoked edge earns nothing for post-revocation events"
    );
    assert_eq!(
        ledger.account(&consumer_account(CRED)).unwrap().1.available,
        990,
        "late event only releases its hold"
    );
}

#[test]
fn reserve_and_finalize_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Ledger::open(&dir.path().join("l.wal")).unwrap();
    ledger.link_edge(EDGE, OWNER);
    assert!(matches!(
        ledger.reserve_default("t0", CRED, 100),
        Err(BillingError::InsufficientPoints)
    ));
    ledger
        .adjust(&consumer_account(CRED), 100, "grant", 1)
        .unwrap();
    ledger.set_account_status(&consumer_account(CRED), AccountStatus::Suspended);
    assert!(matches!(
        ledger.reserve_default("t0", CRED, 100),
        Err(BillingError::Suspended(_))
    ));
    ledger.set_account_status(&consumer_account(CRED), AccountStatus::Active);

    // Missing reservation and mismatched billable_bytes are refused.
    assert!(matches!(
        ledger.finalize(&event("missing", CRED, EDGE, "established", MIB as u64)),
        Err(BillingError::MissingReservation(_))
    ));
    ledger.reserve("t1", CRED, 10, 100).unwrap();
    let mut bad = event("t1", CRED, EDGE, "established", MIB as u64);
    bad.billable_bytes += 1;
    assert!(matches!(
        ledger.finalize(&bad),
        Err(BillingError::Invariant(_))
    ));
    let wrong_cred = event("t1", "cred_deadbeef", EDGE, "established", MIB as u64);
    assert!(matches!(
        ledger.finalize(&wrong_cred),
        Err(BillingError::Invariant(_))
    ));
}

#[test]
fn top_up_reservation_or_refuse_when_points_run_out() {
    // 20 MiB = 200 debit, 10-point hold -> top-up 190.
    let ledger = granted_ledger(1000);
    ledger.reserve("t1", CRED, 10, 100).unwrap();
    let settlement = ledger
        .finalize(&event("t1", CRED, EDGE, "established", 20 * MIB as u64))
        .unwrap()
        .unwrap();
    assert_eq!(
        (settlement.debit, settlement.credit, settlement.fee),
        (200, 140, 60)
    );
    assert_eq!(
        ledger.account(&consumer_account(CRED)).unwrap().1.balance,
        800
    );
    assert_eq!(
        ledger.account(&provider_account(OWNER)).unwrap().1.balance,
        140
    );

    let ledger = granted_ledger(10);
    ledger.reserve("t1", CRED, 10, 100).unwrap();
    assert!(matches!(
        ledger.finalize(&event("t1", CRED, EDGE, "established", 20 * MIB as u64)),
        Err(BillingError::InsufficientPoints)
    ));
    assert_eq!(
        ledger.account(&consumer_account(CRED)).unwrap().1.available,
        0
    );
}

#[test]
fn manual_adjustment_requires_reason_and_cannot_overdraw() {
    let ledger = granted_ledger(100);
    assert!(matches!(
        ledger.adjust(&consumer_account(CRED), 10, " ", 1),
        Err(BillingError::InvalidAmount(_))
    ));
    assert!(matches!(
        ledger.adjust(&consumer_account(CRED), 0, "grant", 1),
        Err(BillingError::InvalidAmount(_))
    ));
    assert!(matches!(
        ledger.adjust(&consumer_account(CRED), -101, "penalty", 1),
        Err(BillingError::InsufficientPoints)
    ));
    ledger
        .adjust(&consumer_account(CRED), -40, "penalty", 2)
        .unwrap();
    assert_eq!(
        ledger.account(&consumer_account(CRED)).unwrap().1.balance,
        60
    );
}

#[test]
fn reconcile_reports_missing_extra_and_bytes_mismatch() {
    let ledger = granted_ledger(1000);
    for (trace, bytes) in [
        ("t1", MIB as u64),
        ("t-mismatch", 2 * MIB as u64),
        ("t-extra", MIB as u64),
    ] {
        ledger.reserve_default(trace, CRED, 100).unwrap();
        ledger
            .finalize(&event(trace, CRED, EDGE, "established", bytes))
            .unwrap();
    }
    let diff = ledger.reconcile(&[
        ("t1".into(), MIB as u64),
        ("t-mismatch".into(), 3 * MIB as u64),
        ("t-missing".into(), 2 * MIB as u64),
    ]);
    assert_eq!(diff.missing, vec!["t-missing"]);
    assert_eq!(diff.extra, vec!["t-extra"]);
    assert_eq!(
        diff.bytes_mismatch,
        vec![("t-mismatch".into(), 3 * MIB as u64, 2 * MIB as u64)]
    );
}

proptest! {
    #[test]
    fn conservation_holds_for_arbitrary_byte_counts(bytes in 0u64..=1_000_000_000) {
        let (debit, credit, fee) = meow_billing::pricing::settlement_amounts(bytes);
        prop_assert_eq!(debit, credit + fee);
        prop_assert!(debit >= credit);
    }
}
