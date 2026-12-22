//! P2-4 pricing acceptance tests: versioned rate cards, effective-time
//! switching, provider quality/region/time coefficients, consumer tiers,
//! downlink-only basis, conservation and WAL replay.

use std::collections::BTreeMap;
use std::sync::Arc;

use meow_billing::{
    consumer_account, provider_account, BillingEvent, EntryKind, Ledger, MemoryLedger, NewRateCard,
    ProviderQuality, RateTable, RiskPolicy, TimeWindow, BPS_SCALE, MIB,
};

const CRED: &str = "cred_12345678";
const EDGE: &str = "abababababababababababababababababababababababababababababababab";
const OWNER: &str = "owner-a";

fn no_freeze() -> RiskPolicy {
    RiskPolicy {
        trust_freeze_ms: 0,
        ..RiskPolicy::default()
    }
}

fn event_at(
    trace: &str,
    bytes_out: u64,
    bytes_in: u64,
    start_ts_ms: u64,
    end_ts_ms: u64,
) -> BillingEvent {
    BillingEvent {
        trace_id: trace.into(),
        start_ts_ms,
        end_ts_ms,
        credential_hash: CRED.into(),
        edge_id: EDGE.into(),
        outcome: meow_common::BILLABLE_OUTCOME.into(),
        bytes_out,
        bytes_in,
        billable_bytes: bytes_out + bytes_in,
    }
}

fn ledger_with_rates(rates: Arc<RateTable>) -> Ledger {
    let ledger = Ledger::with_store_and_risk_and_rates(
        Box::new(MemoryLedger::default()),
        no_freeze(),
        Arc::new(meow_billing::IdentityGraph::new()),
        rates,
    )
    .unwrap();
    ledger.link_edge(EDGE, OWNER);
    ledger
        .adjust(&consumer_account(CRED), 10_000, "initial grant", 1)
        .unwrap();
    ledger
}

fn card(effective_from_ts_ms: u64, consumer_ppm: u64, provider_ppm: u64) -> NewRateCard {
    NewRateCard {
        rate_id: format!("p2-v{effective_from_ts_ms}"),
        effective_from_ts_ms,
        consumer_points_per_mib: consumer_ppm,
        provider_points_per_mib: provider_ppm,
        billable_basis: meow_billing::BillableBasis::Total,
        consumer_tiers: BTreeMap::new(),
        region_modifiers: BTreeMap::new(),
        time_windows: Vec::new(),
        quality: meow_billing::QualityModifiers::default(),
    }
}

#[test]
fn old_rate_events_replay_identically_and_only_later_events_use_new_cards() {
    let dir = tempfile::tempdir().unwrap();
    let wal = dir.path().join("pricing.wal");
    let rates = Arc::new(RateTable::new());
    let t1_entries;
    {
        let ledger = Ledger::open_with_risk_and_rates(
            &wal,
            no_freeze(),
            Arc::new(meow_billing::IdentityGraph::new()),
            Arc::clone(&rates),
        )
        .unwrap();
        ledger.link_edge(EDGE, OWNER);
        ledger
            .adjust(&consumer_account(CRED), 10_000, "initial grant", 1)
            .unwrap();
        ledger.reserve("t1", CRED, 100, 1_000).unwrap();
        let settlement = ledger
            .finalize(&event_at(
                "t1",
                5 * MIB as u64,
                5 * MIB as u64,
                1_000,
                2_000,
            ))
            .unwrap()
            .expect("settles under p1-flat");
        assert_eq!(
            (settlement.debit, settlement.credit, settlement.fee),
            (100, 70, 30)
        );
        assert_eq!(settlement.rate_version, 1);
        assert_eq!(settlement.rate_id, "p1-flat");
        assert_eq!(settlement.rated_bytes, 10 * MIB as u64);
        assert_eq!(settlement.consumer_coeff_bps, BPS_SCALE);
        assert_eq!(settlement.provider_coeff_bps, BPS_SCALE);
        t1_entries = ledger.event("t1").unwrap();
        for entry in t1_entries
            .iter()
            .filter(|e| e.kind != EntryKind::Reservation)
        {
            assert_eq!(entry.rate_version, 1);
            assert_eq!(entry.rate_id, "p1-flat");
            assert_eq!(entry.rated_bytes, Some(10 * MIB as u64));
            assert_eq!(entry.consumer_coeff_bps, BPS_SCALE);
            assert_eq!(entry.provider_coeff_bps, BPS_SCALE);
        }

        // Introduce a new card effective at t=10_000.
        let created = rates
            .create(&card(10_000, 20, 15), "admin-1", 5_000)
            .unwrap();
        assert_eq!(created.version, 2);

        // An event that started before the switch still prices under v1 even
        // though it settles after v2 exists.
        ledger.reserve("t-old-start", CRED, 100, 12_000).unwrap();
        let old = ledger
            .finalize(&event_at(
                "t-old-start",
                5 * MIB as u64,
                5 * MIB as u64,
                9_000,
                12_000,
            ))
            .unwrap()
            .expect("billable");
        assert_eq!(old.rate_version, 1);
        assert_eq!((old.debit, old.credit, old.fee), (100, 70, 30));

        // Events starting at/after effective_from use v2 (20/15 points/MiB).
        ledger.reserve("t-new", CRED, 100, 12_001).unwrap();
        let new = ledger
            .finalize(&event_at(
                "t-new",
                5 * MIB as u64,
                5 * MIB as u64,
                10_000,
                12_005,
            ))
            .unwrap()
            .expect("billable");
        assert_eq!(new.rate_version, 2);
        assert_eq!((new.debit, new.credit, new.fee), (200, 150, 50));
        let new_entries = ledger.event("t-new").unwrap();
        let capture = new_entries
            .iter()
            .find(|e| e.kind == EntryKind::Capture)
            .unwrap();
        let credit = new_entries
            .iter()
            .find(|e| e.kind == EntryKind::Credit)
            .unwrap();
        let fee = new_entries
            .iter()
            .find(|e| e.kind == EntryKind::PlatformFee)
            .unwrap();
        assert_eq!(capture.amount, -200);
        assert_eq!(credit.amount, 150);
        assert_eq!(fee.amount, 50);
        for entry in [capture, credit, fee] {
            assert_eq!(entry.rate_version, 2);
            assert_eq!(entry.rated_bytes, Some(10 * MIB as u64));
        }
        assert_eq!(rates.current(1_000).version, 1);
        assert_eq!(rates.current(10_000).version, 2);
    }

    // Historical event recomputation with the recorded v1 card still yields
    // the original amounts after newer versions were added.
    let recomputed = rates.recompute(1, 10 * MIB as u64, 10_000, 10_000).unwrap();
    assert_eq!(
        (recomputed.debit, recomputed.credit, recomputed.fee),
        (100, 70, 30)
    );
    let recomputed_v2 = rates.recompute(2, 10 * MIB as u64, 10_000, 10_000).unwrap();
    assert_eq!(
        (recomputed_v2.debit, recomputed_v2.credit, recomputed_v2.fee),
        (200, 150, 50)
    );

    // Reopening the WAL rebuilds identical entries and balances.
    let reopened = Ledger::open_with_risk_and_rates(
        &wal,
        no_freeze(),
        Arc::new(meow_billing::IdentityGraph::new()),
        Arc::clone(&rates),
    )
    .unwrap();
    assert_eq!(reopened.event("t1").unwrap(), t1_entries);
    let (_, consumer) = reopened.account(&consumer_account(CRED)).unwrap();
    // 10_000 - 100 (t1) - 100 (old start) - 200 (new) = 9_600.
    assert_eq!(consumer.balance, 9_600);
    let (_, provider) = reopened.account(&provider_account(OWNER)).unwrap();
    // 70 + 70 + 150 = 290.
    assert_eq!(provider.balance, 290);
    assert_eq!(
        reopened
            .account(meow_billing::PLATFORM_ACCOUNT)
            .unwrap()
            .1
            .balance,
        30 + 30 + 50
    );
    assert_eq!(reopened.counters().settled_events, 3);
}

#[test]
fn provider_region_time_and_quality_coefficients_are_recorded_on_entries() {
    let rates = Arc::new(RateTable::new());
    let mut v2 = card(1_000, 10, 7);
    v2.region_modifiers.insert("jp".into(), 15_000);
    v2.region_modifiers.insert("us".into(), 12_000);
    v2.time_windows.push(TimeWindow {
        start_hour: 22,
        end_hour: 6,
        coeff_bps: 11_000,
    });
    rates.create(&v2, "admin-1", 500).unwrap();
    rates.set_region(EDGE, Some("jp")).unwrap();
    rates
        .set_quality(
            EDGE,
            Some(ProviderQuality {
                success_bps: 9_000,
                latency_ms: 500,
                relay_ratio_bps: 2_000,
                disconnect_bps: 100,
            }),
        )
        .unwrap();
    let ledger = ledger_with_rates(Arc::clone(&rates));

    // 23:00 UTC on day 2: inside the nightly window (11_000 bps).
    let start = 86_400_000 + 23 * 3_600_000;
    ledger.reserve("t-q", CRED, 100, start).unwrap();
    let settlement = ledger
        .finalize(&event_at(
            "t-q",
            5 * MIB as u64,
            5 * MIB as u64,
            start,
            start + 10,
        ))
        .unwrap()
        .expect("billable");
    // region 15000 * time 11000 -> 16500; * quality 7750 -> 12787 bps.
    assert_eq!(settlement.rate_version, 2);
    assert_eq!(settlement.consumer_coeff_bps, 10_000);
    assert_eq!(settlement.provider_coeff_bps, 12_787);
    // debit = 10 MiB * 10 = 100; credit = floor(70 * 1.2787) = 89.
    assert_eq!(
        (settlement.debit, settlement.credit, settlement.fee),
        (100, 89, 11)
    );
    assert_eq!(settlement.debit, settlement.credit + settlement.fee);
    let entries = ledger.event("t-q").unwrap();
    let credit = entries
        .iter()
        .find(|e| e.kind == EntryKind::Credit)
        .unwrap();
    assert_eq!(credit.provider_coeff_bps, 12_787);
    assert_eq!(credit.consumer_coeff_bps, 10_000);
    assert_eq!(credit.rate_version, 2);
    assert_eq!(credit.rated_bytes, Some(10 * MIB as u64));
    assert_eq!(credit.amount, 89);

    // The recorded decision recomputes to the same amounts.
    let recomputed = rates
        .recompute(
            credit.rate_version,
            credit.rated_bytes.unwrap(),
            credit.consumer_coeff_bps,
            credit.provider_coeff_bps,
        )
        .unwrap();
    assert_eq!(
        (recomputed.debit, recomputed.credit, recomputed.fee),
        (100, 89, 11)
    );
    assert_eq!(
        ledger.account(&provider_account(OWNER)).unwrap().1.balance,
        89
    );

    // Outside the window the same edge gets 15000 * 10000 -> 15000 * 7750
    // = 11625 bps: credit = floor(70 * 1.1625) = 81.
    let daytime = 86_400_000 + 12 * 3_600_000;
    ledger.reserve("t-day", CRED, 100, daytime).unwrap();
    let day = ledger
        .finalize(&event_at(
            "t-day",
            5 * MIB as u64,
            5 * MIB as u64,
            daytime,
            daytime + 10,
        ))
        .unwrap()
        .expect("billable");
    assert_eq!(day.provider_coeff_bps, 11_625);
    assert_eq!((day.debit, day.credit, day.fee), (100, 81, 19));
}

#[test]
fn consumer_tier_and_downlink_basis_price_only_download_bytes() {
    let rates = Arc::new(RateTable::new());
    let mut v2 = card(100, 10, 7);
    v2.billable_basis = meow_billing::BillableBasis::Downlink;
    v2.consumer_tiers.insert("vip".into(), 15_000);
    rates.create(&v2, "admin-1", 10).unwrap();
    rates.set_tier(CRED, Some("vip")).unwrap();
    let ledger = ledger_with_rates(Arc::clone(&rates));

    // 6 MiB upload + 4 MiB download; only the 4 MiB download is priced.
    ledger.reserve("t-down", CRED, 100, 1_000).unwrap();
    let settlement = ledger
        .finalize(&event_at(
            "t-down",
            6 * MIB as u64,
            4 * MIB as u64,
            1_000,
            2_000,
        ))
        .unwrap()
        .expect("billable");
    assert_eq!(settlement.rate_version, 2);
    assert_eq!(settlement.consumer_coeff_bps, 15_000);
    assert_eq!(settlement.provider_coeff_bps, BPS_SCALE);
    assert_eq!(settlement.rated_bytes, 4 * MIB as u64);
    assert_eq!(settlement.billable_bytes, 10 * MIB as u64);
    // debit = floor(40 * 1.5) = 60; credit = 28; fee = 32.
    assert_eq!(
        (settlement.debit, settlement.credit, settlement.fee),
        (60, 28, 32)
    );
    assert_eq!(settlement.debit, settlement.credit + settlement.fee);

    let entries = ledger.event("t-down").unwrap();
    for entry in entries.iter().filter(|e| e.kind != EntryKind::Reservation) {
        // Gateway fact remains the total traffic for reconciliation; the
        // rated basis is carried separately.
        assert_eq!(entry.billable_bytes, 10 * MIB as u64);
        assert_eq!(entry.rated_bytes, Some(4 * MIB as u64));
    }
    // Reconcile still compares the gateway billable_bytes fact.
    let diff = ledger.reconcile(&[("t-down".into(), 10 * MIB as u64)]);
    assert!(diff.missing.is_empty() && diff.extra.is_empty() && diff.bytes_mismatch.is_empty());
}

#[test]
fn provider_premium_is_clamped_to_debit_and_conservation_holds() {
    let rates = Arc::new(RateTable::new());
    let mut v2 = card(100, 2, 10);
    v2.region_modifiers.insert("premium".into(), 30_000);
    rates.create(&v2, "admin-1", 10).unwrap();
    rates.set_region(EDGE, Some("premium")).unwrap();
    let ledger = ledger_with_rates(Arc::clone(&rates));

    ledger.reserve("t-cap", CRED, 100, 1_000).unwrap();
    let settlement = ledger
        .finalize(&event_at(
            "t-cap",
            5 * MIB as u64,
            5 * MIB as u64,
            1_000,
            2_000,
        ))
        .unwrap()
        .expect("billable");
    // debit = 20; raw provider credit = floor(100 * 3.0) = 300 -> clamped 20.
    assert_eq!(settlement.provider_coeff_bps, 30_000);
    assert_eq!(
        (settlement.debit, settlement.credit, settlement.fee),
        (20, 20, 0)
    );
    assert_eq!(settlement.debit, settlement.credit + settlement.fee);
    assert!(settlement.credit <= settlement.debit);

    let entries = ledger.event("t-cap").unwrap();
    assert_eq!(
        entries
            .iter()
            .find(|e| e.kind == EntryKind::Capture)
            .map(|e| e.amount),
        Some(-20)
    );
    assert_eq!(
        entries
            .iter()
            .find(|e| e.kind == EntryKind::Credit)
            .map(|e| e.amount),
        Some(20)
    );
    assert_eq!(
        entries
            .iter()
            .find(|e| e.kind == EntryKind::PlatformFee)
            .map(|e| e.amount),
        Some(0)
    );
    // Unused hold from the initial 100-point reservation is returned.
    let release: i64 = entries
        .iter()
        .filter(|e| e.kind == EntryKind::Release)
        .map(|e| e.amount)
        .sum();
    assert_eq!(release, 80);
    // Account balances: consumer -20, provider +20, platform 0.
    assert_eq!(
        ledger.account(&consumer_account(CRED)).unwrap().1.balance,
        10_000 - 20
    );
    assert_eq!(
        ledger.account(&provider_account(OWNER)).unwrap().1.balance,
        20
    );
    assert_eq!(
        ledger
            .account(meow_billing::PLATFORM_ACCOUNT)
            .unwrap()
            .1
            .balance,
        0
    );
}
