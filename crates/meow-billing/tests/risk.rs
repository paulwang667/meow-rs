//! P2-3 risk guardrail acceptance tests: identity graph, limits, flow
//! detection, trust-freeze maturity/clawback and legacy WAL replay.

use std::io::Write as _;
use std::sync::Arc;

use meow_billing::{
    consumer_account, provider_account, BillingError, BillingEvent, EntryKind, EntryState,
    IdentityGraph, Ledger, MemoryLedger, RiskPolicy, MIB,
};

const CRED: &str = "cred_12345678";
const OTHER_CRED: &str = "cred_deadbeef";
const EDGE: &str = "abababababababababababababababababababababababababababababababab";
const EDGE_B: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
const OWNER: &str = "owner-a";
const OWNER_B: &str = "owner-b";
const DAY_MS: u64 = 86_400_000;

fn event_at(
    trace: &str,
    cred: &str,
    edge: &str,
    bytes: u64,
    start_ts_ms: u64,
    end_ts_ms: u64,
) -> BillingEvent {
    BillingEvent {
        trace_id: trace.into(),
        start_ts_ms,
        end_ts_ms,
        credential_hash: cred.into(),
        edge_id: edge.into(),
        outcome: meow_common::BILLABLE_OUTCOME.into(),
        bytes_out: bytes / 2,
        bytes_in: bytes - bytes / 2,
        billable_bytes: bytes,
    }
}

fn ledger(policy: RiskPolicy) -> Ledger {
    Ledger::with_store_and_risk(
        Box::new(MemoryLedger::default()),
        policy,
        Arc::new(IdentityGraph::new()),
    )
    .unwrap()
}

fn granted_ledger(policy: RiskPolicy) -> Ledger {
    let ledger = ledger(policy);
    ledger.link_edge(EDGE, OWNER);
    ledger.link_edge(EDGE_B, OWNER_B);
    ledger
        .adjust(&consumer_account(CRED), 1000, "initial grant", 1)
        .unwrap();
    ledger
        .adjust(&consumer_account(OTHER_CRED), 1000, "initial grant", 1)
        .unwrap();
    ledger
}

fn no_freeze() -> RiskPolicy {
    RiskPolicy {
        trust_freeze_ms: 0,
        ..RiskPolicy::default()
    }
}

#[test]
fn new_provider_credit_is_pending_until_t_plus_one_then_spendable() {
    let policy = RiskPolicy::default();
    let ledger = granted_ledger(policy.clone());
    ledger.reserve_default("t1", CRED, 100).unwrap();
    let event = event_at("t1", CRED, EDGE, 10 * MIB as u64, 100, 200);
    let settlement = ledger.finalize(&event).unwrap().expect("billable");
    assert_eq!(
        (settlement.debit, settlement.credit, settlement.fee),
        (100, 70, 30)
    );

    let (_, provider) = ledger.account(&provider_account(OWNER)).unwrap();
    assert_eq!(provider.balance, 70);
    assert_eq!(provider.pending, 70);
    assert_eq!(provider.available, 0, "new account credit is frozen");
    assert_eq!(ledger.pending_lots(), 1);
    assert_eq!(ledger.total_pending_points(), 70);
    let credit = ledger
        .event("t1")
        .unwrap()
        .into_iter()
        .find(|e| e.kind == EntryKind::Credit)
        .unwrap();
    assert_eq!(credit.state, EntryState::Pending);
    assert_eq!(credit.mature_ts_ms, Some(200 + policy.trust_freeze_ms));

    // Not yet due: still frozen.
    assert_eq!(
        ledger
            .mature_pending(200 + policy.trust_freeze_ms - 1)
            .unwrap()
            .lots,
        0
    );
    assert_eq!(
        ledger
            .account(&provider_account(OWNER))
            .unwrap()
            .1
            .available,
        0
    );

    // Due: one immutable Mature entry releases the lot; balance unchanged.
    let report = ledger.mature_pending(200 + policy.trust_freeze_ms).unwrap();
    assert_eq!((report.lots, report.points), (1, 70));
    let (_, provider) = ledger.account(&provider_account(OWNER)).unwrap();
    assert_eq!(
        (provider.balance, provider.pending, provider.available),
        (70, 0, 70)
    );
    assert_eq!(ledger.pending_lots(), 0);
    let entries = ledger.event("t1").unwrap();
    let mature = entries
        .iter()
        .find(|e| e.kind == EntryKind::Mature)
        .unwrap();
    assert_eq!(mature.amount, 70);
    assert_eq!(mature.source_seq, Some(credit.seq));
    // Idempotent sweep.
    assert_eq!(
        ledger
            .mature_pending(200 + policy.trust_freeze_ms + 1000)
            .unwrap()
            .lots,
        0
    );
}

#[test]
fn pending_credit_and_maturity_survive_wal_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.wal");
    let policy = RiskPolicy {
        trust_freeze_ms: 10_000,
        ..RiskPolicy::default()
    };
    let mature_at = {
        let ledger =
            Ledger::open_with_risk(&path, policy.clone(), Arc::new(IdentityGraph::new())).unwrap();
        ledger.link_edge(EDGE, OWNER);
        ledger
            .adjust(&consumer_account(CRED), 1000, "grant", 1)
            .unwrap();
        ledger.reserve_default("t1", CRED, 100).unwrap();
        let ev = event_at("t1", CRED, EDGE, 10 * MIB as u64, 100, 200);
        ledger.finalize(&ev).unwrap().unwrap();
        200 + policy.trust_freeze_ms
    };
    {
        let ledger =
            Ledger::open_with_risk(&path, policy.clone(), Arc::new(IdentityGraph::new())).unwrap();
        let (_, snap) = ledger.account(&provider_account(OWNER)).unwrap();
        assert_eq!((snap.balance, snap.pending, snap.available), (70, 70, 0));
        assert_eq!(ledger.pending_lots(), 1);
        ledger.mature_pending(mature_at).unwrap();
    }
    {
        let ledger = Ledger::open_with_risk(&path, policy, Arc::new(IdentityGraph::new())).unwrap();
        let (_, snap) = ledger.account(&provider_account(OWNER)).unwrap();
        assert_eq!((snap.balance, snap.pending, snap.available), (70, 0, 70));
        assert_eq!(ledger.pending_lots(), 0);
    }
}

#[test]
fn clawback_draws_from_pending_and_reduces_later_maturity() {
    // New credit: 70 pending.
    let ledger = granted_ledger(RiskPolicy::default());
    ledger.reserve_default("t1", CRED, 100).unwrap();
    ledger
        .finalize(&event_at("t1", CRED, EDGE, 10 * MIB as u64, 100, 200))
        .unwrap()
        .unwrap();
    let provider = provider_account(OWNER);
    // Add 30 mature points to have a mixed balance.
    ledger.adjust(&provider, 30, "manual grant", 300).unwrap();
    let (_, snap) = ledger.account(&provider).unwrap();
    assert_eq!((snap.balance, snap.pending, snap.available), (100, 70, 30));

    // Reversal -50 uses 30 mature + 20 pending.
    ledger
        .adjust(&provider, -50, "fraud clawback", 400)
        .unwrap();
    let (_, snap) = ledger.account(&provider).unwrap();
    assert_eq!((snap.balance, snap.pending, snap.available), (50, 50, 0));
    assert_eq!(ledger.pending_lots(), 1);

    // Later maturity only releases the remaining 50, never the clawed-back 20.
    let report = ledger
        .mature_pending(200 + RiskPolicy::default().trust_freeze_ms)
        .unwrap();
    assert_eq!((report.lots, report.points), (1, 50));
    let (_, snap) = ledger.account(&provider).unwrap();
    assert_eq!((snap.balance, snap.pending, snap.available), (50, 0, 50));

    // Cannot claw back more than the balance (incl. pending).
    assert!(matches!(
        ledger.adjust(&provider, -51, "overdraw", 500),
        Err(BillingError::InsufficientPoints)
    ));
}

#[test]
fn identity_graph_same_subject_releases_hold_without_crediting() {
    let graph = Arc::new(IdentityGraph::new());
    graph
        .link("subject-a", "owner", OWNER, "operator", 10)
        .unwrap();
    graph
        .link("subject-a", "credential", CRED, "operator", 10)
        .unwrap();
    let ledger = Ledger::with_store_and_risk(
        Box::new(MemoryLedger::default()),
        no_freeze(),
        Arc::clone(&graph),
    )
    .unwrap();
    ledger.link_edge(EDGE, OWNER);
    ledger
        .adjust(&consumer_account(CRED), 1000, "grant", 1)
        .unwrap();
    ledger.reserve_default("t1", CRED, 100).unwrap();
    assert!(ledger
        .finalize(&event_at("t1", CRED, EDGE, MIB as u64, 100, 200))
        .unwrap()
        .is_none());
    assert_eq!(
        ledger.account(&consumer_account(CRED)).unwrap().1.available,
        1000
    );
    assert!(ledger.account(&provider_account(OWNER)).is_none());
    assert_eq!(ledger.counters().risk_rejected, 1);
    let release = ledger
        .event("t1")
        .unwrap()
        .into_iter()
        .find(|e| e.kind == EntryKind::Release)
        .unwrap();
    assert_eq!(release.reason.as_deref(), Some("risk:same_subject"));

    // Unlinking the credential from the subject allows the next settlement.
    graph.unlink("subject-a", "credential", CRED).unwrap();
    ledger.reserve_default("t2", CRED, 100).unwrap();
    assert!(ledger
        .finalize(&event_at("t2", CRED, EDGE, MIB as u64, 300, 400))
        .unwrap()
        .is_some());
}

#[test]
fn max_tunnel_and_burst_limits_release_without_points() {
    let policy = RiskPolicy {
        trust_freeze_ms: 0,
        max_tunnel_billable_bytes: 12 * MIB as u64,
        burst_bytes_threshold: 15 * MIB as u64,
        ..RiskPolicy::default()
    };
    let ledger = granted_ledger(policy);
    // Over the hard tunnel cap.
    ledger.reserve_default("t-big", CRED, 100).unwrap();
    assert!(ledger
        .finalize(&event_at("t-big", CRED, EDGE, 20 * MIB as u64, 100, 200))
        .unwrap()
        .is_none());
    assert!(ledger.account(&provider_account(OWNER)).is_none());
    assert_eq!(
        ledger.account(&consumer_account(CRED)).unwrap().1.available,
        1000
    );

    // Under the hard cap but at/above the burst threshold with another policy.
    let ledger = granted_ledger(RiskPolicy {
        trust_freeze_ms: 0,
        burst_bytes_threshold: 15 * MIB as u64,
        ..RiskPolicy::default()
    });
    ledger.reserve_default("t-burst", CRED, 100).unwrap();
    assert!(ledger
        .finalize(&event_at("t-burst", CRED, EDGE, 15 * MIB as u64, 100, 200))
        .unwrap()
        .is_none());
    let release = ledger
        .event("t-burst")
        .unwrap()
        .into_iter()
        .find(|e| e.kind == EntryKind::Release)
        .unwrap();
    assert_eq!(release.reason.as_deref(), Some("risk:burst"));
    assert!(ledger.account(&provider_account(OWNER)).is_none());
    assert_eq!(ledger.counters().risk_rejected, 1);
}

#[test]
fn per_edge_daily_credit_cap_clamps_credit_and_preserves_conservation() {
    let ledger = granted_ledger(RiskPolicy {
        trust_freeze_ms: 0,
        per_edge_daily_credit_cap: 50,
        ..RiskPolicy::default()
    });
    ledger.reserve_default("t1", CRED, 100).unwrap();
    let first = ledger
        .finalize(&event_at("t1", CRED, EDGE, 10 * MIB as u64, 100, 200))
        .unwrap()
        .unwrap();
    assert_eq!((first.debit, first.credit, first.fee), (100, 50, 50));
    assert_eq!(first.debit, first.credit + first.fee);

    // Cap reached for the UTC day: further credit is zero, excess becomes fee.
    ledger.reserve_default("t2", CRED, 100).unwrap();
    let second = ledger
        .finalize(&event_at("t2", CRED, EDGE, 10 * MIB as u64, 300, 400))
        .unwrap()
        .unwrap();
    assert_eq!((second.debit, second.credit, second.fee), (100, 0, 100));
    assert_eq!(
        ledger.account(&provider_account(OWNER)).unwrap().1.balance,
        50
    );
    assert_eq!(ledger.account(&platform_account()).unwrap().1.balance, 150);

    // Next UTC day gets a fresh allowance.
    let next = DAY_MS + 1_000;
    ledger.reserve("t3", CRED, 100, next).unwrap();
    let third = ledger
        .finalize(&event_at(
            "t3",
            CRED,
            EDGE,
            10 * MIB as u64,
            next,
            next + 100,
        ))
        .unwrap()
        .unwrap();
    assert_eq!((third.debit, third.credit, third.fee), (100, 50, 50));
    assert_eq!(
        ledger.account(&provider_account(OWNER)).unwrap().1.balance,
        100
    );
}

fn platform_account() -> String {
    meow_billing::PLATFORM_ACCOUNT.to_owned()
}

#[test]
fn per_account_daily_reserve_cap_and_concurrent_tunnel_limit() {
    // Concurrent tunnel limit (2 open reservations).
    let ledger = granted_ledger(RiskPolicy {
        trust_freeze_ms: 0,
        per_account_daily_reserve_cap: 10_000,
        max_concurrent_tunnels: 2,
        ..RiskPolicy::default()
    });
    ledger.reserve("t1", CRED, 100, 100).unwrap();
    ledger.reserve("t2", CRED, 100, 101).unwrap();
    assert!(matches!(
        ledger.reserve("t3", CRED, 100, 102),
        Err(BillingError::RiskRejected(reason)) if reason == "max_concurrent_tunnels"
    ));
    ledger.release("t1", 103).unwrap();
    ledger.reserve("t3", CRED, 100, 104).unwrap();
    assert_eq!(ledger.counters().risk_rejected, 1);

    // Daily cumulative reserve cap.
    let ledger = granted_ledger(RiskPolicy {
        trust_freeze_ms: 0,
        per_account_daily_reserve_cap: 250,
        ..RiskPolicy::default()
    });
    ledger.reserve("t1", CRED, 100, 100).unwrap();
    ledger.reserve("t2", CRED, 100, 101).unwrap();
    ledger.release("t1", 102).unwrap();
    // Released holds do not refund the daily cumulative reserve counter.
    assert!(matches!(
        ledger.reserve("t3", CRED, 160, 104),
        Err(BillingError::RiskRejected(reason)) if reason == "daily_reserve_cap"
    ));
    assert_eq!(ledger.counters().risk_rejected, 1);
    // Next UTC day has a fresh daily allowance.
    ledger.reserve("t3", CRED, 160, DAY_MS + 10).unwrap();
}

#[test]
fn high_frequency_and_circular_flow_are_blocked() {
    // High frequency on the same consumer→provider pair.
    let ledger = granted_ledger(RiskPolicy {
        trust_freeze_ms: 0,
        velocity_window_ms: 1_000,
        max_settlements_per_window: 2,
        ..RiskPolicy::default()
    });
    for (trace, ts) in [("t1", 100), ("t2", 200)] {
        ledger.reserve(trace, CRED, 100, ts).unwrap();
        assert!(ledger
            .finalize(&event_at(trace, CRED, EDGE, MIB as u64, ts, ts + 1))
            .unwrap()
            .is_some());
    }
    ledger.reserve("t3", CRED, 100, 300).unwrap();
    assert!(ledger
        .finalize(&event_at("t3", CRED, EDGE, MIB as u64, 300, 301))
        .unwrap()
        .is_none());
    let release = ledger
        .event("t3")
        .unwrap()
        .into_iter()
        .find(|e| e.kind == EntryKind::Release)
        .unwrap();
    assert_eq!(release.reason.as_deref(), Some("risk:high_frequency"));
    assert_eq!(
        ledger.account(&provider_account(OWNER)).unwrap().1.balance,
        14
    );
    // After the window passes the pair can settle again.
    ledger.reserve("t4", CRED, 100, 5_000).unwrap();
    assert!(ledger
        .finalize(&event_at("t4", CRED, EDGE, MIB as u64, 5_000, 5_001))
        .unwrap()
        .is_some());

    // Reciprocal (A→B and B→A) flows between two identity subjects.
    let graph = Arc::new(IdentityGraph::new());
    for (subject, cred, owner) in [
        ("subject-a", CRED, OWNER),
        ("subject-b", OTHER_CRED, OWNER_B),
    ] {
        graph.link(subject, "credential", cred, "op", 1).unwrap();
        graph.link(subject, "owner", owner, "op", 1).unwrap();
    }
    let ledger = Ledger::with_store_and_risk(
        Box::new(MemoryLedger::default()),
        RiskPolicy {
            trust_freeze_ms: 0,
            circular_window_ms: 500,
            ..RiskPolicy::default()
        },
        graph,
    )
    .unwrap();
    ledger.link_edge(EDGE, OWNER);
    ledger.link_edge(EDGE_B, OWNER_B);
    ledger
        .adjust(&consumer_account(CRED), 1000, "grant", 1)
        .unwrap();
    ledger
        .adjust(&consumer_account(OTHER_CRED), 1000, "grant", 1)
        .unwrap();

    // A consumes B's edge (A→B).
    ledger.reserve("ab", CRED, 100, 1_000).unwrap();
    assert!(ledger
        .finalize(&event_at("ab", CRED, EDGE_B, MIB as u64, 1_000, 1_001))
        .unwrap()
        .is_some());
    // B consumes A's edge (B→A) inside the window is blocked.
    ledger.reserve("ba", OTHER_CRED, 100, 1_100).unwrap();
    assert!(ledger
        .finalize(&event_at("ba", OTHER_CRED, EDGE, MIB as u64, 1_100, 1_101))
        .unwrap()
        .is_none());
    let release = ledger
        .event("ba")
        .unwrap()
        .into_iter()
        .find(|e| e.kind == EntryKind::Release)
        .unwrap();
    assert_eq!(release.reason.as_deref(), Some("risk:circular_flow"));
    assert!(ledger.account(&provider_account(OWNER)).is_none());
    assert_eq!(
        ledger
            .account(&consumer_account(OTHER_CRED))
            .unwrap()
            .1
            .available,
        1000
    );
    // After the circular window, the same direction is allowed.
    ledger.reserve("ba2", OTHER_CRED, 100, 2_000).unwrap();
    assert!(ledger
        .finalize(&event_at("ba2", OTHER_CRED, EDGE, MIB as u64, 2_000, 2_001))
        .unwrap()
        .is_some());
}

#[test]
fn legacy_wal_entries_without_state_replay_as_mature() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy.wal");
    // P1-format entries: no `state`, `mature_ts_ms` or `source_seq` fields.
    let entries = serde_json::json!([
        {
            "seq": 0,
            "event_id": "rev:0",
            "account_id": consumer_account(CRED),
            "kind": "reversal",
            "amount": 500,
            "ts_ms": 1,
            "trace_id": "rev:0",
            "credential_hash": "",
            "edge_id": "",
            "rate_id": "p1-flat",
            "billable_bytes": 0,
            "reason": "legacy grant"
        },
        {
            "seq": 1,
            "event_id": "t-old",
            "account_id": provider_account(OWNER),
            "kind": "credit",
            "amount": 70,
            "ts_ms": 200,
            "trace_id": "t-old",
            "credential_hash": CRED,
            "edge_id": EDGE,
            "rate_id": "p1-flat",
            "billable_bytes": MIB as u64,
            "reason": null
        }
    ]);
    let body = serde_json::to_vec(&entries).unwrap();
    let mut frame = Vec::new();
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&crc32fast::hash(&body).to_be_bytes());
    frame.extend_from_slice(&body);
    std::fs::File::create(&path)
        .unwrap()
        .write_all(&frame)
        .unwrap();

    let ledger = Ledger::open(&path).unwrap();
    let (_, consumer) = ledger.account(&consumer_account(CRED)).unwrap();
    assert_eq!(
        (consumer.balance, consumer.pending, consumer.available),
        (500, 0, 500)
    );
    let (_, provider) = ledger.account(&provider_account(OWNER)).unwrap();
    assert_eq!(
        (provider.balance, provider.pending, provider.available),
        (70, 0, 70)
    );
    assert_eq!(ledger.pending_lots(), 0);
    let credit = ledger
        .event("t-old")
        .unwrap()
        .into_iter()
        .find(|e| e.kind == EntryKind::Credit)
        .unwrap();
    assert_eq!(credit.state, EntryState::Mature);
    assert_eq!(credit.mature_ts_ms, None);
    // P2-4 fields default to the p1-flat rate at 1.0x on legacy entries.
    assert_eq!(credit.rate_version, 1);
    assert_eq!(credit.consumer_coeff_bps, meow_billing::BPS_SCALE);
    assert_eq!(credit.provider_coeff_bps, meow_billing::BPS_SCALE);
    assert_eq!(credit.rated_bytes, None);
}
