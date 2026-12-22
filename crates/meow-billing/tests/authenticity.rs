//! P2-5 ledger acceptance: ineligible edges never mint provider credit and
//! settlement stays conservative (hold released, consumer not charged).

use meow_billing::{
    consumer_account, provider_account, BillingEvent, EntryKind, Ledger, MemoryLedger, RiskPolicy,
    MIB,
};

const CRED: &str = "cred_12345678";
const EDGE: &str = "abababababababababababababababababababababababababababababababab";
const OWNER: &str = "owner-a";

fn event_at(trace: &str, start_ts_ms: u64, end_ts_ms: u64) -> BillingEvent {
    BillingEvent {
        trace_id: trace.into(),
        start_ts_ms,
        end_ts_ms,
        credential_hash: CRED.into(),
        edge_id: EDGE.into(),
        outcome: meow_common::BILLABLE_OUTCOME.into(),
        bytes_out: MIB as u64,
        bytes_in: MIB as u64,
        billable_bytes: 2 * MIB as u64,
    }
}

fn ledger() -> Ledger {
    let policy = RiskPolicy {
        trust_freeze_ms: 0,
        ..RiskPolicy::default()
    };
    let ledger = Ledger::with_store_and_risk(
        Box::new(MemoryLedger::default()),
        policy,
        std::sync::Arc::new(meow_billing::IdentityGraph::new()),
    )
    .unwrap();
    ledger.link_edge(EDGE, OWNER);
    ledger
        .adjust(&consumer_account(CRED), 1000, "initial grant", 1)
        .unwrap();
    ledger
}

#[test]
fn ineligible_edges_are_released_without_credit_and_restore_on_review() {
    let ledger = ledger();
    // Ineligible from 0 until 1000 ms.
    ledger.set_edge_ineligible_spans(EDGE, vec![(0, Some(1000))]);
    assert!(!ledger.edge_eligible_at(EDGE, 500));
    assert!(ledger.edge_eligible_at(EDGE, 1000));

    ledger.reserve_default("t-rejected", CRED, 160).unwrap();
    let rejected = ledger.finalize(&event_at("t-rejected", 500, 600)).unwrap();
    assert!(rejected.is_none(), "ineligible edge must not settle");

    let entries = ledger.event("t-rejected").unwrap();
    assert!(entries
        .iter()
        .all(|e| matches!(e.kind, EntryKind::Reservation | EntryKind::Release)));
    let release = entries
        .iter()
        .find(|e| e.kind == EntryKind::Release)
        .expect("released hold");
    assert_eq!(release.reason.as_deref(), Some("compliance:ineligible"));
    assert!(!entries
        .iter()
        .any(|e| matches!(e.kind, EntryKind::Credit | EntryKind::Capture)));
    assert_eq!(ledger.counters().compliance_rejected, 1);
    assert_eq!(ledger.counters().settled_events, 0);
    let (_, consumer) = ledger.account(&consumer_account(CRED)).unwrap();
    assert_eq!(consumer.balance, 1000);
    assert_eq!(consumer.hold, 0);
    assert!(ledger.account(&provider_account(OWNER)).is_none());

    // A later tunnel that starts after the ineligible interval settles normally.
    ledger.reserve_default("t-ok", CRED, 100).unwrap();
    let ok = ledger
        .finalize(&event_at("t-ok", 1200, 1300))
        .unwrap()
        .expect("eligible settlement");
    assert_eq!((ok.debit, ok.credit, ok.fee), (20, 14, 6));
    let (_, consumer) = ledger.account(&consumer_account(CRED)).unwrap();
    assert_eq!(consumer.balance, 980);
    let (_, provider) = ledger.account(&provider_account(OWNER)).unwrap();
    assert_eq!(provider.balance, 14);
    assert_eq!(ledger.counters().settled_events, 1);
    assert_eq!(ledger.counters().compliance_rejected, 1);

    // Clearing the spans (manual restore persisted by the controller) allows
    // subsequent tunnels to settle again.
    ledger.set_edge_ineligible_spans(EDGE, Vec::new());
    ledger.reserve_default("t-restored", CRED, 100).unwrap();
    let restored = ledger
        .finalize(&event_at("t-restored", 1400, 1500))
        .unwrap()
        .expect("restored settlement");
    assert_eq!((restored.debit, restored.credit, restored.fee), (20, 14, 6));
    let (_, consumer) = ledger.account(&consumer_account(CRED)).unwrap();
    assert_eq!(consumer.balance, 960);
    let (_, provider) = ledger.account(&provider_account(OWNER)).unwrap();
    assert_eq!(provider.balance, 28);
}
