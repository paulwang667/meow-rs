//! Double-entry points ledger state machine (spec §6).
//!
//! The ledger owns its append-only store, replays it on open, and derives all
//! balances from entries. Operations are serialized under one mutex for
//! validation and in-memory state, but WAL durability is handled by a single
//! writer thread that groups concurrent commits into one `append` (one frame
//! chunk and one fsync) and only acknowledges callers after the write exists.
//! A failed WAL write poisons the ledger (fail-stop): every later mutating
//! operation returns `Storage` until the process restarts and replays the WAL.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::Arc;
use std::thread::JoinHandle;

use parking_lot::Mutex;

use crate::model::{
    Account, AccountSnapshot, AccountStatus, BillingError, BillingEvent, EntryKind, EntryState,
    LedgerEntry, OwnerType, ReconcileDiff, Reservation, Settlement, TransferPolicy,
    TransferReceipt,
};
use crate::pricing::{default_reserve_points, is_billable, RATE_ID, RESERVATION_TTL_MS};
use crate::rates::{PriceQuote, RateTable, BPS_SCALE};
use crate::report::{build_daily_report, DailyReport};
use crate::risk::{utc_day, IdentityGraph, RiskPolicy};
use crate::wal::{LedgerStore, WalLedger};

pub const PLATFORM_ACCOUNT: &str = "platform";

pub fn consumer_account(credential_hash: &str) -> String {
    format!("consumer:{credential_hash}")
}

pub fn provider_account(owner_id: &str) -> String {
    format!("provider:{owner_id}")
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LedgerCounters {
    pub seq: u64,
    pub entries: u64,
    pub settled_events: u64,
    pub open_reservations: u64,
    pub total_debits: i64,
    pub total_credits: i64,
    pub total_fees: i64,
    /// Risk-rejected reserve/settlement attempts (P2-3).
    pub risk_rejected: u64,
    /// Settlements released without points because the edge was ineligible
    /// under the authenticity/compliance policy (P2-5).
    pub compliance_rejected: u64,
    /// Pending provider credit lots released by `mature_pending` (P2-6).
    pub matured_lots: u64,
    /// Provider points released from the trust freeze into spendable balance.
    pub matured_points: i64,
}

/// Point-in-time counters for the gateway ingest HTTP surface (P2-6).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IngestMetrics {
    pub requests: u64,
    pub failures: u64,
    pub auth_failures: u64,
}

/// One half-open ownership span `[from_ts_ms, until_ts_ms)` for an edge.
/// Attribution is resolved from these spans at settlement time (P2-2), so an
/// owner change never rewrites an already settled event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeOwnerSpan {
    pub owner_id: String,
    pub from_ts_ms: u64,
    pub until_ts_ms: Option<u64>,
}

/// One half-open interval `[from_ts_ms, until_ts_ms)` in which an edge was
/// ineligible for provider credit (P2-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeIneligibleSpan {
    pub from_ts_ms: u64,
    pub until_ts_ms: Option<u64>,
}

/// Outcome of a maturity sweep (`pending -> mature`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MatureReport {
    pub lots: usize,
    pub points: i64,
}

#[derive(Debug, Clone)]
struct PendingLot {
    account_id: String,
    event_id: String,
    credential_hash: String,
    edge_id: String,
    billable_bytes: u64,
    amount: i64,
    mature_ts_ms: u64,
    rate_id: String,
    rate_version: u32,
    rated_bytes: Option<u64>,
    consumer_coeff_bps: u32,
    provider_coeff_bps: u32,
}

struct State {
    seq: u64,
    accounts: HashMap<String, Account>,
    snapshots: HashMap<String, AccountSnapshot>,
    entries: Vec<LedgerEntry>,
    /// `event_id -> billable_bytes` for billable settled events.
    settled: HashMap<String, u64>,
    reservations: HashMap<String, Reservation>,
    /// `consumer_account -> uncaptured open reservations` for the O(1)
    /// `max_concurrent_tunnels` check. Maintained by `apply_entry` on every
    /// reservation transition and rebuilt during WAL replay.
    open_by_account: HashMap<String, usize>,
    /// Edge ownership spans ordered by `from_ts_ms` (P2-2 event-time
    /// attribution). In-memory only: the controller replays the authoritative
    /// registry history into the ledger on startup.
    edge_history: HashMap<String, Vec<EdgeOwnerSpan>>,
    /// Ineligible intervals per edge derived from the persisted authenticity
    /// history (P2-5). Empty means the edge was never ineligible.
    edge_ineligible: HashMap<String, Vec<EdgeIneligibleSpan>>,
    /// Immature provider credits keyed by their credit entry `seq` (P2-3).
    pending_lots: BTreeMap<u64, PendingLot>,
    /// `(utc_day, edge_id) -> provider points credited`.
    daily_edge_credit: HashMap<(u64, String), i64>,
    /// `(utc_day, consumer_account) -> cumulative reservation holds`.
    daily_account_reserve: HashMap<(u64, String), i64>,
    /// `(utc_day, provider_account) -> cumulative transfer debits` (P0-2).
    daily_transfer: HashMap<(u64, String), i64>,
    /// `event_id -> transfer receipt` for idempotent internal transfers (P0-2).
    transfers: HashMap<String, TransferReceipt>,
    /// `(consumer_entity, provider_entity) -> settlement timestamps` for
    /// high-frequency and circular-flow detection.
    settled_flows: HashMap<(String, String), Vec<u64>>,
    risk_rejected: u64,
    compliance_rejected: u64,
    matured_lots: u64,
    matured_points: i64,
    policy: RiskPolicy,
    graph: Arc<IdentityGraph>,
    rates: Arc<RateTable>,
    counters: LedgerCounters,
}

/// Oneshot acknowledgment returned by the WAL writer for one commit.
type CommitWaiter = Receiver<Result<(), BillingError>>;

struct CommitRequest {
    entries: Vec<LedgerEntry>,
    reply: SyncSender<Result<(), BillingError>>,
}

/// Thread-safe in-platform points ledger. Construct with [`Ledger::open`] for
/// durable WAL storage or [`Ledger::with_store`] for an injected store.
pub struct Ledger {
    state: Mutex<State>,
    commit_tx: Mutex<Option<mpsc::Sender<CommitRequest>>>,
    writer: Mutex<Option<JoinHandle<()>>>,
    write_fault: Arc<AtomicBool>,
    ingest_requests: AtomicU64,
    ingest_failures: AtomicU64,
    ingest_auth_failures: AtomicU64,
}

impl Drop for Ledger {
    fn drop(&mut self) {
        drop(self.commit_tx.get_mut().take());
        if let Some(handle) = self.writer.get_mut().take() {
            let _ = handle.join();
        }
    }
}

impl Ledger {
    pub fn open(path: &Path) -> Result<Self, BillingError> {
        Self::open_with_risk(path, RiskPolicy::default(), Arc::new(IdentityGraph::new()))
    }

    /// Open a WAL ledger with an explicit risk policy and identity graph
    /// (P2-3 controller wiring).
    pub fn open_with_risk(
        path: &Path,
        policy: RiskPolicy,
        graph: Arc<IdentityGraph>,
    ) -> Result<Self, BillingError> {
        Self::open_with_risk_and_rates(path, policy, graph, Arc::new(RateTable::new()))
    }

    /// Open a WAL ledger with an explicit risk policy, identity graph and
    /// versioned rate table (P2-4 controller wiring).
    pub fn open_with_risk_and_rates(
        path: &Path,
        policy: RiskPolicy,
        graph: Arc<IdentityGraph>,
        rates: Arc<RateTable>,
    ) -> Result<Self, BillingError> {
        let store = WalLedger::open(path)?;
        Self::with_store_and_risk_and_rates(Box::new(store), policy, graph, rates)
    }

    pub fn with_store(store: Box<dyn LedgerStore>) -> Result<Self, BillingError> {
        Self::with_store_and_risk_and_rates(
            store,
            RiskPolicy::default(),
            Arc::new(IdentityGraph::new()),
            Arc::new(RateTable::new()),
        )
    }

    pub fn with_store_and_risk(
        store: Box<dyn LedgerStore>,
        policy: RiskPolicy,
        graph: Arc<IdentityGraph>,
    ) -> Result<Self, BillingError> {
        Self::with_store_and_risk_and_rates(store, policy, graph, Arc::new(RateTable::new()))
    }

    pub fn with_store_and_risk_and_rates(
        mut store: Box<dyn LedgerStore>,
        policy: RiskPolicy,
        graph: Arc<IdentityGraph>,
        rates: Arc<RateTable>,
    ) -> Result<Self, BillingError> {
        policy.validate().map_err(BillingError::Invariant)?;
        let entries = store.replay()?;
        let mut state = State {
            seq: 0,
            accounts: HashMap::new(),
            snapshots: HashMap::new(),
            entries: Vec::with_capacity(entries.len()),
            settled: HashMap::new(),
            reservations: HashMap::new(),
            open_by_account: HashMap::new(),
            edge_history: HashMap::new(),
            edge_ineligible: HashMap::new(),
            pending_lots: BTreeMap::new(),
            daily_edge_credit: HashMap::new(),
            daily_account_reserve: HashMap::new(),
            daily_transfer: HashMap::new(),
            transfers: HashMap::new(),
            settled_flows: HashMap::new(),
            risk_rejected: 0,
            compliance_rejected: 0,
            matured_lots: 0,
            matured_points: 0,
            policy,
            graph,
            rates,
            counters: LedgerCounters::default(),
        };
        for entry in &entries {
            apply_entry(&mut state, entry);
        }
        rebuild_transfers(&mut state);
        state.seq = entries.iter().map(|e| e.seq).max().unwrap_or(0) + 1;
        state.counters.seq = state.seq;
        state.counters.entries = entries.len() as u64;
        state.counters.open_reservations = state.reservations.len() as u64;
        state.counters.settled_events = state.settled.len() as u64;
        state.counters.risk_rejected = state.risk_rejected;
        state.counters.compliance_rejected = state.compliance_rejected;
        state.counters.matured_lots = state.matured_lots;
        state.counters.matured_points = state.matured_points;
        ensure_account(&mut state, PLATFORM_ACCOUNT, OwnerType::Platform, 0);
        let (commit_tx, commit_rx) = mpsc::channel();
        let write_fault = Arc::new(AtomicBool::new(false));
        let writer_fault = Arc::clone(&write_fault);
        let writer = std::thread::Builder::new()
            .name("meow-ledger-wal".into())
            .spawn(move || run_writer(store, commit_rx, writer_fault))
            .map_err(|e| BillingError::Storage(format!("failed to spawn WAL writer: {e}")))?;
        Ok(Self {
            state: Mutex::new(state),
            commit_tx: Mutex::new(Some(commit_tx)),
            writer: Mutex::new(Some(writer)),
            write_fault,
            ingest_requests: AtomicU64::new(0),
            ingest_failures: AtomicU64::new(0),
            ingest_auth_failures: AtomicU64::new(0),
        })
    }

    fn ensure_writable(&self) -> Result<(), BillingError> {
        if self.write_fault.load(Ordering::Acquire) {
            return Err(BillingError::Storage("ledger write failed".into()));
        }
        Ok(())
    }

    /// Enqueue one batch of entries for durability. Must be called while the
    /// state lock is held so FIFO enqueue order matches `seq` order.
    fn submit(&self, entries: &[LedgerEntry]) -> Result<CommitWaiter, BillingError> {
        self.ensure_writable()?;
        let (reply, waiter) = mpsc::sync_channel(1);
        let guard = self.commit_tx.lock();
        let Some(tx) = guard.as_ref() else {
            return Err(BillingError::Storage("ledger writer stopped".into()));
        };
        tx.send(CommitRequest {
            entries: entries.to_vec(),
            reply,
        })
        .map_err(|_| BillingError::Storage("ledger writer stopped".into()))?;
        Ok(waiter)
    }

    /// Block until the writer has durably appended the submitted batch.
    fn await_commit(waiter: &CommitWaiter) -> Result<(), BillingError> {
        waiter.recv().unwrap_or_else(|_| {
            Err(BillingError::Storage(
                "ledger writer stopped before commit".into(),
            ))
        })
    }

    pub fn risk_policy(&self) -> RiskPolicy {
        self.state.lock().policy.clone()
    }

    pub fn identity_graph(&self) -> Arc<IdentityGraph> {
        Arc::clone(&self.state.lock().graph)
    }

    pub fn rate_table(&self) -> Arc<RateTable> {
        Arc::clone(&self.state.lock().rates)
    }

    /// Bind an edge EndpointId to an owner id as a legacy static mapping
    /// effective from timestamp 0 (P1 config / tests). Runtime ownership
    /// changes should use [`Ledger::bind_edge_at`] and
    /// [`Ledger::revoke_edge_at`].
    pub fn link_edge(&self, edge_id: &str, owner_id: &str) {
        let mut state = self.state.lock();
        state.edge_history.insert(
            edge_id.to_owned(),
            vec![EdgeOwnerSpan {
                owner_id: owner_id.to_owned(),
                from_ts_ms: 0,
                until_ts_ms: None,
            }],
        );
    }

    /// Bind or reassign an edge owner effective at `ts_ms` (P2-2). Any open
    /// span is closed at `ts_ms`; an already-active identical owner is a
    /// no-op. Attribution is half-open `[from, until)`.
    pub fn bind_edge_at(&self, edge_id: &str, owner_id: &str, ts_ms: u64) {
        let mut state = self.state.lock();
        let spans = state.edge_history.entry(edge_id.to_owned()).or_default();
        let mut effective_from = ts_ms;
        if let Some(last) = spans.last_mut() {
            effective_from = effective_from.max(last.from_ts_ms);
            if last.until_ts_ms.is_none() {
                if last.owner_id == owner_id {
                    return;
                }
                last.until_ts_ms = Some(effective_from);
            }
        }
        spans.push(EdgeOwnerSpan {
            owner_id: owner_id.to_owned(),
            from_ts_ms: effective_from,
            until_ts_ms: None,
        });
    }

    /// Revoke ownership for an edge effective at `ts_ms`. A second revoke or
    /// an unknown edge is a no-op.
    pub fn revoke_edge_at(&self, edge_id: &str, ts_ms: u64) {
        let mut state = self.state.lock();
        if let Some(last) = state
            .edge_history
            .get_mut(edge_id)
            .and_then(|spans| spans.last_mut())
        {
            if last.until_ts_ms.is_none() {
                last.until_ts_ms = Some(ts_ms.max(last.from_ts_ms));
            }
        }
    }

    /// Owner attributed to `edge_id` at `ts_ms`, if any span covers it.
    pub fn edge_owner_at(&self, edge_id: &str, ts_ms: u64) -> Option<String> {
        let state = self.state.lock();
        owner_at(&state, edge_id, ts_ms)
    }

    /// Replace the ineligible intervals for `edge_id` from the authoritative
    /// authenticity store (P2-5). Spans are half-open `[from, until)`; an
    /// open-ended span uses `None`. In-memory only: the controller replays the
    /// persisted store on startup and after every compliance mutation.
    pub fn set_edge_ineligible_spans(&self, edge_id: &str, spans: Vec<(u64, Option<u64>)>) {
        let mut state = self.state.lock();
        let spans: Vec<EdgeIneligibleSpan> = spans
            .into_iter()
            .filter(|(from, until)| until.is_none_or(|u| u > *from))
            .map(|(from_ts_ms, until_ts_ms)| EdgeIneligibleSpan {
                from_ts_ms,
                until_ts_ms,
            })
            .collect();
        if spans.is_empty() {
            state.edge_ineligible.remove(edge_id);
        } else {
            state.edge_ineligible.insert(edge_id.to_owned(), spans);
        }
    }

    /// Whether `edge_id` was eligible for provider credit at `ts_ms`.
    pub fn edge_eligible_at(&self, edge_id: &str, ts_ms: u64) -> bool {
        let state = self.state.lock();
        edge_eligible_in(&state, edge_id, ts_ms)
    }

    pub fn set_account_status(&self, account_id: &str, status: AccountStatus) {
        let mut state = self.state.lock();
        ensure_account(&mut state, account_id, owner_type_of(account_id), 0);
        if let Some(account) = state.accounts.get_mut(account_id) {
            account.status = status;
        }
    }

    /// Freeze points before a dial (I6). Idempotent for the same `event_id`
    /// and `hold_amount`; conflicting reuse is rejected. P2-3 enforces the
    /// daily reserve cap and concurrent-tunnel limit before writing.
    pub fn reserve(
        &self,
        event_id: &str,
        credential_hash: &str,
        hold_amount: i64,
        ts_ms: u64,
    ) -> Result<(), BillingError> {
        let mut state = self.state.lock();
        self.ensure_writable()?;
        if state.settled.contains_key(event_id) {
            return Err(BillingError::Duplicate(event_id.into()));
        }
        if let Some(existing) = state.reservations.get(event_id) {
            return if existing.hold_amount == hold_amount {
                Ok(())
            } else {
                Err(BillingError::ReservationConflict(event_id.into()))
            };
        }
        if hold_amount <= 0 {
            return Err(BillingError::InvalidAmount("hold must be positive".into()));
        }
        let account_id = consumer_account(credential_hash);
        ensure_account(&mut state, &account_id, OwnerType::Consumer, ts_ms);
        if state.accounts[&account_id].status == AccountStatus::Suspended {
            return Err(BillingError::Suspended(account_id));
        }
        let day = utc_day(ts_ms);
        let reserved = state
            .daily_account_reserve
            .get(&(day, account_id.clone()))
            .copied()
            .unwrap_or(0);
        if reserved.saturating_add(hold_amount) > state.policy.per_account_daily_reserve_cap {
            state.risk_rejected = state.risk_rejected.saturating_add(1);
            tracing::warn!(
                credential_hash,
                reserved,
                hold_amount,
                limit = state.policy.per_account_daily_reserve_cap,
                "billing risk: daily reserve cap rejected reservation"
            );
            return Err(BillingError::RiskRejected("daily_reserve_cap".into()));
        }
        let active = state.open_by_account.get(&account_id).copied().unwrap_or(0);
        if active >= state.policy.max_concurrent_tunnels {
            state.risk_rejected = state.risk_rejected.saturating_add(1);
            tracing::warn!(
                credential_hash,
                active,
                limit = state.policy.max_concurrent_tunnels,
                "billing risk: concurrent tunnel limit rejected reservation"
            );
            return Err(BillingError::RiskRejected("max_concurrent_tunnels".into()));
        }
        let snap = state.snapshots[&account_id];
        if snap.available < hold_amount {
            return Err(BillingError::InsufficientPoints);
        }
        let start_seq = state.seq;
        let entry = make_entry(
            &mut state,
            event_id,
            &account_id,
            EntryKind::Reservation,
            -hold_amount,
            ts_ms,
            credential_hash,
            "",
            0,
            None,
        );
        let waiter = match self.submit(std::slice::from_ref(&entry)) {
            Ok(waiter) => waiter,
            Err(e) => {
                state.seq = start_seq;
                return Err(e);
            }
        };
        apply_entry(&mut state, &entry);
        drop(state);
        Self::await_commit(&waiter)?;
        Ok(())
    }

    /// Reserve the default pre-dial authorization for a credential.
    pub fn reserve_default(
        &self,
        event_id: &str,
        credential_hash: &str,
        ts_ms: u64,
    ) -> Result<(), BillingError> {
        self.reserve(event_id, credential_hash, default_reserve_points(), ts_ms)
    }

    /// Atomically settle one tunnel into a debit, provider credit and platform
    /// spread. Returns `Ok(None)` for a duplicate event (I2) or when a risk
    /// guard releases the hold without settlement (P2-3).
    pub fn finalize(&self, event: &BillingEvent) -> Result<Option<Settlement>, BillingError> {
        let (waiter, settlement) = {
            let mut state = self.state.lock();
            self.finalize_locked(&mut state, event)?
        };
        if let Some(waiter) = waiter {
            Self::await_commit(&waiter)?;
        }
        Ok(settlement)
    }

    fn finalize_locked(
        &self,
        state: &mut State,
        event: &BillingEvent,
    ) -> Result<(Option<CommitWaiter>, Option<Settlement>), BillingError> {
        self.ensure_writable()?;
        let actual_bytes = event.bytes_out.saturating_add(event.bytes_in);
        if event.billable_bytes != actual_bytes {
            return Err(BillingError::Invariant(
                "billable_bytes disagrees with bytes_out + bytes_in".into(),
            ));
        }
        if state.settled.contains_key(event.trace_id.as_str()) {
            return Ok((None, None));
        }
        let reservation = state
            .reservations
            .get(&event.trace_id)
            .cloned()
            .ok_or_else(|| BillingError::MissingReservation(event.trace_id.clone()))?;
        if reservation.captured {
            return Err(BillingError::Duplicate(event.trace_id.clone()));
        }
        if reservation.consumer_account != consumer_account(&event.credential_hash) {
            return Err(BillingError::Invariant(
                "event credential_hash disagrees with reservation".into(),
            ));
        }
        // P2-2: attribute the provider by ownership at the moment the tunnel
        // started, not at settlement time. A later owner change or revocation
        // therefore never re-attributes an in-flight or already settled event.
        let owner = owner_at(state, &event.edge_id, event.start_ts_ms);
        let provider = owner.as_deref().map(provider_account);
        // P1/P2-3 guard: unattributed, unauthorized (no span at start),
        // same-subject (identity graph or `credential == owner`), or
        // non-billable outcome releases the hold without minting points.
        let same_subject = owner.as_deref().is_some_and(|owner_id| {
            state
                .graph
                .same_subject(&event.credential_hash, owner_id, &event.edge_id)
        });
        let edge_eligible = edge_eligible_in(state, &event.edge_id, event.start_ts_ms);
        let eligible = is_billable(event) && owner.is_some() && !same_subject && edge_eligible;
        if !eligible {
            let reason = if owner.is_some() && is_billable(event) {
                if same_subject {
                    Some("risk:same_subject".to_owned())
                } else if !edge_eligible {
                    Some("compliance:ineligible".to_owned())
                } else {
                    None
                }
            } else {
                None
            };
            let waiter = self.release_for_risk(
                state,
                event,
                &reservation.consumer_account,
                reservation.hold_amount,
                reason,
            )?;
            return Ok((Some(waiter), None));
        }
        let owner = owner.expect("eligible implies a bound provider");
        let provider = provider.expect("eligible implies a bound provider");
        if let Some(reason) = risk_release_reason(state, event, &owner) {
            let waiter = self.release_for_risk(
                state,
                event,
                &reservation.consumer_account,
                reservation.hold_amount,
                Some(reason.to_owned()),
            )?;
            return Ok((Some(waiter), None));
        }
        let quote = state.rates.quote(event);
        let debit = quote.debit;
        let raw_credit = quote.credit;
        // P2-3 per-edge daily credit cap: excess goes to the platform fee so
        // `debit = credit + fee` and no extra spendable provider points exist.
        let day = utc_day(event.end_ts_ms);
        let used = state
            .daily_edge_credit
            .get(&(day, event.edge_id.clone()))
            .copied()
            .unwrap_or(0);
        let remaining = state
            .policy
            .per_edge_daily_credit_cap
            .saturating_sub(used)
            .max(0);
        let credit = raw_credit.min(remaining);
        let fee = debit.saturating_sub(credit);
        let hold = reservation.hold_amount;
        let top_up = debit.saturating_sub(hold).max(0);
        if top_up > 0 {
            let snap = state.snapshots[&reservation.consumer_account];
            if snap.available < top_up {
                return Err(BillingError::InsufficientPoints);
            }
            let reserved = state
                .daily_account_reserve
                .get(&(day, reservation.consumer_account.clone()))
                .copied()
                .unwrap_or(0);
            if reserved.saturating_add(top_up) > state.policy.per_account_daily_reserve_cap {
                let waiter = self.release_for_risk(
                    state,
                    event,
                    &reservation.consumer_account,
                    hold,
                    Some("risk:daily_reserve_cap".to_owned()),
                )?;
                return Ok((Some(waiter), None));
            }
        }
        let pending_credit =
            provider_credit_pending(state, &provider, &event.edge_id, event.end_ts_ms);
        let start_seq = state.seq;
        let mut batch = Vec::with_capacity(5);
        let mut entries = Vec::with_capacity(5);
        if top_up > 0 {
            let mut entry = make_entry(
                state,
                &event.trace_id,
                &reservation.consumer_account,
                EntryKind::Reservation,
                -top_up,
                event.end_ts_ms,
                &event.credential_hash,
                &event.edge_id,
                event.billable_bytes,
                None,
            );
            stamp_rate(&mut entry, &quote);
            batch.push(entry.clone());
            entries.push(entry);
        }
        let mut capture = make_entry(
            state,
            &event.trace_id,
            &reservation.consumer_account,
            EntryKind::Capture,
            -debit,
            event.end_ts_ms,
            &event.credential_hash,
            &event.edge_id,
            event.billable_bytes,
            None,
        );
        stamp_rate(&mut capture, &quote);
        let unused = hold.saturating_add(top_up).saturating_sub(debit);
        batch.push(capture.clone());
        entries.push(capture);
        if unused > 0 {
            let mut release = make_entry(
                state,
                &event.trace_id,
                &reservation.consumer_account,
                EntryKind::Release,
                unused,
                event.end_ts_ms,
                &event.credential_hash,
                &event.edge_id,
                event.billable_bytes,
                None,
            );
            stamp_rate(&mut release, &quote);
            batch.push(release.clone());
            entries.push(release);
        }
        let mut provider_credit = make_entry(
            state,
            &event.trace_id,
            &provider,
            EntryKind::Credit,
            credit,
            event.end_ts_ms,
            &event.credential_hash,
            &event.edge_id,
            event.billable_bytes,
            None,
        );
        stamp_rate(&mut provider_credit, &quote);
        if pending_credit {
            provider_credit.state = EntryState::Pending;
            provider_credit.mature_ts_ms =
                Some(event.end_ts_ms.saturating_add(state.policy.trust_freeze_ms));
        }
        let mut platform_fee = make_entry(
            state,
            &event.trace_id,
            PLATFORM_ACCOUNT,
            EntryKind::PlatformFee,
            fee,
            event.end_ts_ms,
            &event.credential_hash,
            &event.edge_id,
            event.billable_bytes,
            None,
        );
        stamp_rate(&mut platform_fee, &quote);
        batch.push(provider_credit.clone());
        batch.push(platform_fee.clone());
        entries.push(provider_credit);
        entries.push(platform_fee);

        let waiter = match self.submit(&batch) {
            Ok(waiter) => waiter,
            Err(e) => {
                state.seq = start_seq;
                return Err(e);
            }
        };
        state.counters.seq = state.seq;
        for entry in &entries {
            apply_entry(state, entry);
        }
        state
            .settled
            .insert(event.trace_id.clone(), event.billable_bytes);
        state.counters.settled_events = state.settled.len() as u64;
        Ok((
            Some(waiter),
            Some(Settlement {
                debit,
                credit,
                fee,
                consumer_account: reservation.consumer_account,
                provider_account: provider,
                billable_bytes: event.billable_bytes,
                rate_id: quote.rate_id.clone(),
                rate_version: quote.rate_version,
                rated_bytes: quote.rated_bytes,
                consumer_coeff_bps: quote.consumer_coeff_bps,
                provider_coeff_bps: quote.provider_coeff_bps,
            }),
        ))
    }

    /// Queue a hold release that mints nothing (risk, compliance, or
    /// non-billable outcome). The caller waits for durability after unlocking.
    fn release_for_risk(
        &self,
        state: &mut State,
        event: &BillingEvent,
        consumer_account: &str,
        hold_amount: i64,
        reason: Option<String>,
    ) -> Result<CommitWaiter, BillingError> {
        if let Some(code) = reason.as_deref() {
            if code.starts_with("risk:") {
                tracing::warn!(
                    trace_id = %event.trace_id,
                    reason = code,
                    "billing risk: settlement released without points"
                );
            } else if code.starts_with("compliance:") {
                tracing::warn!(
                    trace_id = %event.trace_id,
                    reason = code,
                    "billing compliance: settlement released without points"
                );
            }
        }
        let start_seq = state.seq;
        let release = make_entry(
            state,
            &event.trace_id,
            consumer_account,
            EntryKind::Release,
            hold_amount,
            event.end_ts_ms,
            &event.credential_hash,
            &event.edge_id,
            0,
            reason,
        );
        let waiter = match self.submit(std::slice::from_ref(&release)) {
            Ok(waiter) => waiter,
            Err(e) => {
                state.seq = start_seq;
                return Err(e);
            }
        };
        apply_entry(state, &release);
        Ok(waiter)
    }

    /// Release an open reservation; returns `false` if none or already settled.
    pub fn release(&self, event_id: &str, ts_ms: u64) -> Result<bool, BillingError> {
        let mut state = self.state.lock();
        self.ensure_writable()?;
        let Some(reservation) = state.reservations.get(event_id).cloned() else {
            return Ok(false);
        };
        if reservation.captured {
            return Ok(false);
        }
        let start_seq = state.seq;
        let entry = make_entry(
            &mut state,
            event_id,
            &reservation.consumer_account,
            EntryKind::Release,
            reservation.hold_amount,
            ts_ms,
            "",
            "",
            0,
            None,
        );
        let waiter = match self.submit(std::slice::from_ref(&entry)) {
            Ok(waiter) => waiter,
            Err(e) => {
                state.seq = start_seq;
                return Err(e);
            }
        };
        apply_entry(&mut state, &entry);
        drop(state);
        Self::await_commit(&waiter)?;
        Ok(true)
    }

    /// Release reservations older than `RESERVATION_TTL_MS`.
    pub fn sweep_expired(&self, now_ms: u64) -> Result<usize, BillingError> {
        let expired: Vec<(String, u64)> = {
            let state = self.state.lock();
            state
                .reservations
                .iter()
                .filter(|(_, r)| !r.captured && r.expires_ts_ms <= now_ms)
                .map(|(id, _)| (id.clone(), now_ms))
                .collect()
        };
        let mut released = 0;
        for (id, ts) in expired {
            if self.release(&id, ts)? {
                released += 1;
            }
        }
        Ok(released)
    }

    /// Move due pending provider credits into the spendable balance (P2-3).
    /// Appends one immutable `Mature` entry per credit lot.
    pub fn mature_pending(&self, now_ms: u64) -> Result<MatureReport, BillingError> {
        let mut state = self.state.lock();
        self.ensure_writable()?;
        let due: Vec<u64> = state
            .pending_lots
            .iter()
            .filter(|(_, lot)| lot.mature_ts_ms <= now_ms)
            .map(|(seq, _)| *seq)
            .collect();
        if due.is_empty() {
            return Ok(MatureReport::default());
        }
        let start_seq = state.seq;
        let mut batch = Vec::with_capacity(due.len());
        let mut report = MatureReport::default();
        for source_seq in due {
            let Some(lot) = state.pending_lots.get(&source_seq).cloned() else {
                continue;
            };
            let mut entry = make_entry(
                &mut state,
                &lot.event_id,
                &lot.account_id,
                EntryKind::Mature,
                lot.amount,
                now_ms,
                &lot.credential_hash,
                &lot.edge_id,
                lot.billable_bytes,
                Some("trust_freeze_matured".into()),
            );
            entry.source_seq = Some(source_seq);
            entry.rate_id.clone_from(&lot.rate_id);
            entry.rate_version = lot.rate_version;
            entry.rated_bytes = lot.rated_bytes;
            entry.consumer_coeff_bps = lot.consumer_coeff_bps;
            entry.provider_coeff_bps = lot.provider_coeff_bps;
            report.lots += 1;
            report.points = report.points.saturating_add(lot.amount);
            batch.push(entry);
        }
        if batch.is_empty() {
            state.seq = start_seq;
            return Ok(report);
        }
        let waiter = match self.submit(&batch) {
            Ok(waiter) => waiter,
            Err(e) => {
                state.seq = start_seq;
                return Err(e);
            }
        };
        state.counters.seq = state.seq;
        for entry in &batch {
            apply_entry(&mut state, entry);
        }
        drop(state);
        Self::await_commit(&waiter)?;
        Ok(report)
    }

    /// Admin grant or manual reversal. Requires a reason and never lets the
    /// spendable balance go negative. A negative adjustment may claw back
    /// immature (pending) provider credits (P2-3).
    pub fn adjust(
        &self,
        account_id: &str,
        amount: i64,
        reason: &str,
        ts_ms: u64,
    ) -> Result<(), BillingError> {
        if amount == 0 || reason.trim().is_empty() {
            return Err(BillingError::InvalidAmount(
                "adjustment requires a non-zero amount and reason".into(),
            ));
        }
        let mut state = self.state.lock();
        self.ensure_writable()?;
        ensure_account(&mut state, account_id, owner_type_of(account_id), ts_ms);
        let snap = state.snapshots[account_id];
        let floor = snap.hold.max(0);
        if amount < 0 && snap.balance.saturating_add(amount) < floor {
            return Err(BillingError::InsufficientPoints);
        }
        let start_seq = state.seq;
        let event_id = format!("rev:{}", state.seq);
        let entry = make_entry(
            &mut state,
            &event_id,
            account_id,
            EntryKind::Reversal,
            amount,
            ts_ms,
            "",
            "",
            0,
            Some(reason.to_owned()),
        );
        let waiter = match self.submit(std::slice::from_ref(&entry)) {
            Ok(waiter) => waiter,
            Err(e) => {
                state.seq = start_seq;
                return Err(e);
            }
        };
        apply_entry(&mut state, &entry);
        drop(state);
        Self::await_commit(&waiter)?;
        Ok(())
    }

    /// Atomically move spendable points from `provider:<owner>` to
    /// `consumer:<cred>` in one WAL frame (P0-2, spec §6).
    ///
    /// `event_id` must be `xfer:<idempotency_key>`; repeating it returns the
    /// first receipt without writing a second batch. Only `available`
    /// (`balance - hold - pending`) is debited; `hold` and `pending` are never
    /// touched. With a fee, three legs are written so that
    /// `debit = credit + fee` holds.
    #[allow(clippy::too_many_arguments)]
    pub fn transfer(
        &self,
        from_provider: &str,
        to_consumer: &str,
        amount: i64,
        fee: i64,
        event_id: &str,
        ts_ms: u64,
        policy: TransferPolicy,
    ) -> Result<TransferReceipt, BillingError> {
        policy.validate()?;
        if amount <= 0 || fee < 0 || amount <= fee {
            return Err(BillingError::InvalidAmount(
                "transfer requires amount > fee >= 0".into(),
            ));
        }
        if !event_id.starts_with("xfer:") {
            return Err(BillingError::InvalidAmount(
                "transfer event_id must start with xfer:".into(),
            ));
        }
        if amount > policy.max_per_tx {
            return Err(BillingError::TransferLimitExceeded("max_per_tx".into()));
        }
        let mut state = self.state.lock();
        self.ensure_writable()?;
        if let Some(receipt) = state.transfers.get(event_id) {
            return Ok(receipt.clone());
        }
        let Some((from_account, from_snap)) = state
            .accounts
            .get(from_provider)
            .map(|a| (a.clone(), state.snapshots.get(from_provider).copied()))
        else {
            return Err(BillingError::InsufficientPoints);
        };
        if from_account.status == AccountStatus::Suspended {
            return Err(BillingError::Suspended(from_provider.to_owned()));
        }
        if state
            .accounts
            .get(to_consumer)
            .is_some_and(|a| a.status == AccountStatus::Suspended)
        {
            return Err(BillingError::Suspended(to_consumer.to_owned()));
        }
        if from_snap.is_none_or(|s| s.available < amount) {
            return Err(BillingError::InsufficientPoints);
        }
        let day = utc_day(ts_ms);
        let used = state
            .daily_transfer
            .get(&(day, from_provider.to_owned()))
            .copied()
            .unwrap_or(0);
        if used.saturating_add(amount) > policy.max_per_day {
            return Err(BillingError::TransferLimitExceeded("max_per_day".into()));
        }

        let start_seq = state.seq;
        let mut entries = Vec::with_capacity(3);
        entries.push(make_entry(
            &mut state,
            event_id,
            from_provider,
            EntryKind::Transfer,
            -amount,
            ts_ms,
            "",
            "",
            0,
            Some("transfer".into()),
        ));
        entries.push(make_entry(
            &mut state,
            event_id,
            to_consumer,
            EntryKind::Transfer,
            amount - fee,
            ts_ms,
            "",
            "",
            0,
            Some("transfer".into()),
        ));
        if fee > 0 {
            entries.push(make_entry(
                &mut state,
                event_id,
                PLATFORM_ACCOUNT,
                EntryKind::TransferFee,
                fee,
                ts_ms,
                "",
                "",
                0,
                Some("transfer_fee".into()),
            ));
        }
        let waiter = match self.submit(&entries) {
            Ok(waiter) => waiter,
            Err(e) => {
                state.seq = start_seq;
                return Err(e);
            }
        };
        for entry in &entries {
            apply_entry(&mut state, entry);
        }
        let receipt = TransferReceipt {
            transfer_id: event_id.to_owned(),
            from: from_provider.to_owned(),
            to: to_consumer.to_owned(),
            amount,
            fee,
        };
        state.transfers.insert(event_id.to_owned(), receipt.clone());
        drop(state);
        Self::await_commit(&waiter)?;
        Ok(receipt)
    }

    pub fn transfer_receipt(&self, event_id: &str) -> Option<TransferReceipt> {
        self.state.lock().transfers.get(event_id).cloned()
    }

    pub fn account(&self, account_id: &str) -> Option<(Account, AccountSnapshot)> {
        let state = self.state.lock();
        Some((
            state.accounts.get(account_id)?.clone(),
            *state.snapshots.get(account_id)?,
        ))
    }

    /// One append-only prefix and matching balances, even if writers continue.
    pub(crate) fn review_snapshot<'a>(
        &self,
        ids: impl Iterator<Item = &'a String>,
    ) -> (u64, usize, HashMap<&'a String, AccountSnapshot>) {
        let state = self.state.lock();
        (
            state.seq,
            state.entries.len(),
            ids.filter_map(|id| state.snapshots.get(id).map(|s| (id, *s)))
                .collect(),
        )
    }

    /// Borrow a short bounded chunk. The visitor must never re-enter the ledger.
    pub(crate) fn review_chunk(
        &self,
        offset: usize,
        end: usize,
        visit: impl FnOnce(&[LedgerEntry]),
    ) {
        debug_assert!(end - offset <= 2048);
        let state = self.state.lock();
        visit(&state.entries[offset..end]);
    }

    pub fn entries(
        &self,
        account_id: &str,
        from: Option<u64>,
        to: Option<u64>,
    ) -> Vec<LedgerEntry> {
        let state = self.state.lock();
        state
            .entries
            .iter()
            .filter(|e| {
                e.account_id == account_id
                    && from.is_none_or(|f| e.ts_ms >= f)
                    && to.is_none_or(|t| e.ts_ms <= t)
            })
            .cloned()
            .collect()
    }

    pub fn event(&self, trace_id: &str) -> Option<Vec<LedgerEntry>> {
        let state = self.state.lock();
        let out: Vec<LedgerEntry> = state
            .entries
            .iter()
            .filter(|e| e.event_id == trace_id)
            .cloned()
            .collect();
        (!out.is_empty()).then_some(out)
    }

    pub fn reservation(&self, event_id: &str) -> Option<Reservation> {
        self.state.lock().reservations.get(event_id).cloned()
    }

    pub fn pending_lots(&self) -> usize {
        self.state.lock().pending_lots.len()
    }

    pub fn total_pending_points(&self) -> i64 {
        self.state
            .lock()
            .snapshots
            .values()
            .map(|s| s.pending)
            .sum()
    }

    pub fn counters(&self) -> LedgerCounters {
        let state = self.state.lock();
        let mut counters = state.counters;
        counters.seq = state.seq;
        counters.entries = state.entries.len() as u64;
        counters.settled_events = state.settled.len() as u64;
        counters.open_reservations = state.reservations.len() as u64;
        counters.risk_rejected = state.risk_rejected;
        counters.compliance_rejected = state.compliance_rejected;
        counters.matured_lots = state.matured_lots;
        counters.matured_points = state.matured_points;
        counters
    }

    /// Record the HTTP outcome of one gateway ingest request (P2-6). Counts
    /// every request, every non-2xx/3xx outcome and unauthorized attempts.
    pub fn record_ingest_status(&self, status: u16) {
        self.ingest_requests.fetch_add(1, Ordering::Relaxed);
        if status >= 400 {
            self.ingest_failures.fetch_add(1, Ordering::Relaxed);
            if status == 401 {
                self.ingest_auth_failures.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Snapshot of ingest HTTP counters for Prometheus/diagnostics.
    pub fn ingest_metrics(&self) -> IngestMetrics {
        IngestMetrics {
            requests: self.ingest_requests.load(Ordering::Relaxed),
            failures: self.ingest_failures.load(Ordering::Relaxed),
            auth_failures: self.ingest_auth_failures.load(Ordering::Relaxed),
        }
    }

    /// Deterministic UTC daily report computed from immutable ledger entries
    /// (P2-6). Recomputing after WAL replay yields an identical report.
    pub fn daily_report(&self, day: u64) -> DailyReport {
        let state = self.state.lock();
        build_daily_report(day, &state.entries)
    }

    /// Daily report for the UTC day containing `ts_ms`.
    pub fn daily_report_at(&self, ts_ms: u64) -> DailyReport {
        self.daily_report(utc_day(ts_ms))
    }

    /// Report-only comparison against expected billable audit traces and their
    /// byte totals: `(trace_id, billable_bytes)`.
    pub fn reconcile(&self, audit: &[(String, u64)]) -> ReconcileDiff {
        let state = self.state.lock();
        let expected: HashSet<&str> = audit.iter().map(|(id, _)| id.as_str()).collect();
        let actual: HashSet<&str> = state.settled.keys().map(String::as_str).collect();
        let mut diff = ReconcileDiff {
            missing: expected
                .difference(&actual)
                .map(|s| (*s).to_owned())
                .collect(),
            extra: actual
                .difference(&expected)
                .map(|s| (*s).to_owned())
                .collect(),
            bytes_mismatch: Vec::new(),
        };
        diff.missing.sort();
        diff.extra.sort();
        for (id, audit_bytes) in audit {
            if let Some(settled_bytes) = state.settled.get(id.as_str()) {
                if audit_bytes != settled_bytes {
                    diff.bytes_mismatch
                        .push((id.clone(), *audit_bytes, *settled_bytes));
                }
            }
        }
        diff
    }
}

/// WAL writer thread. Drains every commit already queued, packs whole
/// operations into JSON frames no larger than [`crate::wal::MAX_FRAME_BYTES`]
/// (an operation's entries are never split across frames), calls
/// [`LedgerStore::append`] once per chunk and only then acknowledges the
/// waiting callers. The first append failure poisons the ledger; queued
/// waiters see their reply channels closed and map that to `Storage`.
#[allow(clippy::needless_pass_by_value)]
fn run_writer(
    mut store: Box<dyn LedgerStore>,
    rx: Receiver<CommitRequest>,
    fault: Arc<AtomicBool>,
) {
    while let Ok(first) = rx.recv() {
        let mut requests = vec![first];
        while let Ok(next) = rx.try_recv() {
            requests.push(next);
        }
        let mut chunk: Vec<LedgerEntry> = Vec::new();
        let mut waiters: Vec<SyncSender<Result<(), BillingError>>> = Vec::new();
        let mut chunk_bytes = 2usize;
        for request in requests {
            let body = match serde_json::to_vec(&request.entries) {
                Ok(body) => body,
                Err(e) => {
                    // The caller already applied these entries in memory, so a
                    // rejected commit must poison the ledger (fail-stop).
                    fault.store(true, Ordering::Release);
                    let _ = request.reply.send(Err(BillingError::Storage(format!(
                        "WAL serialization failed: {e}"
                    ))));
                    return;
                }
            };
            let inner = body.len().saturating_sub(2);
            if inner + 2 > crate::wal::MAX_FRAME_BYTES {
                fault.store(true, Ordering::Release);
                let _ = request.reply.send(Err(BillingError::Storage(
                    "WAL frame exceeds size limit".into(),
                )));
                return;
            }
            let extra = if chunk.is_empty() { inner } else { inner + 1 };
            if !chunk.is_empty() && chunk_bytes + extra > crate::wal::MAX_FRAME_BYTES {
                if append_chunk(store.as_mut(), &chunk, &mut waiters, &fault).is_err() {
                    return;
                }
                chunk.clear();
                chunk_bytes = 2;
            }
            chunk.extend(request.entries);
            chunk_bytes += extra;
            waiters.push(request.reply);
        }
        if !chunk.is_empty() && append_chunk(store.as_mut(), &chunk, &mut waiters, &fault).is_err()
        {
            return;
        }
    }
}

fn append_chunk(
    store: &mut dyn LedgerStore,
    chunk: &[LedgerEntry],
    waiters: &mut Vec<SyncSender<Result<(), BillingError>>>,
    fault: &AtomicBool,
) -> Result<(), ()> {
    match store.append(chunk) {
        Ok(()) => {
            for waiter in waiters.drain(..) {
                let _ = waiter.send(Ok(()));
            }
            Ok(())
        }
        Err(err) => {
            fault.store(true, Ordering::Release);
            let message = format!("{err}");
            tracing::error!(error = %message, "ledger WAL append failed; failing pending commits");
            for waiter in waiters.drain(..) {
                let _ = waiter.send(Err(BillingError::Storage(message.clone())));
            }
            Err(())
        }
    }
}

fn edge_eligible_in(state: &State, edge_id: &str, ts_ms: u64) -> bool {
    !state.edge_ineligible.get(edge_id).is_some_and(|spans| {
        spans.iter().any(|span| {
            span.from_ts_ms <= ts_ms && span.until_ts_ms.is_none_or(|until| ts_ms < until)
        })
    })
}

fn owner_at(state: &State, edge_id: &str, ts_ms: u64) -> Option<String> {
    state
        .edge_history
        .get(edge_id)?
        .iter()
        .rev()
        .find_map(|span| {
            (span.from_ts_ms <= ts_ms && span.until_ts_ms.is_none_or(|until| ts_ms < until))
                .then(|| span.owner_id.clone())
        })
}

/// Risk rules evaluated after the provider is attributed and the outcome is
/// billable. Returns the release reason code when the event must not settle.
fn risk_release_reason(
    state: &State,
    event: &BillingEvent,
    owner_id: &str,
) -> Option<&'static str> {
    if event.billable_bytes > state.policy.max_tunnel_billable_bytes {
        return Some("risk:max_tunnel_bytes");
    }
    if event.billable_bytes >= state.policy.burst_bytes_threshold {
        return Some("risk:burst");
    }
    let consumer = state.graph.consumer_entity(&event.credential_hash);
    let provider = state.graph.provider_entity(owner_id);
    let key = (consumer.clone(), provider.clone());
    let cutoff = event
        .end_ts_ms
        .saturating_sub(state.policy.velocity_window_ms);
    let recent = state
        .settled_flows
        .get(&key)
        .map_or(0, |ts| ts.iter().filter(|&&t| t >= cutoff).count());
    if recent >= state.policy.max_settlements_per_window {
        return Some("risk:high_frequency");
    }
    let reverse = (provider, consumer);
    if reverse != key {
        let cutoff = event
            .end_ts_ms
            .saturating_sub(state.policy.circular_window_ms);
        if state
            .settled_flows
            .get(&reverse)
            .is_some_and(|ts| ts.iter().any(|&t| t >= cutoff))
        {
            return Some("risk:circular_flow");
        }
    }
    None
}

/// Whether the provider credit for this event must enter the trust freeze.
fn provider_credit_pending(
    state: &State,
    provider_account: &str,
    edge_id: &str,
    ts_ms: u64,
) -> bool {
    let freeze = state.policy.trust_freeze_ms;
    if freeze == 0 {
        return false;
    }
    let account_new = match state.accounts.get(provider_account) {
        Some(account) => ts_ms.saturating_sub(account.created_ts_ms) < freeze,
        None => true,
    };
    let edge_first_seen = state
        .edge_history
        .get(edge_id)
        .and_then(|spans| spans.first())
        .map_or(ts_ms, |span| span.from_ts_ms);
    let edge_new = ts_ms.saturating_sub(edge_first_seen) < freeze;
    account_new || edge_new
}

fn owner_type_of(account_id: &str) -> OwnerType {
    if account_id == PLATFORM_ACCOUNT {
        OwnerType::Platform
    } else if account_id.starts_with("provider:") {
        OwnerType::Provider
    } else {
        OwnerType::Consumer
    }
}

fn ensure_account(state: &mut State, account_id: &str, owner_type: OwnerType, ts_ms: u64) {
    if !state.accounts.contains_key(account_id) {
        state.accounts.insert(
            account_id.to_owned(),
            Account {
                id: account_id.to_owned(),
                owner_type,
                status: AccountStatus::Active,
                created_ts_ms: ts_ms,
            },
        );
        state.snapshots.insert(
            account_id.to_owned(),
            AccountSnapshot {
                balance: 0,
                hold: 0,
                pending: 0,
                available: 0,
            },
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn make_entry(
    state: &mut State,
    event_id: &str,
    account_id: &str,
    kind: EntryKind,
    amount: i64,
    ts_ms: u64,
    credential_hash: &str,
    edge_id: &str,
    billable_bytes: u64,
    reason: Option<String>,
) -> LedgerEntry {
    let seq = state.seq;
    state.seq += 1;
    LedgerEntry {
        seq,
        event_id: event_id.to_owned(),
        account_id: account_id.to_owned(),
        kind,
        amount,
        ts_ms,
        trace_id: event_id.to_owned(),
        credential_hash: credential_hash.to_owned(),
        edge_id: edge_id.to_owned(),
        rate_id: RATE_ID.to_owned(),
        billable_bytes,
        reason,
        state: EntryState::Mature,
        mature_ts_ms: None,
        source_seq: None,
        rate_version: 1,
        consumer_coeff_bps: BPS_SCALE,
        provider_coeff_bps: BPS_SCALE,
        rated_bytes: None,
    }
}

/// Record the pricing decision on a newly created settlement entry so the
/// event can be audited or recomputed with the same rate version later.
fn stamp_rate(entry: &mut LedgerEntry, quote: &PriceQuote) {
    entry.rate_id.clone_from(&quote.rate_id);
    entry.rate_version = quote.rate_version;
    entry.rated_bytes = Some(quote.rated_bytes);
    entry.consumer_coeff_bps = quote.consumer_coeff_bps;
    entry.provider_coeff_bps = quote.provider_coeff_bps;
}

fn add_open_count(counts: &mut HashMap<String, usize>, account_id: &str) {
    *counts.entry(account_id.to_owned()).or_insert(0) += 1;
}

fn remove_open_count(counts: &mut HashMap<String, usize>, account_id: &str) {
    let drop_entry = match counts.get_mut(account_id) {
        Some(count) => {
            *count = count.saturating_sub(1);
            *count == 0
        }
        None => false,
    };
    if drop_entry {
        counts.remove(account_id);
    }
}

fn apply_entry(state: &mut State, entry: &LedgerEntry) {
    let reservation_provider = if entry.kind == EntryKind::Reservation {
        owner_at(state, &entry.edge_id, entry.ts_ms).map(|owner| provider_account(&owner))
    } else {
        None
    };
    ensure_account(
        state,
        &entry.account_id,
        owner_type_of(&entry.account_id),
        entry.ts_ms,
    );
    let snap = state
        .snapshots
        .get_mut(&entry.account_id)
        .expect("account ensured");
    match entry.kind {
        EntryKind::Reservation => {
            snap.hold = snap.hold.saturating_add(entry.amount.unsigned_abs() as i64);
            let account = entry.account_id.clone();
            let day = utc_day(entry.ts_ms);
            let reserve = state
                .daily_account_reserve
                .entry((day, account.clone()))
                .or_default();
            *reserve = reserve.saturating_add(entry.amount.unsigned_abs() as i64);
            let inserted = state
                .reservations
                .insert(
                    entry.event_id.clone(),
                    Reservation {
                        event_id: entry.event_id.clone(),
                        consumer_account: account.clone(),
                        provider_account: reservation_provider,
                        hold_amount: entry.amount.unsigned_abs() as i64,
                        captured: false,
                        expires_ts_ms: entry.ts_ms.saturating_add(RESERVATION_TTL_MS),
                    },
                )
                .is_none();
            if inserted {
                add_open_count(&mut state.open_by_account, &account);
            }
        }
        EntryKind::Capture => {
            snap.hold = snap.hold.saturating_sub(entry.amount.unsigned_abs() as i64);
            snap.balance = snap.balance.saturating_add(entry.amount);
            let captured_account =
                state
                    .reservations
                    .get_mut(&entry.event_id)
                    .and_then(|reservation| {
                        if reservation.captured {
                            None
                        } else {
                            reservation.captured = true;
                            Some(reservation.consumer_account.clone())
                        }
                    });
            if let Some(account) = captured_account {
                remove_open_count(&mut state.open_by_account, &account);
            }
            state
                .settled
                .insert(entry.event_id.clone(), entry.billable_bytes);
        }
        EntryKind::Release => {
            snap.hold = snap.hold.saturating_sub(entry.amount.max(0));
            if let Some(removed) = state.reservations.remove(&entry.event_id) {
                if !removed.captured {
                    remove_open_count(&mut state.open_by_account, &removed.consumer_account);
                }
            }
            if let Some(reason) = entry.reason.as_deref() {
                if reason.starts_with("risk:") {
                    state.risk_rejected = state.risk_rejected.saturating_add(1);
                } else if reason.starts_with("compliance:") {
                    state.compliance_rejected = state.compliance_rejected.saturating_add(1);
                }
            }
        }
        EntryKind::Credit => {
            snap.balance = snap.balance.saturating_add(entry.amount);
            state.counters.total_credits =
                state.counters.total_credits.saturating_add(entry.amount);
            if entry.state == EntryState::Pending && entry.amount > 0 {
                snap.pending = snap.pending.saturating_add(entry.amount);
                state.pending_lots.insert(
                    entry.seq,
                    PendingLot {
                        account_id: entry.account_id.clone(),
                        event_id: entry.event_id.clone(),
                        credential_hash: entry.credential_hash.clone(),
                        edge_id: entry.edge_id.clone(),
                        billable_bytes: entry.billable_bytes,
                        amount: entry.amount,
                        mature_ts_ms: entry.mature_ts_ms.unwrap_or(0),
                        rate_id: entry.rate_id.clone(),
                        rate_version: entry.rate_version,
                        rated_bytes: entry.rated_bytes,
                        consumer_coeff_bps: entry.consumer_coeff_bps,
                        provider_coeff_bps: entry.provider_coeff_bps,
                    },
                );
            }
            let day = utc_day(entry.ts_ms);
            let credit = state
                .daily_edge_credit
                .entry((day, entry.edge_id.clone()))
                .or_default();
            *credit = credit.saturating_add(entry.amount);
            if let Some(owner) = entry.account_id.strip_prefix("provider:") {
                let consumer = state.graph.consumer_entity(&entry.credential_hash);
                let provider = state.graph.provider_entity(owner);
                state
                    .settled_flows
                    .entry((consumer, provider))
                    .or_default()
                    .push(entry.ts_ms);
            }
        }
        EntryKind::PlatformFee | EntryKind::TransferFee => {
            snap.balance = snap.balance.saturating_add(entry.amount);
            state.counters.total_fees = state.counters.total_fees.saturating_add(entry.amount);
        }
        EntryKind::Reversal => {
            if entry.amount < 0 {
                let debit = entry.amount.unsigned_abs() as i64;
                let available_before = snap.balance - snap.hold - snap.pending;
                let shortfall = debit
                    .saturating_sub(available_before)
                    .max(0)
                    .min(snap.pending);
                if shortfall > 0 {
                    let mut remaining = shortfall;
                    let keys: Vec<u64> = state
                        .pending_lots
                        .iter()
                        .filter(|(_, lot)| lot.account_id == entry.account_id)
                        .map(|(seq, _)| *seq)
                        .collect();
                    for key in keys {
                        if remaining == 0 {
                            break;
                        }
                        let take = {
                            let Some(lot) = state.pending_lots.get_mut(&key) else {
                                continue;
                            };
                            let take = remaining.min(lot.amount);
                            lot.amount -= take;
                            take
                        };
                        remaining -= take;
                        if state
                            .pending_lots
                            .get(&key)
                            .is_some_and(|lot| lot.amount == 0)
                        {
                            state.pending_lots.remove(&key);
                        }
                    }
                    snap.pending = snap.pending.saturating_sub(shortfall);
                }
            }
            snap.balance = snap.balance.saturating_add(entry.amount);
        }
        EntryKind::Mature => {
            if let Some(source) = entry.source_seq {
                if let Some(lot) = state.pending_lots.remove(&source) {
                    snap.pending = snap
                        .pending
                        .saturating_sub(lot.amount.min(entry.amount.max(0)));
                }
            }
            state.matured_lots = state.matured_lots.saturating_add(1);
            state.matured_points = state.matured_points.saturating_add(entry.amount.max(0));
        }
        EntryKind::Transfer => {
            snap.balance = snap.balance.saturating_add(entry.amount);
            if entry.amount < 0 {
                let day = utc_day(entry.ts_ms);
                let account = entry.account_id.clone();
                let used = state.daily_transfer.entry((day, account)).or_default();
                *used = used.saturating_add(entry.amount.unsigned_abs() as i64);
            }
        }
    }
    snap.available = snap.balance - snap.hold - snap.pending;
    state.entries.push(entry.clone());
    if entry.kind == EntryKind::Capture {
        state.counters.total_debits = state
            .counters
            .total_debits
            .saturating_add(entry.amount.unsigned_abs() as i64);
    }
}

/// Rebuild the idempotent transfer receipt index from replayed WAL entries.
fn rebuild_transfers(state: &mut State) {
    let mut groups: BTreeMap<&str, Vec<&LedgerEntry>> = BTreeMap::new();
    for entry in &state.entries {
        if matches!(entry.kind, EntryKind::Transfer | EntryKind::TransferFee) {
            groups
                .entry(entry.event_id.as_str())
                .or_default()
                .push(entry);
        }
    }
    for (event_id, group) in groups {
        let Some(from) = group
            .iter()
            .find(|e| e.kind == EntryKind::Transfer && e.amount < 0)
        else {
            continue;
        };
        let Some(to) = group
            .iter()
            .find(|e| e.kind == EntryKind::Transfer && e.amount > 0)
        else {
            continue;
        };
        let fee = group
            .iter()
            .filter(|e| e.kind == EntryKind::TransferFee)
            .map(|e| e.amount)
            .sum();
        state.transfers.insert(
            event_id.to_owned(),
            TransferReceipt {
                transfer_id: event_id.to_owned(),
                from: from.account_id.clone(),
                to: to.account_id.clone(),
                amount: from.amount.unsigned_abs() as i64,
                fee,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wal::MemoryLedger;

    const EDGE: &str = "abababababababababababababababababababababababababababababababab";
    const OWNER: &str = "owner-open-count";
    const CRED: &str = "cred_open1";
    const CRED_B: &str = "cred_open2";

    fn event(trace: &str, cred: &str, start: u64, end: u64) -> BillingEvent {
        const TEN_MIB: u64 = 10 * 1024 * 1024;
        BillingEvent {
            trace_id: trace.into(),
            start_ts_ms: start,
            end_ts_ms: end,
            credential_hash: cred.into(),
            edge_id: EDGE.into(),
            outcome: meow_common::BILLABLE_OUTCOME.into(),
            bytes_out: TEN_MIB / 2,
            bytes_in: TEN_MIB / 2,
            billable_bytes: TEN_MIB,
        }
    }

    fn risk_policy(limit: usize) -> RiskPolicy {
        RiskPolicy {
            trust_freeze_ms: 0,
            max_concurrent_tunnels: limit,
            per_account_daily_reserve_cap: 1_000_000,
            ..RiskPolicy::default()
        }
    }

    /// Asserts the O(1) per-account counter matches a full scan of the open
    /// reservations and returns the count.
    fn open_count(ledger: &Ledger, account: &str) -> usize {
        let state = ledger.state.lock();
        let scanned = state
            .reservations
            .values()
            .filter(|r| !r.captured && r.consumer_account == account)
            .count();
        let counted = state.open_by_account.get(account).copied().unwrap_or(0);
        assert_eq!(counted, scanned, "open count diverged for {account}");
        assert!(
            state.open_by_account.values().all(|&n| n > 0),
            "zero entries must be pruned from open_by_account"
        );
        counted
    }

    #[test]
    fn open_tunnel_counts_follow_reserve_capture_release_and_wal_replay() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("ledger.wal");
        let consumer = consumer_account(CRED);
        {
            let ledger =
                Ledger::open_with_risk(&path, risk_policy(3), Arc::new(IdentityGraph::new()))
                    .expect("open");
            ledger.link_edge(EDGE, OWNER);
            ledger
                .adjust(&consumer, 10_000, "initial grant", 1)
                .unwrap();

            ledger.reserve("t1", CRED, 100, 100).unwrap();
            ledger.reserve("t2", CRED, 100, 101).unwrap();
            ledger.reserve("t3", CRED, 100, 102).unwrap();
            assert_eq!(open_count(&ledger, &consumer), 3);
            assert!(matches!(
                ledger.reserve("t4", CRED, 100, 103),
                Err(BillingError::RiskRejected(reason)) if reason == "max_concurrent_tunnels"
            ));
            assert_eq!(open_count(&ledger, &consumer), 3);

            // Settlement captures the reservation and frees its slot at once.
            ledger.finalize(&event("t1", CRED, 200, 300)).unwrap();
            assert_eq!(open_count(&ledger, &consumer), 2);
            ledger.reserve("t4", CRED, 100, 104).unwrap();
            assert_eq!(open_count(&ledger, &consumer), 3);

            // Explicit release also frees a slot.
            assert!(ledger.release("t2", 105).unwrap());
            assert_eq!(open_count(&ledger, &consumer), 2);
        }

        // Replaying the WAL rebuilds the per-account counts (t3 and t4 open).
        let reopened =
            Ledger::open_with_risk(&path, risk_policy(3), Arc::new(IdentityGraph::new()))
                .expect("reopen");
        assert_eq!(open_count(&reopened, &consumer), 2);
        reopened.reserve("t5", CRED, 100, 200).unwrap();
        assert_eq!(open_count(&reopened, &consumer), 3);
        assert!(matches!(
            reopened.reserve("t6", CRED, 100, 201),
            Err(BillingError::RiskRejected(reason)) if reason == "max_concurrent_tunnels"
        ));
        assert_eq!(
            reopened
                .sweep_expired(200 + RESERVATION_TTL_MS + 1)
                .unwrap(),
            3
        );
        assert_eq!(open_count(&reopened, &consumer), 0);
        assert!(reopened.state.lock().open_by_account.is_empty());
    }

    #[test]
    fn open_tunnel_counts_stay_in_sync_under_interleaved_operations() {
        let ledger = Ledger::with_store_and_risk(
            Box::new(MemoryLedger::default()),
            risk_policy(3),
            Arc::new(IdentityGraph::new()),
        )
        .unwrap();
        ledger.link_edge(EDGE, OWNER);
        let consumer_a = consumer_account(CRED);
        let consumer_b = consumer_account(CRED_B);
        ledger.adjust(&consumer_a, 100_000, "grant", 1).unwrap();
        ledger.adjust(&consumer_b, 100_000, "grant", 1).unwrap();

        let traces: Vec<String> = (0..12).map(|i| format!("e{i}")).collect();
        let mut seed: u64 = 0x5eed_1234_abcd_ef01;
        let mut next = || {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            seed >> 33
        };
        let mut ts = 1_000u64;
        for _ in 0..400 {
            ts += 7;
            let idx = (next() % traces.len() as u64) as usize;
            let cred = if idx < 6 { CRED } else { CRED_B };
            let trace = &traces[idx];
            match next() % 5 {
                0 | 1 => {
                    let _ = ledger.reserve(trace, cred, 50, ts);
                }
                2 => {
                    let _ = ledger.finalize(&event(trace, cred, ts, ts + 10));
                }
                3 => {
                    let _ = ledger.release(trace, ts);
                }
                _ => {
                    let now = ts + RESERVATION_TTL_MS + 1;
                    if ledger.sweep_expired(now).is_ok() {
                        ts = now;
                    }
                }
            }
            let _ = open_count(&ledger, &consumer_a);
            let _ = open_count(&ledger, &consumer_b);
        }
    }

    #[test]
    fn transfer_does_not_consume_source_hold() {
        let ledger = Ledger::with_store(Box::new(MemoryLedger::default())).unwrap();
        let from = provider_account(OWNER);
        let to = consumer_account(CRED);
        ledger.adjust(&from, 1000, "grant", 1).unwrap();
        {
            let mut state = ledger.state.lock();
            let snap = state.snapshots.get_mut(&from).unwrap();
            snap.hold = 600;
            snap.available = 400;
        }
        let policy = TransferPolicy {
            max_per_tx: 10_000,
            max_per_day: 50_000,
            fee_bps: 0,
        };
        assert!(matches!(
            ledger.transfer(&from, &to, 500, 0, "xfer:hold", 2, policy),
            Err(BillingError::InsufficientPoints)
        ));
        ledger
            .transfer(&from, &to, 400, 0, "xfer:ok", 3, policy)
            .unwrap();
        let snap = ledger.account(&from).unwrap().1;
        assert_eq!(snap.hold, 600);
        assert_eq!(snap.available, 0);
    }
}
