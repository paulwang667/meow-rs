//! Double-entry points ledger state machine (spec §6).
//!
//! The ledger owns its append-only store, replays it on open, and derives all
//! balances from entries. Every operation is serialized under one mutex so a
//! settlement batch is written as a single atomic WAL frame.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use parking_lot::Mutex;

use crate::model::{
    Account, AccountSnapshot, AccountStatus, BillingError, BillingEvent, EntryKind, LedgerEntry,
    OwnerType, ReconcileDiff, Reservation, Settlement,
};
use crate::pricing::{
    default_reserve_points, is_billable, settlement_amounts, RATE_ID, RESERVATION_TTL_MS,
};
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

struct State {
    seq: u64,
    store: Box<dyn LedgerStore>,
    accounts: HashMap<String, Account>,
    snapshots: HashMap<String, AccountSnapshot>,
    entries: Vec<LedgerEntry>,
    /// `event_id -> billable_bytes` for billable settled events.
    settled: HashMap<String, u64>,
    reservations: HashMap<String, Reservation>,
    /// Edge ownership spans ordered by `from_ts_ms` (P2-2 event-time
    /// attribution). In-memory only: the controller replays the authoritative
    /// registry history into the ledger on startup.
    edge_history: HashMap<String, Vec<EdgeOwnerSpan>>,
    counters: LedgerCounters,
}

/// Thread-safe P1 ledger. Construct with [`Ledger::open`] for durable WAL
/// storage or [`Ledger::with_store`] for an injected store.
pub struct Ledger {
    state: Mutex<State>,
}

impl Ledger {
    pub fn open(path: &Path) -> Result<Self, BillingError> {
        let store = WalLedger::open(path)?;
        Self::with_store(Box::new(store))
    }

    pub fn with_store(mut store: Box<dyn LedgerStore>) -> Result<Self, BillingError> {
        let entries = store.replay()?;
        let mut state = State {
            seq: 0,
            store,
            accounts: HashMap::new(),
            snapshots: HashMap::new(),
            entries: Vec::with_capacity(entries.len()),
            settled: HashMap::new(),
            reservations: HashMap::new(),
            edge_history: HashMap::new(),
            counters: LedgerCounters::default(),
        };
        for entry in &entries {
            apply_entry(&mut state, entry);
        }
        state.seq = entries.iter().map(|e| e.seq).max().unwrap_or(0) + 1;
        state.counters.seq = state.seq;
        state.counters.entries = entries.len() as u64;
        state.counters.open_reservations = state.reservations.len() as u64;
        state.counters.settled_events = state.settled.len() as u64;
        ensure_account(&mut state, PLATFORM_ACCOUNT, OwnerType::Platform, 0);
        Ok(Self {
            state: Mutex::new(state),
        })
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

    pub fn set_account_status(&self, account_id: &str, status: AccountStatus) {
        let mut state = self.state.lock();
        ensure_account(&mut state, account_id, owner_type_of(account_id), 0);
        if let Some(account) = state.accounts.get_mut(account_id) {
            account.status = status;
        }
    }

    /// Freeze points before a dial (I6). Idempotent for the same `event_id`
    /// and `hold_amount`; conflicting reuse is rejected.
    pub fn reserve(
        &self,
        event_id: &str,
        credential_hash: &str,
        hold_amount: i64,
        ts_ms: u64,
    ) -> Result<(), BillingError> {
        let mut state = self.state.lock();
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
        let snap = state.snapshots[&account_id];
        if snap.available < hold_amount {
            return Err(BillingError::InsufficientPoints);
        }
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
        state.store.append(std::slice::from_ref(&entry))?;
        apply_entry(&mut state, &entry);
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
    /// spread. Returns `Ok(None)` for a duplicate event (I2).
    pub fn finalize(&self, event: &BillingEvent) -> Result<Option<Settlement>, BillingError> {
        let mut state = self.state.lock();
        let actual_bytes = event.bytes_out.saturating_add(event.bytes_in);
        if event.billable_bytes != actual_bytes {
            return Err(BillingError::Invariant(
                "billable_bytes disagrees with bytes_out + bytes_in".into(),
            ));
        }
        if state.settled.contains_key(event.trace_id.as_str()) {
            return Ok(None);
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
        let owner = owner_at(&state, &event.edge_id, event.start_ts_ms);
        let provider = owner.as_deref().map(provider_account);
        // P1/P2-2 guard: unattributed, unauthorized (no span at start),
        // self-trade (same owner id as the credential hash), or non-billable
        // outcome releases the hold without minting points.
        let eligible =
            is_billable(event) && owner.is_some_and(|owner_id| owner_id != event.credential_hash);
        if !eligible {
            let release = make_entry(
                &mut state,
                &event.trace_id,
                &reservation.consumer_account,
                EntryKind::Release,
                reservation.hold_amount,
                event.end_ts_ms,
                &event.credential_hash,
                &event.edge_id,
                0,
                None,
            );
            state.store.append(std::slice::from_ref(&release))?;
            apply_entry(&mut state, &release);
            return Ok(None);
        }
        let provider = provider.expect("eligible implies a bound provider");
        let (debit, credit, fee) = settlement_amounts(event.billable_bytes);
        let hold = reservation.hold_amount;
        let top_up = debit.saturating_sub(hold).max(0);
        if top_up > 0 {
            let snap = state.snapshots[&reservation.consumer_account];
            if snap.available < top_up {
                return Err(BillingError::InsufficientPoints);
            }
        }
        let start_seq = state.seq;
        let mut batch = Vec::with_capacity(5);
        let mut entries = Vec::with_capacity(5);
        if top_up > 0 {
            let entry = make_entry(
                &mut state,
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
            batch.push(entry.clone());
            entries.push(entry);
        }
        let capture = make_entry(
            &mut state,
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
        let unused = hold.saturating_add(top_up).saturating_sub(debit);
        batch.push(capture.clone());
        entries.push(capture);
        if unused > 0 {
            let release = make_entry(
                &mut state,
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
            batch.push(release.clone());
            entries.push(release);
        }
        let provider_credit = make_entry(
            &mut state,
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
        let platform_fee = make_entry(
            &mut state,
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
        batch.push(provider_credit.clone());
        batch.push(platform_fee.clone());
        entries.push(provider_credit);
        entries.push(platform_fee);

        if let Err(e) = state.store.append(&batch) {
            state.seq = start_seq;
            return Err(e);
        }
        state.seq = start_seq + batch.len() as u64;
        state.counters.seq = state.seq;
        for entry in &entries {
            apply_entry(&mut state, entry);
        }
        state
            .settled
            .insert(event.trace_id.clone(), event.billable_bytes);
        state.counters.settled_events = state.settled.len() as u64;
        Ok(Some(Settlement {
            debit,
            credit,
            fee,
            consumer_account: reservation.consumer_account,
            provider_account: provider,
            billable_bytes: event.billable_bytes,
        }))
    }

    /// Release an open reservation; returns `false` if none or already settled.
    pub fn release(&self, event_id: &str, ts_ms: u64) -> Result<bool, BillingError> {
        let mut state = self.state.lock();
        let Some(reservation) = state.reservations.get(event_id).cloned() else {
            return Ok(false);
        };
        if reservation.captured {
            return Ok(false);
        }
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
        state.store.append(std::slice::from_ref(&entry))?;
        apply_entry(&mut state, &entry);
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

    /// Admin grant or manual reversal. Requires a reason and never lets the
    /// resulting balance go negative.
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
        ensure_account(&mut state, account_id, owner_type_of(account_id), ts_ms);
        let snap = state.snapshots[account_id];
        if snap.balance.saturating_add(amount) < 0 {
            return Err(BillingError::InsufficientPoints);
        }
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
        state.store.append(std::slice::from_ref(&entry))?;
        apply_entry(&mut state, &entry);
        Ok(())
    }

    pub fn account(&self, account_id: &str) -> Option<(Account, AccountSnapshot)> {
        let state = self.state.lock();
        Some((
            state.accounts.get(account_id)?.clone(),
            *state.snapshots.get(account_id)?,
        ))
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

    pub fn counters(&self) -> LedgerCounters {
        let state = self.state.lock();
        let mut counters = state.counters;
        counters.seq = state.seq;
        counters.entries = state.entries.len() as u64;
        counters.settled_events = state.settled.len() as u64;
        counters.open_reservations = state.reservations.len() as u64;
        counters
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
            state.reservations.insert(
                entry.event_id.clone(),
                Reservation {
                    event_id: entry.event_id.clone(),
                    consumer_account: entry.account_id.clone(),
                    provider_account: reservation_provider,
                    hold_amount: entry.amount.unsigned_abs() as i64,
                    captured: false,
                    expires_ts_ms: entry.ts_ms.saturating_add(RESERVATION_TTL_MS),
                },
            );
        }
        EntryKind::Capture => {
            snap.hold = snap.hold.saturating_sub(entry.amount.unsigned_abs() as i64);
            snap.balance = snap.balance.saturating_add(entry.amount);
            if let Some(reservation) = state.reservations.get_mut(&entry.event_id) {
                reservation.captured = true;
            }
            state
                .settled
                .insert(entry.event_id.clone(), entry.billable_bytes);
        }
        EntryKind::Release => {
            snap.hold = snap.hold.saturating_sub(entry.amount.max(0));
            state.reservations.remove(&entry.event_id);
        }
        EntryKind::Credit | EntryKind::PlatformFee | EntryKind::Reversal => {
            snap.balance = snap.balance.saturating_add(entry.amount);
            if entry.kind == EntryKind::Credit {
                state.counters.total_credits =
                    state.counters.total_credits.saturating_add(entry.amount);
            } else if entry.kind == EntryKind::PlatformFee {
                state.counters.total_fees = state.counters.total_fees.saturating_add(entry.amount);
            }
        }
    }
    snap.available = snap.balance - snap.hold;
    state.entries.push(entry.clone());
    if entry.kind == EntryKind::Capture {
        state.counters.total_debits = state
            .counters
            .total_debits
            .saturating_add(entry.amount.unsigned_abs() as i64);
    }
}
