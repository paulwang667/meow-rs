use super::*;
use crate::{
    account_api::WalletDirectory, account_experience::effective_terms_version, consumer_account,
    provider_account, AccountState, EntryKind, UserAccount, RESERVATION_TTL_MS,
};

pub(super) struct Scope {
    pub alias: String,
    pub binding: String,
    pub eligible: bool,
    ledger_ids: Vec<String>,
}

impl Review {
    pub(super) fn scope(
        &self,
        state: &BillingApiState,
        snap: &AccountState,
        a: &UserAccount,
    ) -> Scope {
        self.scope_from(
            &WalletDirectory::new(state, snap),
            &effective_terms_version(snap, now_ms()),
            a,
        )
    }
    fn scope_from(&self, directory: &WalletDirectory<'_>, terms: &str, a: &UserAccount) -> Scope {
        let (owners, credentials) = directory.links(a);
        let ledger_ids = owners
            .iter()
            .map(|s| provider_account(s))
            .chain(credentials.keys().map(|s| consumer_account(s)))
            .collect();
        let mut versions = BTreeMap::new();
        for hash in credentials.keys() {
            if let Some(c) = directory.by_hash.get(hash.as_str()) {
                versions.insert(
                    &c.credential_hash,
                    (
                        &c.account_id,
                        c.disabled,
                        c.created_ts_ms,
                        &c.inbound_digest,
                    ),
                );
            }
        }
        let fingerprint = json!([
            digest(),
            a.account_id,
            a.subject_id,
            a.terms_version,
            a.terms_accepted_ts_ms,
            ledger_ids,
            versions
        ]);
        Scope {
            alias: self.0.alias("acct", &a.account_id),
            binding: self.0.tag("scope", &fingerprint.to_string()),
            eligible: a.is_active() && a.terms_version.as_deref() == Some(terms),
            ledger_ids,
        }
    }
    pub(super) fn overview(
        &self,
        state: &BillingApiState,
        actor: &BillingPrincipal,
        page: &Page,
    ) -> Result<Json<Value>, ApiError> {
        let view = page.view.as_deref().unwrap_or("accounts");
        let limit = page.limit.unwrap_or(10);
        if !(1..=100).contains(&limit) || !matches!(view, "accounts" | "holds" | "events") {
            return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_page"));
        }
        let events = self.0.events.read();
        self.0.ready(&events)?;
        let snap = state.accounts.snapshot();
        let directory = WalletDirectory::new(state, &snap);
        let terms = effective_terms_version(&snap, now_ms());
        let mut scopes = BTreeMap::new();
        let mut seen = std::collections::BTreeSet::new();
        for a in &snap.accounts {
            let alias = self.0.alias("acct", &a.account_id);
            let Some(last) = events.latest.get(&alias) else {
                continue;
            };
            let scope = self.scope_from(&directory, &terms, a);
            if status(Some(last), Some(&scope)) == "approved" {
                for id in &scope.ledger_ids {
                    if !seen.insert(id.clone()) {
                        return Err(ApiError(StatusCode::CONFLICT, "overlapping_wallets"));
                    }
                }
            }
            scopes.insert(alias, scope);
        }
        let (seq, end, balances) = state.ledger.review_snapshot(seen.iter());
        let authorized: Vec<_> = scopes
            .values()
            .map(|s| (&s.alias, &s.binding, s.eligible))
            .collect();
        let epoch = self.0.tag(
            "epoch",
            &json!([
                seq,
                events.head,
                actor.id,
                format!("{:?}", actor.role),
                authorized
            ])
            .to_string(),
        );
        let cursor = |start: usize| {
            format!(
                "{start}.{}",
                self.0
                    .tag("page", &format!("{epoch}:{view}:{limit}:{start}"))
            )
        };
        let offset = if let Some(c) = &page.cursor {
            let n = c
                .split_once('.')
                .and_then(|(n, _)| n.parse::<usize>().ok())
                .ok_or(CONFLICT)?;
            if *c != cursor(n) {
                return Err(CONFLICT);
            }
            n
        } else {
            0
        };
        let start = |name: &str| if view == name { offset } else { 0 };
        let mut index = self.0.index.read();
        if !seen.is_empty() && index.offset != end {
            drop(index);
            let mut writer = self.0.index.write();
            writer.catch_up(&state.ledger, end)?;
            index = parking_lot::RwLockWriteGuard::downgrade(writer);
        }
        let mut accounts = vec![];
        let mut holds = vec![];
        let mut skip = start("holds");
        let mut totals = Totals {
            accounts: events.latest.len(),
            events: events.seq,
            ..Default::default()
        };
        for (position, (alias, e)) in events.latest.iter().enumerate() {
            let scope = scopes.get(alias);
            let status = status(Some(e), scope);
            let approved = status == "approved";
            let mut sums = [0i64; 4];
            let mut matched = true;
            if approved {
                totals.approved += 1;
                for id in &scope.ok_or(CONFLICT)?.ledger_ids {
                    let balance = balances.get(id);
                    if let Some(s) = balance {
                        for (total, n) in
                            sums.iter_mut()
                                .zip([s.balance, s.available, s.hold, s.pending])
                        {
                            *total = total.checked_add(n).ok_or(CONFLICT)?;
                        }
                    }
                    if !id.starts_with("consumer:") {
                        continue;
                    }
                    let expected = balance.map_or(0, |s| s.hold);
                    let Some(book) = index.books.get(id) else {
                        matched &= expected == 0;
                        continue;
                    };
                    matched &= book.matches(expected);
                    totals.holds += book.rows.len();
                    totals.open += book.open.len();
                    totals.released += book.released;
                    totals.captured += book.captured;
                    let take = (limit - holds.len()).min(book.rows.len().saturating_sub(skip));
                    if take > 0 {
                        let end = book.rows.len() - skip;
                        for h in book.rows[end - take..end].iter().rev() {
                            holds.push(json!({"account":alias,"trace":self.0.alias("tx",&h.id),
                                "points":h.points,"start":h.start,"expires":h.start.saturating_add(RESERVATION_TTL_MS),
                                "closed":h.closed,"status":h.status}));
                        }
                    }
                    skip = skip.saturating_sub(book.rows.len());
                }
                totals.available = totals.available.checked_add(sums[1]).ok_or(CONFLICT)?;
                totals.hold = totals.hold.checked_add(sums[2]).ok_or(CONFLICT)?;
                totals.pending = totals.pending.checked_add(sums[3]).ok_or(CONFLICT)?;
            }
            if (start("accounts")..start("accounts") + limit).contains(&position) {
                accounts.push(
                    json!({"account":alias,"revision":e.seq,"status":status,"consent":e.consent,
                    "approval":e.approval,"frozen":e.frozen,"reviewer":e.actor,
                    "balance":approved.then_some(sums[0]),"available":approved.then_some(sums[1]),
                    "hold":approved.then_some(sums[2]),"pending":approved.then_some(sums[3]),
                    "hold_check":approved.then_some(if matched{"matched"}else{"review"})}),
                );
            }
        }
        let history = self.0.page(&events, start("events"), limit)?;
        let total = match view {
            "accounts" => totals.accounts,
            "holds" => totals.holds,
            _ => usize::try_from(events.seq).map_err(|_| CONFLICT)?,
        };
        let next = (offset + limit < total).then(|| cursor(offset + limit));
        Ok(Json(
            json!({"at":now_ms(),"accounts":accounts,"holds":holds,"events":history,"totals":totals,
            "next":next,"view":view,"offset":offset,"limit":limit,"epoch":epoch,
            "audit":{"independent":self.0.witnessed(),"seq":events.seq,"head":hex::encode(events.head),"archives":events.archives.len()},
            "actor":self.0.alias("ops",&actor.id),"role":format!("{:?}",actor.role),
            "dispatch_enabled":false,"credit_enabled":false,"ledger_seq":seq}),
        ))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Page {
    view: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
}
#[derive(Default, Serialize)]
struct Totals {
    accounts: usize,
    approved: usize,
    events: u64,
    holds: usize,
    open: usize,
    released: usize,
    captured: usize,
    available: i64,
    hold: i64,
    pending: i64,
}

// Constructed only on demand in an opt-in Review. Nothing is added to WAL
// entries or the normal reservation/settlement write path.
#[derive(Default)]
pub(super) struct HoldIndex {
    offset: usize,
    books: std::collections::HashMap<String, Book>,
}
#[derive(Default)]
struct Book {
    rows: Vec<Hold>,
    open: std::collections::HashMap<String, usize>,
    outstanding: i128,
    open_total: i128,
    released: usize,
    captured: usize,
    duplicate: bool,
}
struct Hold {
    id: String,
    points: u64,
    start: u64,
    closed: Option<u64>,
    status: &'static str,
}
impl Book {
    fn matches(&self, expected: i64) -> bool {
        !self.duplicate
            && self.outstanding == i128::from(expected)
            && self.open_total == self.outstanding
    }
    fn apply(&mut self, e: &crate::LedgerEntry) {
        let points = e.amount.unsigned_abs();
        if e.kind == EntryKind::Reservation {
            self.outstanding += i128::from(points);
            self.open_total += i128::from(points);
            self.duplicate |= self
                .open
                .insert(e.event_id.clone(), self.rows.len())
                .is_some();
            self.rows.push(Hold {
                id: e.event_id.clone(),
                points,
                start: e.ts_ms,
                closed: None,
                status: "open",
            });
        } else {
            self.outstanding -= i128::from(points);
            // Capture may be followed by a release of the unused amount.
            if let Some(i) = self.open.remove(&e.event_id) {
                let row = &mut self.rows[i];
                self.open_total -= i128::from(row.points);
                row.closed = Some(e.ts_ms);
                row.status = if e.kind == EntryKind::Capture {
                    self.captured += 1;
                    "captured"
                } else {
                    self.released += 1;
                    "released"
                };
            }
        }
    }
}
impl HoldIndex {
    fn catch_up(&mut self, ledger: &crate::Ledger, end: usize) -> Result<(), ApiError> {
        if self.offset > end {
            return Err(CONFLICT);
        }
        while self.offset < end {
            let upto = (self.offset + 2048).min(end);
            ledger.review_chunk(self.offset, upto, |chunk| {
                for e in chunk {
                    if matches!(
                        e.kind,
                        EntryKind::Reservation | EntryKind::Capture | EntryKind::Release
                    ) {
                        self.books.entry(e.account_id.clone()).or_default().apply(e);
                    }
                }
            });
            self.offset = upto;
        }
        Ok(())
    }
}
