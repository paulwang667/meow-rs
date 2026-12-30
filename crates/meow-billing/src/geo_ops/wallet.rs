use super::*;
use crate::{
    account_api::wallet_links, account_experience::account_accepts_effective_terms,
    consumer_account, provider_account, AccountState, EntryKind, UserAccount, RESERVATION_TTL_MS,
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
        let (owners, credentials) = wallet_links(state, snap, a);
        let ledger_ids = owners
            .iter()
            .map(|s| provider_account(s))
            .chain(credentials.keys().map(|s| consumer_account(s)))
            .collect();
        let mut versions = BTreeMap::new();
        for c in &snap.consumer_credentials {
            if credentials.contains_key(&c.credential_hash) {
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
            eligible: a.is_active()
                && account_accepts_effective_terms(snap, &a.account_id, now_ms()),
            ledger_ids,
        }
    }
    pub(super) fn overview(
        &self,
        state: &BillingApiState,
        actor: &BillingPrincipal,
    ) -> Result<Json<Value>, ApiError> {
        let events = self.0.events.lock();
        self.0.ready(&events)?;
        let snap = state.accounts.snapshot();
        let mut latest = BTreeMap::new();
        for e in events.iter() {
            latest.insert(e.account.clone(), e);
        }
        let mut scopes = BTreeMap::new();
        let mut seen = std::collections::BTreeSet::new();
        for a in &snap.accounts {
            if !latest.contains_key(&self.0.alias("acct", &a.account_id)) {
                continue;
            }
            let scope = self.scope(state, &snap, a);
            scopes.insert(scope.alias.clone(), scope);
        }
        let mut accounts = vec![];
        let mut holds = vec![];
        let seq = state.ledger.counters().seq;
        for (alias, e) in latest {
            let scope = scopes.get(&alias);
            let status = status(Some(e), scope);
            let mut row = json!({"account":alias,"revision":e.seq,"status":status,"consent":e.consent,
                "approval":e.approval,"frozen":e.frozen,"reviewer":e.actor,
                "balance":null,"hold":null,"pending":null,"available":null});
            if status == "approved" {
                let mut sums = [0i64; 4];
                let mut matched = true;
                for id in &scope.ok_or(CONFLICT)?.ledger_ids {
                    if !seen.insert(id) {
                        return Err(ApiError(StatusCode::CONFLICT, "overlapping_wallets"));
                    }
                    let mut expected_hold = 0;
                    if let Some((_, s)) = state.ledger.account(id) {
                        expected_hold = s.hold;
                        for (total, n) in
                            sums.iter_mut()
                                .zip([s.balance, s.available, s.hold, s.pending])
                        {
                            *total = total.checked_add(n).ok_or(CONFLICT)?;
                        }
                    }
                    if id.starts_with("consumer:") {
                        let mut outstanding = 0i128;
                        let mut open = BTreeMap::new();
                        for entry in state.ledger.entries(id, None, None) {
                            match entry.kind {
                                EntryKind::Reservation => {
                                    let trace = self.0.alias("tx", &entry.event_id);
                                    outstanding += i128::from(entry.amount.unsigned_abs());
                                    if open.insert(entry.event_id, holds.len()).is_some() {
                                        matched = false;
                                    }
                                    holds.push(json!({"trace":trace,"account":alias,"status":"open",
                                        "points":entry.amount.unsigned_abs(),"start":entry.ts_ms,
                                        "expires":entry.ts_ms.saturating_add(RESERVATION_TTL_MS),"closed":null}));
                                }
                                EntryKind::Capture | EntryKind::Release => {
                                    outstanding -= i128::from(entry.amount.unsigned_abs());
                                    if let Some(i) = open.remove(&entry.event_id) {
                                        holds[i]["status"] =
                                            json!(if entry.kind == EntryKind::Capture {
                                                "captured"
                                            } else {
                                                "released"
                                            });
                                        holds[i]["closed"] = json!(entry.ts_ms);
                                    }
                                }
                                _ => {}
                            }
                        }
                        let open_total: i128 = open
                            .values()
                            .map(|i| i128::from(holds[*i]["points"].as_u64().unwrap_or_default()))
                            .sum();
                        matched &=
                            outstanding == i128::from(expected_hold) && open_total == outstanding;
                    }
                }
                row["hold_check"] = json!(if matched { "matched" } else { "review" });
                for (k, n) in ["balance", "available", "hold", "pending"]
                    .into_iter()
                    .zip(sums)
                {
                    row[k] = json!(n);
                }
            }
            accounts.push(row);
        }
        if state.ledger.counters().seq != seq {
            return Err(CONFLICT);
        }
        holds.sort_by_key(|h| std::cmp::Reverse(h["start"].as_u64()));
        let history: Vec<_> = events
            .iter()
            .rev()
            .map(|event| json!({"event":event}))
            .collect();
        Ok(Json(
            json!({"at":now_ms(),"accounts":accounts,"holds":holds,"events":history,
            "actor":self.0.alias("ops",&actor.id),"role":format!("{:?}",actor.role),
            "dispatch_enabled":false,"credit_enabled":false,"ledger_seq":seq}),
        ))
    }
}
