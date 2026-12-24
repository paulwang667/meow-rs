//! WAL group-commit behavior: concurrent ledger commits share one store
//! `append`/fsync, grouped frames replay correctly, and a failed append
//! poisons the ledger (fail-stop).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Duration;

use meow_billing::{
    consumer_account, BillingError, Ledger, LedgerEntry, LedgerStore, MemoryLedger,
};

const CRED: &str = "cred_grpcommit1";

struct CountingStore {
    inner: MemoryLedger,
    appends: Arc<AtomicUsize>,
    entries: Arc<AtomicUsize>,
    delay: Duration,
}

impl LedgerStore for CountingStore {
    fn append(&mut self, entries: &[LedgerEntry]) -> Result<(), BillingError> {
        self.appends.fetch_add(1, Ordering::SeqCst);
        self.entries.fetch_add(entries.len(), Ordering::SeqCst);
        std::thread::sleep(self.delay);
        self.inner.append(entries)
    }

    fn replay(&mut self) -> Result<Vec<LedgerEntry>, BillingError> {
        self.inner.replay()
    }
}

struct FailingStore;

impl LedgerStore for FailingStore {
    fn append(&mut self, _entries: &[LedgerEntry]) -> Result<(), BillingError> {
        Err(BillingError::Storage("disk full".into()))
    }

    fn replay(&mut self) -> Result<Vec<LedgerEntry>, BillingError> {
        Ok(Vec::new())
    }
}

#[test]
fn concurrent_commits_are_grouped_into_one_wal_append() {
    const N: usize = 8;
    let appends = Arc::new(AtomicUsize::new(0));
    let entries = Arc::new(AtomicUsize::new(0));
    let store = CountingStore {
        inner: MemoryLedger::default(),
        appends: Arc::clone(&appends),
        entries: Arc::clone(&entries),
        delay: Duration::from_millis(200),
    };
    let ledger = Arc::new(Ledger::with_store(Box::new(store)).unwrap());
    ledger
        .adjust(&consumer_account(CRED), 10_000, "initial grant", 1)
        .unwrap();
    let append_base = appends.load(Ordering::SeqCst);
    let entry_base = entries.load(Ordering::SeqCst);

    let barrier = Arc::new(Barrier::new(N));
    let handles: Vec<_> = (0..N)
        .map(|i| {
            let ledger = Arc::clone(&ledger);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                ledger
                    .reserve(&format!("trace-{i}"), CRED, 100, 100)
                    .unwrap();
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }

    let append_count = appends.load(Ordering::SeqCst) - append_base;
    assert_eq!(entries.load(Ordering::SeqCst) - entry_base, N);
    assert!(
        (1..=3).contains(&append_count),
        "expected {N} concurrent commits to share at most a few WAL appends, saw {append_count}"
    );
    let (_, snap) = ledger.account(&consumer_account(CRED)).unwrap();
    assert_eq!(snap.hold, 100 * N as i64);
}

#[test]
fn grouped_wal_frames_replay_after_restart() {
    const N: usize = 8;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.wal");
    {
        let ledger = Arc::new(Ledger::open(&path).unwrap());
        ledger
            .adjust(&consumer_account(CRED), 10_000, "initial grant", 1)
            .unwrap();
        let barrier = Arc::new(Barrier::new(N));
        let handles: Vec<_> = (0..N)
            .map(|i| {
                let ledger = Arc::clone(&ledger);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    ledger
                        .reserve(&format!("trace-{i}"), CRED, 100, 100)
                        .unwrap();
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
    }
    let reopened = Ledger::open(&path).unwrap();
    let (_, snap) = reopened.account(&consumer_account(CRED)).unwrap();
    assert_eq!(snap.hold, 100 * N as i64);
    for i in 0..N {
        assert!(reopened.reservation(&format!("trace-{i}")).is_some());
    }
    assert_eq!(reopened.counters().entries, 1 + N as u64);
}

#[test]
fn failed_wal_append_poisons_ledger_and_fails_callers() {
    let ledger = Ledger::with_store(Box::new(FailingStore)).unwrap();
    let grant = ledger.adjust(&consumer_account(CRED), 1000, "grant", 1);
    assert!(matches!(grant, Err(BillingError::Storage(_))));
    let reserve = ledger.reserve("trace-1", CRED, 100, 2);
    assert!(
        matches!(reserve, Err(BillingError::Storage(_))),
        "faulted ledger must reject later mutations"
    );
    let second = ledger.adjust(&consumer_account(CRED), 10, "again", 3);
    assert!(matches!(second, Err(BillingError::Storage(_))));
}
