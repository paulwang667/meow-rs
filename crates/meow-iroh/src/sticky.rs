//! Sticky sessions: bind `(credential, session)` → edge for a sliding TTL
//! (spec §6.2). Sticky deliberately overrides least-inflight so a login/cart
//! flow keeps one exit IP across requests.
//!
//! Bindings are process-local to the gateway (one gateway owns its pool in
//! v1). A binding is refreshed on every hit (sliding window), expires after
//! `ttl` of inactivity, and is invalidated when its edge disconnects so a
//! dead exit is never silently reused. The store is lock-free for reads and
//! uses `DashMap`; expired entries are reaped lazily on access plus an
//! optional background task.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use dashmap::DashMap;
use iroh::EndpointId;
use smol_str::SmolStr;

/// `(credential, session)` sticky key.
pub type StickyKey = (SmolStr, SmolStr);

/// Read-only view of one sticky binding, for diagnostics / REST API.
///
/// `expires_in` is the *remaining* sliding TTL at snapshot time. Taking a
/// snapshot never refreshes the deadline — only a real routing lookup does.
#[derive(Debug, Clone)]
pub struct StickyBindingInfo {
    pub credential: SmolStr,
    pub session: SmolStr,
    pub edge: EndpointId,
    pub expires_in: Duration,
}

#[derive(Debug, Clone)]
struct Binding {
    edge: EndpointId,
    /// Sliding deadline: refreshed on every successful lookup.
    expires_at: Instant,
}

/// In-memory sticky binding table.
#[derive(Debug)]
pub struct StickyStore {
    bindings: DashMap<StickyKey, Binding>,
    ttl: Duration,
}

impl StickyStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            bindings: DashMap::new(),
            ttl,
        }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Look up a binding. Returns `None` when absent or expired; an expired
    /// entry is removed before returning. A hit refreshes the sliding TTL.
    pub fn get(&self, key: &StickyKey) -> Option<EndpointId> {
        let mut entry = self.bindings.get_mut(key)?;
        if entry.expires_at <= Instant::now() {
            drop(entry);
            self.bindings.remove(key);
            return None;
        }
        entry.expires_at = Instant::now() + self.ttl;
        Some(entry.edge)
    }

    /// Bind (or rebind) a key to an edge, resetting the TTL.
    pub fn bind(&self, key: StickyKey, edge: EndpointId) {
        self.bindings.insert(
            key,
            Binding {
                edge,
                expires_at: Instant::now() + self.ttl,
            },
        );
    }

    /// Remove a binding by key regardless of which edge it points at.
    pub fn remove(&self, key: &StickyKey) -> bool {
        self.bindings.remove(key).is_some()
    }

    /// Remove a specific binding when it points at a different edge — used
    /// when a rebind races with an older decision. Returns true if removed.
    pub fn remove_if_edge(&self, key: &StickyKey, edge: EndpointId) -> bool {
        match self.bindings.get(key) {
            Some(e) if e.edge == edge => {
                drop(e);
                self.bindings.remove(key).is_some()
            }
            _ => false,
        }
    }

    /// Invalidate every binding that points at `edge`. Called when that edge
    /// disconnects so a dead exit is never reused.
    pub fn invalidate_edge(&self, edge: EndpointId) {
        let stale: Vec<StickyKey> = self
            .bindings
            .iter()
            .filter(|e| e.value().edge == edge)
            .map(|e| e.key().clone())
            .collect();
        for key in stale {
            self.bindings.remove(&key);
        }
    }

    /// Drop all expired bindings. Cheap to call periodically; also fine to
    /// rely on lazy reaping in [`Self::get`] only.
    pub fn reap_expired(&self) -> usize {
        let now = Instant::now();
        let stale: Vec<StickyKey> = self
            .bindings
            .iter()
            .filter(|e| e.value().expires_at <= now)
            .map(|e| e.key().clone())
            .collect();
        for key in &stale {
            self.bindings.remove(key);
        }
        stale.len()
    }

    /// Read-only snapshot of live bindings, ordered by `(credential, session)`.
    /// Expired entries are skipped but not removed: diagnostics must not
    /// mutate routing state or extend a sliding deadline.
    pub fn snapshot(&self) -> Vec<StickyBindingInfo> {
        let now = Instant::now();
        let mut out: Vec<StickyBindingInfo> = self
            .bindings
            .iter()
            .filter_map(|entry| {
                let binding = entry.value();
                if binding.expires_at <= now {
                    return None;
                }
                let (credential, session) = entry.key();
                Some(StickyBindingInfo {
                    credential: credential.clone(),
                    session: session.clone(),
                    edge: binding.edge,
                    expires_in: binding.expires_at.duration_since(now),
                })
            })
            .collect();
        out.sort_by(|a, b| {
            a.credential
                .as_str()
                .cmp(b.credential.as_str())
                .then_with(|| a.session.as_str().cmp(b.session.as_str()))
        });
        out
    }

    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    /// Spawn a background reaper that removes expired bindings every `period`.
    /// The returned handle can be aborted on shutdown; dropping it detaches
    /// the task.
    pub fn spawn_reaper(store: &Arc<Self>, period: Duration) -> tokio::task::JoinHandle<()> {
        let store = Arc::clone(store);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(period);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                store.reap_expired();
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edge(b: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[b; 32]).public()
    }

    fn key(c: &str, s: &str) -> StickyKey {
        (SmolStr::from(c), SmolStr::from(s))
    }

    #[test]
    fn bind_and_get() {
        let store = StickyStore::new(Duration::from_secs(60));
        let k = key("acme", "s1");
        assert_eq!(store.get(&k), None);
        store.bind(k.clone(), edge(1));
        assert_eq!(store.get(&k), Some(edge(1)));
    }

    #[tokio::test(start_paused = true)]
    async fn ttl_expires_and_get_reaps() {
        let store = StickyStore::new(Duration::from_secs(10));
        let k = key("acme", "s1");
        store.bind(k.clone(), edge(1));
        tokio::time::advance(Duration::from_secs(11)).await;
        assert_eq!(store.get(&k), None);
        assert_eq!(store.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn hit_refreshes_sliding_ttl() {
        let store = StickyStore::new(Duration::from_secs(10));
        let k = key("acme", "s1");
        store.bind(k.clone(), edge(1));
        tokio::time::advance(Duration::from_secs(8)).await;
        assert_eq!(store.get(&k), Some(edge(1))); // refresh at t=8
        tokio::time::advance(Duration::from_secs(8)).await; // t=16, but deadline is 18
        assert_eq!(store.get(&k), Some(edge(1)));
        tokio::time::advance(Duration::from_secs(11)).await; // t=27 > 18
        assert_eq!(store.get(&k), None);
    }

    #[test]
    fn rebind_replaces_edge() {
        let store = StickyStore::new(Duration::from_secs(60));
        let k = key("acme", "s1");
        store.bind(k.clone(), edge(1));
        store.bind(k.clone(), edge(2));
        assert_eq!(store.get(&k), Some(edge(2)));
    }

    #[test]
    fn invalidate_edge_removes_all_its_bindings() {
        let store = StickyStore::new(Duration::from_secs(60));
        store.bind(key("a", "s1"), edge(1));
        store.bind(key("b", "s2"), edge(1));
        store.bind(key("c", "s3"), edge(2));
        store.invalidate_edge(edge(1));
        assert_eq!(store.get(&key("a", "s1")), None);
        assert_eq!(store.get(&key("b", "s2")), None);
        assert_eq!(store.get(&key("c", "s3")), Some(edge(2)));
    }

    #[test]
    fn remove_if_edge_guards_the_expected_edge() {
        let store = StickyStore::new(Duration::from_secs(60));
        let k = key("a", "s1");
        store.bind(k.clone(), edge(1));
        assert!(!store.remove_if_edge(&k, edge(2)));
        assert_eq!(store.get(&k), Some(edge(1)));
        assert!(store.remove_if_edge(&k, edge(1)));
        assert_eq!(store.get(&k), None);
    }

    #[tokio::test(start_paused = true)]
    async fn reap_expired_counts_only_expired() {
        let store = StickyStore::new(Duration::from_secs(5));
        store.bind(key("a", "s1"), edge(1));
        tokio::time::advance(Duration::from_secs(3)).await;
        store.bind(key("b", "s2"), edge(2));
        tokio::time::advance(Duration::from_secs(3)).await; // a expired, b alive
        assert_eq!(store.reap_expired(), 1);
        assert_eq!(store.len(), 1);
        assert_eq!(store.get(&key("b", "s2")), Some(edge(2)));
    }

    #[tokio::test(start_paused = true)]
    async fn snapshot_is_sorted_skips_expired_and_does_not_refresh_ttl() {
        let store = StickyStore::new(Duration::from_secs(10));
        store.bind(key("z", "s2"), edge(2));
        store.bind(key("a", "s9"), edge(1));
        store.bind(key("a", "s1"), edge(3));

        let first = store.snapshot();
        assert_eq!(first.len(), 3);
        assert_eq!(first[0].credential.as_str(), "a");
        assert_eq!(first[0].session.as_str(), "s1");
        assert_eq!(first[0].edge, edge(3));
        assert_eq!(first[2].credential.as_str(), "z");

        tokio::time::advance(Duration::from_secs(4)).await;
        let second = store.snapshot();
        assert_eq!(second.len(), 3);
        assert!(second[0].expires_in < first[0].expires_in);

        // A snapshot must never extend the sliding window: after 7 more
        // seconds (11s total, no lookups) every binding is gone.
        tokio::time::advance(Duration::from_secs(7)).await;
        assert!(store.snapshot().is_empty());
        assert_eq!(store.len(), 3, "snapshot must not reap either");
    }
}
