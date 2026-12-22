//! P2-2: controller-driven edge authorization gate for pool selection.
//!
//! Unauthorized or revoked edges must never be dispatched. The controller is
//! the authority: in-process it pushes the active set after startup and after
//! every bind/revoke; a remote gateway polls
//! `GET /api/v1/billing/ingest/edges/authorized` from its remote billing
//! worker and updates this process-global set. Pool candidate selection
//! checks [`is_edge_authorized`] for every member.
//!
//! Enforcement is disabled (`None`) until a set is installed, preserving the
//! behavior of deployments that do not run the billing/ownership control
//! plane. Once a set has been installed, only listed edge ids are eligible;
//! a failed later poll keeps the last known set (availability without
//! silently re-admitting revoked edges).

use std::collections::HashSet;
use std::sync::{OnceLock, PoisonError, RwLock};

static AUTHORIZED_EDGES: OnceLock<RwLock<Option<HashSet<String>>>> = OnceLock::new();

fn cell() -> &'static RwLock<Option<HashSet<String>>> {
    AUTHORIZED_EDGES.get_or_init(|| RwLock::new(None))
}

/// Install the dispatchable edge set (`EndpointId` lowercase hex). Passing
/// `None` disables enforcement entirely.
pub fn set_authorized_edges(edges: Option<HashSet<String>>) {
    *cell().write().unwrap_or_else(PoisonError::into_inner) = edges;
}

/// Whether an authorization set is currently enforced.
pub fn enforcement_enabled() -> bool {
    cell()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .is_some()
}

/// Whether `edge_id` may be selected for a dial. Always true while no
/// controller set has been installed.
pub fn is_edge_authorized(edge_id: &str) -> bool {
    match cell()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
    {
        None => true,
        Some(edges) => edges.contains(edge_id),
    }
}

/// Serializes tests that mutate the process-global authorization set.
#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    fn lock() -> std::sync::MutexGuard<'static, ()> {
        TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[test]
    fn enforcement_is_off_until_a_set_is_installed() {
        let _guard = lock();
        set_authorized_edges(None);
        assert!(!enforcement_enabled());
        assert!(is_edge_authorized("anything"));
    }

    #[test]
    fn only_listed_edges_are_authorized_when_enforced() {
        let _guard = lock();
        let mut set = HashSet::new();
        set.insert("aa".into());
        set_authorized_edges(Some(set));
        assert!(enforcement_enabled());
        assert!(is_edge_authorized("aa"));
        assert!(!is_edge_authorized("bb"));

        // Clearing reinstates legacy permissive behavior for non-billing
        // deployments/tests.
        set_authorized_edges(None);
        assert!(is_edge_authorized("bb"));
    }
}
