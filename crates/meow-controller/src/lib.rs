//! Production runtime for the meow cluster control plane and agent daemon.
//!
//! `meow-control-plane` is a library of tested control-plane capabilities;
//! this crate supplies the runnable processes, real BoringSSL HTTPS/mTLS
//! sockets, out-of-band secret injection, and periodic health/drift sweeps.
//!
//! - [`controller`]: assembles `AppState` and serves the REST API plus the
//!   CP-04 agent mTLS listener.
//! - [`agent_daemon`]: the resident agent process on an instance host.
//! - [`billing`]: optional P1 points ledger, RBAC API and sink injection.
//! - [`config`]: fail-closed JSON config with env/file secret references.
//! - [`tls_runtime`]: BoringSSL listeners, connectors and framed agent links.

pub mod agent_daemon;
pub mod billing;
pub mod config;
pub mod console;
pub mod controller;
pub mod network_snapshot;
pub mod portal;
pub mod tls_runtime;

use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
