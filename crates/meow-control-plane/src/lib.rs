//! External cluster control plane for fleets of meow instances.
//!
//! This crate implements the first delivery slice of
//! `docs/specs/cluster-control-plane.md`:
//! - **CP-01**: instance registry + health state machine (`registry`).
//! - **SEC-03**: RBAC and append-only audit (`rbac`, `audit`).
//!
//! The meow kernel is unchanged; the control plane is a standalone service
//! that talks to each instance's `external-controller` as an actuator.

pub mod audit;
pub mod rbac;
pub mod registry;
pub mod server;

pub use audit::{redact_json, AuditEntry, AuditLog, REDACTED};
pub use rbac::{hash_token, AuthError, AuthStore, Principal, Role, TokenHash};
pub use registry::{
    Heartbeat, Instance, InstanceRegistry, InstanceState, InstanceTags, RegisterInstance,
    SweepResult, Transport,
};
pub use server::{build_router, AppState, DEFAULT_HEARTBEAT_TTL_MS};
