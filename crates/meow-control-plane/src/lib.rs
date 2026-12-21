//! External cluster control plane for fleets of meow instances.
//!
//! Delivery slices of `docs/specs/cluster-control-plane.md`:
//! - **CP-01**: instance registry + health state machine (`registry`).
//! - **CP-02**: config center — templates, rendering, versions, canary
//!   rollout and rollback (`config`, `rollout`).
//! - **CP-03**: bulk operation engine — bounded fan-out, stop-on-error,
//!   per-instance results (`operation`).
//! - **SEC-03**: RBAC and append-only audit (`rbac`, `audit`).
//!
//! The meow kernel is unchanged; the control plane is a standalone service
//! that talks to each instance's `external-controller` as an actuator.

pub mod audit;
pub mod config;
pub mod operation;
pub mod rbac;
pub mod registry;
pub mod rollout;
pub mod server;

pub use audit::{redact_json, AuditEntry, AuditLog, REDACTED};
pub use config::{
    content_hash, diff, render, ConfigDiff, ConfigStore, ConfigTemplate, ConfigVersion,
    RenderContext, RenderError, SaveTemplate,
};
pub use operation::{
    OpOutcome, Operation, OperationAction, OperationActuator, OperationEngine, OperationRequest,
    OperationResult, OperationStatus, RecordingOperationActuator, MAX_CONCURRENCY,
};
pub use rbac::{hash_token, AuthError, AuthStore, Principal, Role, TokenHash};
pub use registry::{
    Heartbeat, Instance, InstanceRegistry, InstanceState, InstanceTags, RegisterInstance,
    SweepResult, Transport,
};
pub use rollout::{
    Actuator, ApplyResult, HealthProbe, InstanceResult, MaintenanceWindow, RecordingActuator,
    Rollout, RolloutEngine, RolloutError, RolloutStatus, RolloutStrategy,
};
pub use server::{build_router, AppState, DEFAULT_HEARTBEAT_TTL_MS};
