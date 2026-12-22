//! External cluster control plane for fleets of meow instances.
//!
//! Delivery slices of `docs/specs/cluster-control-plane.md`:
//! - **CP-01**: instance registry + health state machine (`registry`).
//! - **CP-02**: config center — templates, rendering, versions, canary
//!   rollout and rollback (`config`, `rollout`), with real HTTP distribution
//!   to each instance's kernel external-controller (`actuator`).
//! - **CP-03**: bulk operation engine — bounded fan-out, stop-on-error,
//!   per-instance results (`operation`), with real HTTP dispatch to each
//!   instance's kernel (`actuator::HttpOperationActuator`).
//! - **CP-04**: agent mode — outbound long-lived connection, multiplexed
//!   heartbeat/command/metrics channels, edge-held secrets (`agent`).
//! - **SEC-03**: RBAC and append-only audit (`rbac`, `audit`).
//! - **SEC-04**: transport-encryption configuration layer (`tls`) — HTTPS
//!   and agent mTLS config with fail-closed validation; the real BoringSSL
//!   listeners and mTLS connector live in `meow-controller`.
//! - **OBS-05**: control-plane alerting, config-drift detection and fleet
//!   aggregation (`observability`), with real config read-back via
//!   `GET /configs/hash` (`actuator::HttpConfigFetcher`) and real agent metrics
//!   from `/statistics` + `/connections` (`agent::MetricsCollector`,
//!   `actuator::HttpCommandExecutor`).
//!
//! The meow kernel is unchanged; the control plane is a standalone service
//! that talks to each instance's `external-controller` as an actuator.

pub mod actuator;
pub mod agent;
pub mod audit;
pub mod config;
pub mod observability;
pub mod operation;
pub mod ownership;
pub mod rbac;
pub mod registry;
pub mod rollout;
pub mod server;
pub mod tls;

pub use actuator::{
    EndpointResolver, HttpActuator, HttpCommandExecutor, HttpConfigFetcher, HttpOperationActuator,
    KernelEndpoint, RegistryEndpoints, StaticEndpoints, DEFAULT_KERNEL_TIMEOUT_MS,
};
pub use agent::{
    duplex, Agent, AgentError, AgentHeartbeat, AgentHub, AgentLink, AgentMessage, CommandExecutor,
    CommandOutcome, CommandRequest, CommandResponse, HelloFrame, MetricsCollector, MetricsFrame,
    RecordingCommandExecutor, TlsConfig,
};
pub use audit::{redact_json, AuditEntry, AuditLog, REDACTED};
pub use config::{
    content_hash, diff, render, ConfigDiff, ConfigStore, ConfigTemplate, ConfigVersion,
    RenderContext, RenderError, SaveTemplate,
};
pub use observability::{
    Alert, AlertKind, AlertLog, ConfigFetcher, ConfigSnapshot, Drift, DriftDetector,
    FleetAggregator, FleetNode, FleetSample, FleetTotals, RecordingConfigFetcher, Severity,
    FLEET_HISTORY_CAPACITY,
};
pub use operation::{
    OpOutcome, Operation, OperationAction, OperationActuator, OperationEngine, OperationRequest,
    OperationResult, OperationStatus, RecordingOperationActuator, MAX_CONCURRENCY,
};
pub use ownership::{
    EdgeOwnership, EdgeOwnershipStore, OwnershipAction, OwnershipError, OwnershipEvent,
    OwnershipSnapshot, CURRENT_AGREEMENT_VERSION, OWNERSHIP_SNAPSHOT_VERSION,
    SUPPORTED_AGREEMENT_VERSIONS,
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
pub use tls::{
    validate, AgentMtlsConfig, HttpsConfig, SecurityStore, TlsVersion, TransportSecurityConfig,
    TransportStatus,
};
