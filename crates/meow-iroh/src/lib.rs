//! iroh-backed residential edge tunnels for the meow-rs kernel.
//!
//! This crate is the single, feature-gated home for every iroh dependency.
//! It provides:
//! - [`gateway::IrohGateway`] — the shared gateway-side endpoint + edge registry,
//! - [`adapter::IrohAdapter`] — a meow `ProxyAdapter` outbound (`type: iroh`),
//! - [`edge`] — the lightweight agent run on NAT-ed residential desktops,
//! - [`wire`] — the `meow-edge/1` frame protocol,
//! - [`acl`] — the edge's mandatory local SSRF boundary.
//!
//! Design contract (spec `docs/specs/residential-edge-pool.md`): the gateway
//! never dials the destination. It forwards a request over an iroh stream to an
//! edge; the edge opens the real TCP connection from its own host, so the
//! destination sees the edge's residential IP.

pub mod acl;
pub mod adapter;
pub mod authorization;
pub mod billing;
pub mod breaker;
pub mod compliance;
pub mod conn;
pub mod control;
pub mod edge;
pub mod egress;
pub mod gateway;
pub mod geo;
pub mod observability;
pub mod onboarding;
pub mod pool;
pub mod relay;
pub mod remote_billing;
pub mod service;
pub mod sticky;
pub mod targeting;
pub mod transport;
pub mod wire;

pub use adapter::{
    adapter_by_name, all_adapters, register_adapter, shared_adapter, IrohAdapter,
    IrohAdapterConfig, SharedAdapter,
};
pub use authorization::{enforcement_enabled, is_edge_authorized, set_authorized_edges};
pub use billing::{
    credential_hash, edge_id_hex, BillingConn, BillingContext, ChannelBillingSink,
    BILLING_CHANNEL_CAPACITY,
};
pub use breaker::{BreakerConfig, BreakerInfo, BreakerPhase, EdgeBreaker};
pub use compliance::{
    blocked_domains_enabled, is_target_blocked, redact_url_userinfo, scan_plaintext_secret,
    set_blocked_domains, ConsentGate,
};
pub use conn::IrohStreamConn;
pub use control::{
    default_control_dir, read_status, send_command, ControlCommand, EdgeControl, EdgeStatus,
};
pub use edge::{
    endpoint_id_from_key, EdgeConfig, EdgeConfig as EdgeAgentConfig, EdgeTimeouts, StreamAdmission,
    StreamPermit,
};
pub use egress::{
    EgressProbe, EgressReportConfig, EgressReporterGuard, HttpEgressProbe, StaticEgressProbe,
    DEFAULT_EGRESS_URL,
};
pub use gateway::{
    gateway_global, hash_token, parse_endpoint_id, parse_secret_hex, set_global_gateway,
    AdmissionEntryInfo, EdgeAdmission, EdgeInfo, IrohGateway, SecretKeyBytes, TokenHash,
    GATEWAY_KEY_ENV,
};
pub use observability::{
    billing_sink, emit_auth_banned, mask_ip, new_trace_id, observability, observability_now_ms,
    set_billing_sink, ActiveStreamGuard, Alert, AlertKind, AlertRecord, AuditEvent, AuditView,
    DialOutcome, EgressObservation, MeterCounters, MeterInfo, Observability, QuotaConfig,
    QuotaDecision, RelayPolicy,
};
pub use onboarding::{
    edge_config_from_file, ensure_edge_identity, join_invite, load_edge_config_file,
    parse_invite_arg, save_edge_config_file, EdgeConfigFile, EDGE_CONFIG_VERSION,
};
pub use pool::{PoolBreakerInfo, PoolConfig, PoolStickyInfo, ResidentialPoolGroup};
pub use relay::{parse_relay_urls, relay_mode, relay_urls_from_env, RELAY_URLS_ENV};
pub use remote_billing::{
    global_stats as remote_billing_stats, install_from_env as install_remote_billing_from_env,
    RemoteBillingConfig, RemoteBillingSink, RemoteBillingStats,
};
pub use service::{
    install_edge_service, uninstall_edge_service, EDGE_SERVICE_LABEL, EDGE_SERVICE_TASK,
    EDGE_SERVICE_UNIT,
};
pub use sticky::{StickyBindingInfo, StickyStore};
pub use targeting::{parse_username, EdgeTags, Targeting};
pub use transport::{
    edge_transport_config, max_streams_from_env, parse_max_streams, transport_config,
    validate_max_streams, DEFAULT_MAX_BIDI_STREAMS, EDGE_MAX_STREAMS_ENV, EDGE_STREAM_HEADROOM,
    GATEWAY_MAX_STREAMS_ENV,
};
