//! Geo pilot protocol. No rates, balance or reservation fields.
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub const POLICY: &str = "geo-pilot-v1";
pub const V2_PATH: &str = "/api/v2/billing/ingest/edges/authorized";
pub const TTL_MS: u64 = 30_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoQuery {
    pub version: u8,
    pub gateway_id: String,
    pub nonce: String,
    pub credential_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoSnapshot {
    pub version: u8,
    pub policy_version: String,
    pub gateway_id: String,
    pub nonce: String,
    pub credential_hash: String,
    pub credential_tag: String,
    pub issued_ms: u64,
    pub expires_ms: u64,
    pub credit_enabled: bool,
    pub targets: Vec<SocketAddr>,
    pub edges: Vec<GeoLease>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoLease {
    pub edge_id: String,
    pub binding_version: u64,
    pub egress_epoch: String,
    pub evidence_id: String,
    pub country: String,
    pub family: u8,
    pub kind: String,
    /// Compare to the authenticated live HELLO address. Never publish via the portal.
    pub ip_digest: String,
    pub expires_ms: u64,
}

pub fn ip_digest(ip: std::net::IpAddr) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(ip.to_string().as_bytes()))
}

/// Correlate the controller's current credential with the gateway's locally
/// authenticated generation without including a reusable verifier in a URL.
pub fn credential_tag(nonce: &str, inbound_digest: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(
        Sha256::new()
            .chain_update(b"geo-pilot-v1\0")
            .chain_update(nonce)
            .chain_update(inbound_digest)
            .finalize(),
    )
}
