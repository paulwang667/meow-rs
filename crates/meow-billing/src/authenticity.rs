//! P2-5 residential IP authenticity and compliance controls.
//!
//! Edges (via their gateway heartbeat) report the observed public egress IP.
//! The controller resolves `(ASN, network kind)` through a pluggable offline
//! [`IpClassifier`] — never an external lookup on the forwarding path — and
//! decides whether the edge is `eligible` for dispatch and provider credit.
//! Datacenter ASNs, proxy/VPN allocations, unclassified addresses and one IP
//! shared by multiple edges are rejected. Operators can manually review a
//! decision; every decision and restoration is appended to a redacted,
//! persisted history (IPs are masked to their /24 or /64 prefix).
//!
//! The same store holds the platform compliance policy: the versioned
//! acceptable-use terms that each edge must accept (revocable) and the target
//! domain blocklist pushed to gateways.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use serde::{Deserialize, Serialize};

/// Schema version of the durable authenticity snapshot.
pub const AUTHENTICITY_SNAPSHOT_VERSION: u32 = 1;
/// Current acceptable-use terms version.
pub const CURRENT_TERMS_VERSION: &str = "residential-use-v1";
/// Schema version of an offline network classification table file.
pub const NETWORK_TABLE_VERSION: u32 = 1;
/// Upper bound on blocked target domains.
pub const MAX_BLOCKED_DOMAINS: usize = 4096;

/// Network allocation class reported by the offline classifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkKind {
    Residential,
    Business,
    Datacenter,
    ProxyVpn,
    Unknown,
}

impl NetworkKind {
    /// Automated reason this allocation is not eligible for residential
    /// supply, if any.
    pub fn deny_reason(self) -> Option<IneligibilityReason> {
        match self {
            Self::Datacenter => Some(IneligibilityReason::DatacenterAsn),
            Self::ProxyVpn => Some(IneligibilityReason::ProxyVpn),
            Self::Unknown => Some(IneligibilityReason::UnclassifiedNetwork),
            Self::Residential | Self::Business => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Residential => "residential",
            Self::Business => "business",
            Self::Datacenter => "datacenter",
            Self::ProxyVpn => "proxy_vpn",
            Self::Unknown => "unknown",
        }
    }
}

/// Why an edge is currently marked `ineligible`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IneligibilityReason {
    DatacenterAsn,
    ProxyVpn,
    UnclassifiedNetwork,
    DuplicateEgress,
    TermsNotAccepted,
    ManualHold,
}

impl IneligibilityReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DatacenterAsn => "datacenter_asn",
            Self::ProxyVpn => "proxy_vpn",
            Self::UnclassifiedNetwork => "unclassified_network",
            Self::DuplicateEgress => "duplicate_egress",
            Self::TermsNotAccepted => "terms_not_accepted",
            Self::ManualHold => "manual_hold",
        }
    }
}

impl fmt::Display for IneligibilityReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Dispatch/credit status of an edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EligibilityStatus {
    Eligible,
    Ineligible,
}

impl EligibilityStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Eligible => "eligible",
            Self::Ineligible => "ineligible",
        }
    }
}

/// Result of classifying one egress IP through the offline directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpClassification {
    pub asn: Option<u32>,
    pub kind: NetworkKind,
}

impl Default for IpClassification {
    fn default() -> Self {
        Self {
            asn: None,
            kind: NetworkKind::Unknown,
        }
    }
}

/// Pluggable offline IP -> (ASN, network kind) resolver. Implementations must
/// be local and fast; the controller only calls it when an edge reports its
/// egress heartbeat, never on the forwarding or settlement hot path.
pub trait IpClassifier: Send + Sync {
    fn classify(&self, ip: IpAddr) -> IpClassification;
}

/// One prefix entry in the offline network table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkEntry {
    /// IPv4/IPv6 address or CIDR prefix, e.g. `203.0.113.0/24`.
    pub prefix: String,
    #[serde(default)]
    pub asn: Option<u32>,
    pub kind: NetworkKind,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkTableFile {
    version: u32,
    #[serde(default)]
    entries: Vec<NetworkEntry>,
}

#[derive(Debug, Clone, Copy)]
struct IpPrefix {
    network: IpAddr,
    len: u8,
}

impl IpPrefix {
    fn parse(input: &str) -> Result<Self, String> {
        let input = input.trim();
        let (addr_text, len_text) = match input.split_once('/') {
            Some((addr, len)) => (addr, Some(len)),
            None => (input, None),
        };
        let addr: IpAddr = addr_text
            .parse()
            .map_err(|_| format!("network prefix '{input}' is not a valid IP or CIDR"))?;
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let len = match len_text {
            Some(text) => text
                .parse::<u8>()
                .map_err(|_| format!("network prefix '{input}' has an invalid length"))?,
            None => max,
        };
        if len > max {
            return Err(format!(
                "network prefix '{input}' length exceeds {max} bits"
            ));
        }
        Ok(Self {
            network: mask_addr(addr, len),
            len,
        })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                mask_v4(u32::from(net), self.len) == mask_v4(u32::from(addr), self.len)
            }
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                mask_v6(u128::from(net), self.len) == mask_v6(u128::from(addr), self.len)
            }
            _ => false,
        }
    }
}

fn mask_v4(addr: u32, len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        addr & (u32::MAX << (32 - u32::from(len)))
    }
}

fn mask_v6(addr: u128, len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        addr & (u128::MAX << (128 - usize::from(len)))
    }
}

fn mask_addr(addr: IpAddr, len: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(mask_v4(u32::from(v4), len))),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(mask_v6(u128::from(v6), len))),
    }
}

/// Offline longest-prefix-match network directory. An address with no matching
/// prefix classifies as [`NetworkKind::Unknown`] (ineligible, manually
/// reviewable), so an empty/missing table fails closed rather than admitting
/// arbitrary addresses.
#[derive(Debug, Clone, Default)]
pub struct NetworkDirectory {
    entries: Vec<(IpPrefix, IpClassification)>,
}

impl NetworkDirectory {
    pub fn from_entries(entries: Vec<NetworkEntry>) -> Result<Self, String> {
        let mut parsed = Vec::with_capacity(entries.len());
        for entry in entries {
            let prefix = IpPrefix::parse(&entry.prefix)?;
            if entry.asn == Some(0) {
                return Err(format!(
                    "network prefix '{}' has an invalid ASN 0",
                    entry.prefix
                ));
            }
            parsed.push((
                prefix,
                IpClassification {
                    asn: entry.asn,
                    kind: entry.kind,
                },
            ));
        }
        parsed.sort_by_key(|a| std::cmp::Reverse(a.0.len));
        Ok(Self { entries: parsed })
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        let file: NetworkTableFile = serde_json::from_slice(bytes)
            .map_err(|e| format!("invalid network table JSON: {e}"))?;
        if file.version != NETWORK_TABLE_VERSION {
            return Err(format!(
                "unsupported network table version {} (expected {NETWORK_TABLE_VERSION})",
                file.version
            ));
        }
        Self::from_entries(file.entries)
    }
}

impl IpClassifier for NetworkDirectory {
    fn classify(&self, ip: IpAddr) -> IpClassification {
        self.entries
            .iter()
            .find(|(prefix, _)| prefix.contains(ip))
            .map_or_else(IpClassification::default, |(_, class)| *class)
    }
}

/// Durable compliance policy: verification toggle, acceptable-use terms
/// version and target domain blocklist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthenticityPolicy {
    pub require_verification: bool,
    pub terms_version: String,
    pub blocked_domains: BTreeSet<String>,
}

impl Default for AuthenticityPolicy {
    fn default() -> Self {
        Self {
            require_verification: true,
            terms_version: CURRENT_TERMS_VERSION.to_owned(),
            blocked_domains: BTreeSet::new(),
        }
    }
}

impl AuthenticityPolicy {
    /// Validate a canonical policy (terms syntax, normalized domains, bounds).
    pub fn validate(&self) -> Result<(), String> {
        validate_terms_version(&self.terms_version)?;
        if self.blocked_domains.len() > MAX_BLOCKED_DOMAINS {
            return Err(format!(
                "blocked_domains exceeds the limit of {MAX_BLOCKED_DOMAINS} entries"
            ));
        }
        for domain in &self.blocked_domains {
            let normalized = normalize_domain(domain)?;
            if &normalized != domain {
                return Err(format!(
                    "blocked domain '{domain}' must be normalized (lowercase, no trailing dot)"
                ));
            }
        }
        Ok(())
    }

    /// Normalize the blocked-domain set and validate the result.
    pub fn normalize(mut self) -> Result<Self, String> {
        let mut domains = BTreeSet::new();
        for domain in &self.blocked_domains {
            domains.insert(normalize_domain(domain)?);
        }
        if domains.len() > MAX_BLOCKED_DOMAINS {
            return Err(format!(
                "blocked_domains exceeds the limit of {MAX_BLOCKED_DOMAINS} entries"
            ));
        }
        self.blocked_domains = domains;
        self.validate()?;
        Ok(self)
    }
}

fn validate_terms_version(version: &str) -> Result<(), String> {
    if version.is_empty()
        || version.len() > 64
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        Err("terms_version must be 1..=64 characters of [A-Za-z0-9._-]".into())
    } else {
        Ok(())
    }
}

/// Normalize one blocked domain (lowercase, strip a trailing dot) and validate
/// its DNS labels. Wildcards, schemes, paths and ports are rejected.
fn normalize_domain(raw: &str) -> Result<String, String> {
    let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() || domain.len() > 253 {
        return Err(format!("blocked domain '{}' is invalid", raw.trim()));
    }
    for label in domain.split('.') {
        let bytes = label.as_bytes();
        let valid = !bytes.is_empty()
            && bytes.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-');
        if !valid {
            return Err(format!("blocked domain '{}' is invalid", raw.trim()));
        }
    }
    Ok(domain)
}

/// Whether `host` equals a blocked domain or is a subdomain of one.
pub fn host_matches_blocklist(host: &str, blocked: &BTreeSet<String>) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || blocked.is_empty() {
        return false;
    }
    let mut candidate = host.as_str();
    loop {
        if blocked.contains(candidate) {
            return true;
        }
        match candidate.split_once('.') {
            Some((_, rest)) if !rest.is_empty() => candidate = rest,
            _ => return false,
        }
    }
}

/// Mask an IP for views, history and audit: IPv4 keeps its /24, IPv6 its /64.
pub fn mask_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

fn mask_ip_str(raw: &str) -> String {
    raw.parse::<IpAddr>()
        .map_or_else(|_| "***".to_owned(), mask_ip)
}

fn validate_edge_id(edge_id: &str) -> Result<(), AuthenticityError> {
    if edge_id.len() == 64
        && edge_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(AuthenticityError::Invalid(
            "edge_id must be 64 lowercase hex characters".into(),
        ))
    }
}

fn validate_actor(actor: &str) -> Result<(), AuthenticityError> {
    if actor.trim().is_empty() || actor.len() > 128 || actor.chars().any(char::is_control) {
        Err(AuthenticityError::Invalid(
            "actor must be 1..=128 printable characters".into(),
        ))
    } else {
        Ok(())
    }
}

fn validate_reason(reason: &str) -> Result<(), AuthenticityError> {
    if reason.trim().is_empty() || reason.len() > 512 || reason.chars().any(char::is_control) {
        Err(AuthenticityError::Invalid(
            "reason must be 1..=512 printable characters".into(),
        ))
    } else {
        Ok(())
    }
}

/// Manual review decision recorded against the edge's current egress IP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManualOverride {
    pub status: EligibilityStatus,
    pub actor: String,
    pub reason: String,
    pub ts_ms: u64,
    /// Canonical raw IP the decision applies to. Internal/persisted only.
    pub egress_ip: String,
}

/// Redacted manual review view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManualOverrideView {
    pub status: EligibilityStatus,
    pub actor: String,
    pub reason: String,
    pub ts_ms: u64,
}

/// Internal persisted eligibility record (contains the raw egress IP for
/// duplicate detection; never returned by the API verbatim).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeEligibilityRecord {
    pub edge_id: String,
    pub egress_ip: String,
    pub asn: Option<u32>,
    pub network_kind: NetworkKind,
    pub status: EligibilityStatus,
    pub reasons: Vec<IneligibilityReason>,
    pub first_seen_ts_ms: u64,
    pub updated_ts_ms: u64,
    pub last_report_ts_ms: u64,
    pub report_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_override: Option<ManualOverride>,
}

/// Redacted public view of an edge eligibility record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeEligibilityView {
    pub edge_id: String,
    /// Masked egress IP (`203.0.113.0/24` or `2001:db8:1:2::/64`).
    pub egress_ip: String,
    pub asn: Option<u32>,
    pub network_kind: NetworkKind,
    pub status: EligibilityStatus,
    pub reasons: Vec<IneligibilityReason>,
    pub first_seen_ts_ms: u64,
    pub updated_ts_ms: u64,
    pub last_report_ts_ms: u64,
    pub report_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_override: Option<ManualOverrideView>,
}

fn record_view(record: &EdgeEligibilityRecord) -> EdgeEligibilityView {
    EdgeEligibilityView {
        edge_id: record.edge_id.clone(),
        egress_ip: mask_ip_str(&record.egress_ip),
        asn: record.asn,
        network_kind: record.network_kind,
        status: record.status,
        reasons: record.reasons.clone(),
        first_seen_ts_ms: record.first_seen_ts_ms,
        updated_ts_ms: record.updated_ts_ms,
        last_report_ts_ms: record.last_report_ts_ms,
        report_count: record.report_count,
        manual_override: record.manual_override.as_ref().map(|o| ManualOverrideView {
            status: o.status,
            actor: o.actor.clone(),
            reason: o.reason.clone(),
            ts_ms: o.ts_ms,
        }),
    }
}

/// One edge's acceptance of the acceptable-use terms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermsAcceptance {
    pub version: String,
    pub accepted_ts_ms: u64,
    pub accepted_by: String,
}

/// What caused an eligibility history entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EligibilityAction {
    Report,
    Reevaluate,
    Review,
    TermsAccept,
    TermsRevoke,
    PolicyUpdate,
}

impl EligibilityAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Report => "report",
            Self::Reevaluate => "reevaluate",
            Self::Review => "review",
            Self::TermsAccept => "terms_accept",
            Self::TermsRevoke => "terms_revoke",
            Self::PolicyUpdate => "policy_update",
        }
    }
}

/// Append-only, redacted eligibility decision history entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EligibilityEvent {
    pub seq: u64,
    pub ts_ms: u64,
    pub edge_id: String,
    pub actor: String,
    pub action: EligibilityAction,
    pub status: EligibilityStatus,
    pub reasons: Vec<IneligibilityReason>,
    pub asn: Option<u32>,
    pub network_kind: NetworkKind,
    /// Masked egress IP; raw addresses never enter history or audit records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Durable snapshot of the authenticity/compliance store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticitySnapshot {
    pub version: u32,
    pub policy: AuthenticityPolicy,
    #[serde(default)]
    pub records: Vec<EdgeEligibilityRecord>,
    #[serde(default)]
    pub terms: BTreeMap<String, TermsAcceptance>,
    #[serde(default)]
    pub history: Vec<EligibilityEvent>,
    pub next_seq: u64,
}

/// Validation/lookup failure from the authenticity store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticityError {
    Invalid(String),
    NotFound,
}

impl fmt::Display for AuthenticityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(msg) => f.write_str(msg),
            Self::NotFound => f.write_str("edge eligibility record not found"),
        }
    }
}

impl std::error::Error for AuthenticityError {}

struct Inner {
    policy: AuthenticityPolicy,
    records: BTreeMap<String, EdgeEligibilityRecord>,
    terms: BTreeMap<String, TermsAcceptance>,
    history: Vec<EligibilityEvent>,
    next_seq: u64,
}

/// Thread-safe edge authenticity, terms and compliance-policy store.
pub struct EdgeAuthenticityStore {
    inner: RwLock<Inner>,
    classifier: Arc<dyn IpClassifier>,
}

impl EdgeAuthenticityStore {
    /// Create a store with an offline classifier and initial policy. The
    /// policy is normalized and validated (invalid policy fails closed).
    pub fn new(
        classifier: Arc<dyn IpClassifier>,
        policy: AuthenticityPolicy,
    ) -> Result<Self, AuthenticityError> {
        let policy = policy.normalize().map_err(AuthenticityError::Invalid)?;
        Ok(Self {
            inner: RwLock::new(Inner {
                policy,
                records: BTreeMap::new(),
                terms: BTreeMap::new(),
                history: Vec::new(),
                next_seq: 1,
            }),
            classifier,
        })
    }

    /// Build a store with verification disabled, for legacy/P1-style
    /// deployments and tests that do not run the authenticity pipeline.
    pub fn permissive(classifier: Arc<dyn IpClassifier>) -> Self {
        let policy = AuthenticityPolicy {
            require_verification: false,
            ..AuthenticityPolicy::default()
        };
        Self::new(classifier, policy).expect("default authenticity policy is valid")
    }

    fn read(&self) -> RwLockReadGuard<'_, Inner> {
        self.inner.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Inner> {
        self.inner.write().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn policy(&self) -> AuthenticityPolicy {
        self.read().policy.clone()
    }

    pub fn terms(&self, edge_id: &str) -> Option<TermsAcceptance> {
        self.read().terms.get(edge_id).cloned()
    }

    pub fn unique_geo_ip(&self, edge_id: &str, ip: std::net::IpAddr) -> bool {
        let state = self.read();
        let mut same = state
            .records
            .values()
            .filter(|r| r.egress_ip.parse::<std::net::IpAddr>() == Ok(ip));
        same.next().is_some_and(|r| r.edge_id == edge_id) && same.next().is_none()
    }

    pub fn record(&self, edge_id: &str) -> Option<EdgeEligibilityView> {
        self.read().records.get(edge_id).map(record_view)
    }

    pub fn records(&self) -> Vec<EdgeEligibilityView> {
        self.read().records.values().map(record_view).collect()
    }

    pub fn history(&self, edge_id: Option<&str>) -> Vec<EligibilityEvent> {
        self.read()
            .history
            .iter()
            .filter(|e| edge_id.is_none_or(|id| e.edge_id == id))
            .cloned()
            .collect()
    }

    /// Whether the edge may currently be dispatched and credited. Until an
    /// edge reports, it is eligible only when verification is not required.
    pub fn is_eligible(&self, edge_id: &str) -> bool {
        let inner = self.read();
        match inner.records.get(edge_id) {
            Some(record) => record.status == EligibilityStatus::Eligible,
            None => !inner.policy.require_verification,
        }
    }

    pub fn snapshot(&self) -> AuthenticitySnapshot {
        let inner = self.read();
        AuthenticitySnapshot {
            version: AUTHENTICITY_SNAPSHOT_VERSION,
            policy: inner.policy.clone(),
            records: inner.records.values().cloned().collect(),
            terms: inner.terms.clone(),
            history: inner.history.clone(),
            next_seq: inner.next_seq,
        }
    }

    /// Restore a persisted snapshot, validating schema version, policy,
    /// identifiers, canonical IPs and history ordering. Any violation fails
    /// closed and leaves the store unchanged.
    pub fn restore(&self, snapshot: AuthenticitySnapshot) -> Result<(), AuthenticityError> {
        if snapshot.version != AUTHENTICITY_SNAPSHOT_VERSION {
            return Err(AuthenticityError::Invalid(format!(
                "unsupported authenticity snapshot version {}",
                snapshot.version
            )));
        }
        snapshot
            .policy
            .validate()
            .map_err(|e| AuthenticityError::Invalid(format!("invalid authenticity policy: {e}")))?;
        let mut records = BTreeMap::new();
        for record in &snapshot.records {
            validate_edge_id(&record.edge_id)?;
            let ip: IpAddr = record.egress_ip.parse().map_err(|_| {
                AuthenticityError::Invalid("snapshot has an invalid egress_ip".into())
            })?;
            if ip.to_string() != record.egress_ip {
                return Err(AuthenticityError::Invalid(
                    "snapshot egress_ip is not canonical".into(),
                ));
            }
            if record.asn == Some(0) {
                return Err(AuthenticityError::Invalid(
                    "snapshot has an invalid ASN 0".into(),
                ));
            }
            match record.status {
                EligibilityStatus::Eligible if !record.reasons.is_empty() => {
                    return Err(AuthenticityError::Invalid(
                        "eligible record must not carry ineligibility reasons".into(),
                    ));
                }
                EligibilityStatus::Ineligible if record.reasons.is_empty() => {
                    return Err(AuthenticityError::Invalid(
                        "ineligible record must carry a reason".into(),
                    ));
                }
                _ => {}
            }
            if let Some(over) = &record.manual_override {
                if over.egress_ip != record.egress_ip {
                    return Err(AuthenticityError::Invalid(
                        "manual override egress_ip does not match its record".into(),
                    ));
                }
                validate_actor(&over.actor)?;
                validate_reason(&over.reason)?;
            }
            if records
                .insert(record.edge_id.clone(), record.clone())
                .is_some()
            {
                return Err(AuthenticityError::Invalid(
                    "snapshot contains duplicate edge eligibility records".into(),
                ));
            }
        }
        for (edge_id, terms) in &snapshot.terms {
            validate_edge_id(edge_id)?;
            validate_terms_version(&terms.version)
                .map_err(|e| AuthenticityError::Invalid(format!("invalid terms snapshot: {e}")))?;
            validate_actor(&terms.accepted_by)?;
        }
        let mut last_seq = 0u64;
        for event in &snapshot.history {
            validate_edge_id(&event.edge_id)?;
            validate_actor(&event.actor)?;
            if event.seq == 0 || event.seq <= last_seq {
                return Err(AuthenticityError::Invalid(
                    "snapshot history seq must be strictly increasing".into(),
                ));
            }
            if event.status == EligibilityStatus::Ineligible && event.reasons.is_empty() {
                return Err(AuthenticityError::Invalid(
                    "snapshot history ineligible event must carry a reason".into(),
                ));
            }
            last_seq = event.seq;
        }
        if snapshot.next_seq <= last_seq {
            return Err(AuthenticityError::Invalid(
                "snapshot next_seq must exceed every history seq".into(),
            ));
        }
        let mut inner = self.write();
        *inner = Inner {
            policy: snapshot.policy,
            records,
            terms: snapshot.terms,
            history: snapshot.history,
            next_seq: snapshot.next_seq,
        };
        Ok(())
    }

    /// Apply an edge's egress heartbeat/IP report, resolve its network class,
    /// re-evaluate duplicate egress usage and record the decision.
    pub fn report(
        &self,
        edge_id: &str,
        egress_ip: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<EdgeEligibilityView, AuthenticityError> {
        validate_edge_id(edge_id)?;
        validate_actor(actor)?;
        let ip: IpAddr = egress_ip.trim().parse().map_err(|_| {
            AuthenticityError::Invalid("egress_ip must be a valid IP address".into())
        })?;
        let canonical = ip.to_string();
        let classification = self.classifier.classify(ip);

        let mut inner = self.write();
        let before = inner
            .records
            .get(edge_id)
            .map(|record| (record.egress_ip.clone(), record.asn, record.network_kind));
        let old_ip = before.as_ref().map(|(ip, _, _)| ip.clone());
        let first_report = before.is_none();
        {
            let record =
                inner
                    .records
                    .entry(edge_id.to_owned())
                    .or_insert_with(|| EdgeEligibilityRecord {
                        edge_id: edge_id.to_owned(),
                        egress_ip: canonical.clone(),
                        asn: classification.asn,
                        network_kind: classification.kind,
                        status: EligibilityStatus::Ineligible,
                        reasons: Vec::new(),
                        first_seen_ts_ms: ts_ms,
                        updated_ts_ms: ts_ms,
                        last_report_ts_ms: ts_ms,
                        report_count: 0,
                        manual_override: None,
                    });
            record.egress_ip.clone_from(&canonical);
            record.asn = classification.asn;
            record.network_kind = classification.kind;
            record.last_report_ts_ms = ts_ms;
            record.report_count = record.report_count.saturating_add(1);
            record.updated_ts_ms = ts_ms;
            if record
                .manual_override
                .as_ref()
                .is_some_and(|over| over.egress_ip != canonical)
            {
                record.manual_override = None;
            }
        }
        let mut affected = BTreeSet::new();
        affected.insert(edge_id.to_owned());
        for record in inner.records.values() {
            if record.egress_ip == canonical
                || old_ip
                    .as_deref()
                    .is_some_and(|old| old != canonical && record.egress_ip == old)
            {
                affected.insert(record.edge_id.clone());
            }
        }
        let changed: BTreeSet<String> = recompute_affected(&mut inner, &affected, ts_ms)
            .into_iter()
            .collect();
        let reported_changed = first_report
            || changed.contains(edge_id)
            || before.as_ref().is_some_and(|(old, asn, kind)| {
                old != &canonical || *asn != classification.asn || *kind != classification.kind
            });
        if reported_changed {
            push_event(
                &mut inner,
                ts_ms,
                edge_id,
                actor,
                EligibilityAction::Report,
                None,
            );
        }
        for id in changed {
            if id != edge_id {
                push_event(
                    &mut inner,
                    ts_ms,
                    &id,
                    actor,
                    EligibilityAction::Reevaluate,
                    Some(format!("shared egress ip changed by {edge_id}")),
                );
            }
        }
        let view = inner
            .records
            .get(edge_id)
            .map(record_view)
            .ok_or(AuthenticityError::NotFound)?;
        Ok(view)
    }

    /// Manual review decision for an edge's current egress IP. `eligible`
    /// restores a misjudged edge (overrides automated network/duplicate/terms
    /// checks); `ineligible` holds it. A later report from a different IP
    /// clears the override and re-evaluates automatically; terms revocation
    /// and a terms-version change also clear a prior restore.
    pub fn review(
        &self,
        edge_id: &str,
        decision: EligibilityStatus,
        reason: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<EdgeEligibilityView, AuthenticityError> {
        validate_edge_id(edge_id)?;
        validate_actor(actor)?;
        validate_reason(reason)?;
        let mut inner = self.write();
        let current_ip = inner
            .records
            .get(edge_id)
            .map(|record| record.egress_ip.clone())
            .ok_or(AuthenticityError::NotFound)?;
        {
            let record = inner
                .records
                .get_mut(edge_id)
                .ok_or(AuthenticityError::NotFound)?;
            record.manual_override = Some(ManualOverride {
                status: decision,
                actor: actor.to_owned(),
                reason: reason.to_owned(),
                ts_ms,
                egress_ip: current_ip,
            });
            record.updated_ts_ms = ts_ms;
        }
        let affected = BTreeSet::from([edge_id.to_owned()]);
        let _ = recompute_affected(&mut inner, &affected, ts_ms);
        push_event(
            &mut inner,
            ts_ms,
            edge_id,
            actor,
            EligibilityAction::Review,
            Some(reason.to_owned()),
        );
        let view = inner
            .records
            .get(edge_id)
            .map(record_view)
            .ok_or(AuthenticityError::NotFound)?;
        Ok(view)
    }

    /// Record the edge's acceptance of the current acceptable-use terms.
    pub fn accept_terms(
        &self,
        edge_id: &str,
        version: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<TermsAcceptance, AuthenticityError> {
        validate_edge_id(edge_id)?;
        validate_actor(actor)?;
        validate_terms_version(version).map_err(AuthenticityError::Invalid)?;
        let mut inner = self.write();
        if version != inner.policy.terms_version {
            return Err(AuthenticityError::Invalid(
                "terms version must match the current policy terms_version".into(),
            ));
        }
        let acceptance = TermsAcceptance {
            version: version.to_owned(),
            accepted_ts_ms: ts_ms,
            accepted_by: actor.to_owned(),
        };
        inner.terms.insert(edge_id.to_owned(), acceptance.clone());
        if inner.records.contains_key(edge_id) {
            let affected = BTreeSet::from([edge_id.to_owned()]);
            let _ = recompute_affected(&mut inner, &affected, ts_ms);
            push_event(
                &mut inner,
                ts_ms,
                edge_id,
                actor,
                EligibilityAction::TermsAccept,
                Some(format!("terms {version}")),
            );
        }
        Ok(acceptance)
    }

    /// Revoke an edge's terms acceptance. Revocation is immediate: any manual
    /// restore for the edge is cleared and the edge becomes ineligible while
    /// verification is required.
    pub fn revoke_terms(
        &self,
        edge_id: &str,
        actor: &str,
        reason: &str,
        ts_ms: u64,
    ) -> Result<TermsAcceptance, AuthenticityError> {
        validate_edge_id(edge_id)?;
        validate_actor(actor)?;
        validate_reason(reason)?;
        let mut inner = self.write();
        let removed = inner
            .terms
            .remove(edge_id)
            .ok_or(AuthenticityError::NotFound)?;
        if let Some(record) = inner.records.get_mut(edge_id) {
            record.manual_override = None;
            record.updated_ts_ms = ts_ms;
        }
        if inner.records.contains_key(edge_id) {
            let affected = BTreeSet::from([edge_id.to_owned()]);
            let _ = recompute_affected(&mut inner, &affected, ts_ms);
            push_event(
                &mut inner,
                ts_ms,
                edge_id,
                actor,
                EligibilityAction::TermsRevoke,
                Some(reason.to_owned()),
            );
        }
        Ok(removed)
    }

    /// Replace the compliance policy (verification toggle, terms version and
    /// blocked domains). Changing `terms_version` invalidates earlier
    /// acceptances and clears prior manual restores; affected decisions are
    /// appended to history.
    pub fn set_policy(
        &self,
        policy: AuthenticityPolicy,
        actor: &str,
        ts_ms: u64,
    ) -> Result<AuthenticityPolicy, AuthenticityError> {
        validate_actor(actor)?;
        let normalized = policy.normalize().map_err(AuthenticityError::Invalid)?;
        let mut inner = self.write();
        let terms_changed = normalized.terms_version != inner.policy.terms_version;
        inner.policy = normalized.clone();
        if terms_changed {
            for record in inner.records.values_mut() {
                if record
                    .manual_override
                    .as_ref()
                    .is_some_and(|over| over.status == EligibilityStatus::Eligible)
                {
                    record.manual_override = None;
                }
            }
        }
        let all: BTreeSet<String> = inner.records.keys().cloned().collect();
        let changed = recompute_affected(&mut inner, &all, ts_ms);
        let detail = format!("terms_version={}", normalized.terms_version);
        for edge_id in changed {
            push_event(
                &mut inner,
                ts_ms,
                &edge_id,
                actor,
                EligibilityAction::PolicyUpdate,
                Some(detail.clone()),
            );
        }
        Ok(normalized)
    }

    /// Ineligible intervals `[from, until)` for `edge_id` derived from the
    /// decision history. Under `require_verification` an edge with no history
    /// is ineligible from timestamp 0 until its first eligible decision.
    pub fn ineligible_spans(&self, edge_id: &str) -> Vec<(u64, Option<u64>)> {
        let inner = self.read();
        let mut current = if inner.policy.require_verification {
            EligibilityStatus::Ineligible
        } else {
            EligibilityStatus::Eligible
        };
        let mut last_ts = 0u64;
        let mut start = 0u64;
        let mut spans = Vec::new();
        for event in inner.history.iter().filter(|e| e.edge_id == edge_id) {
            let ts = event.ts_ms.max(last_ts);
            last_ts = ts;
            if event.status != current {
                if current == EligibilityStatus::Ineligible {
                    spans.push((start, Some(ts)));
                } else if event.status == EligibilityStatus::Ineligible {
                    start = ts;
                }
                current = event.status;
            }
        }
        if current == EligibilityStatus::Ineligible {
            spans.push((start, None));
        }
        spans
    }
}

fn terms_satisfied(inner: &Inner, edge_id: &str) -> bool {
    inner
        .terms
        .get(edge_id)
        .is_some_and(|terms| terms.version == inner.policy.terms_version)
}

fn auto_state(
    inner: &Inner,
    record: &EdgeEligibilityRecord,
    ip_counts: &HashMap<String, usize>,
) -> (EligibilityStatus, Vec<IneligibilityReason>) {
    if let Some(over) = &record.manual_override {
        if over.egress_ip == record.egress_ip {
            return match over.status {
                EligibilityStatus::Eligible => (EligibilityStatus::Eligible, Vec::new()),
                EligibilityStatus::Ineligible => (
                    EligibilityStatus::Ineligible,
                    vec![IneligibilityReason::ManualHold],
                ),
            };
        }
    }
    let mut reasons = Vec::new();
    if inner.policy.require_verification && !terms_satisfied(inner, &record.edge_id) {
        reasons.push(IneligibilityReason::TermsNotAccepted);
    }
    if let Some(reason) = record.network_kind.deny_reason() {
        reasons.push(reason);
    }
    if ip_counts.get(&record.egress_ip).copied().unwrap_or(0) > 1 {
        reasons.push(IneligibilityReason::DuplicateEgress);
    }
    let status = if reasons.is_empty() {
        EligibilityStatus::Eligible
    } else {
        EligibilityStatus::Ineligible
    };
    (status, reasons)
}

fn recompute_affected(inner: &mut Inner, edges: &BTreeSet<String>, ts_ms: u64) -> Vec<String> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for record in inner.records.values() {
        *counts.entry(record.egress_ip.clone()).or_insert(0) += 1;
    }
    let mut updates = Vec::new();
    for edge_id in edges {
        let Some(record) = inner.records.get(edge_id) else {
            continue;
        };
        let (status, reasons) = auto_state(inner, record, &counts);
        if status != record.status || reasons != record.reasons {
            updates.push((edge_id.clone(), status, reasons));
        }
    }
    let mut changed = Vec::new();
    for (edge_id, status, reasons) in updates {
        if let Some(record) = inner.records.get_mut(&edge_id) {
            record.status = status;
            record.reasons = reasons;
            record.updated_ts_ms = ts_ms.max(record.updated_ts_ms);
            changed.push(edge_id);
        }
    }
    changed
}

fn push_event(
    inner: &mut Inner,
    ts_ms: u64,
    edge_id: &str,
    actor: &str,
    action: EligibilityAction,
    detail: Option<String>,
) {
    let Some(record) = inner.records.get(edge_id) else {
        return;
    };
    let status = record.status;
    let reasons = record.reasons.clone();
    let asn = record.asn;
    let network_kind = record.network_kind;
    let egress_ip = Some(mask_ip_str(&record.egress_ip));
    let seq = inner.next_seq;
    inner.next_seq += 1;
    inner.history.push(EligibilityEvent {
        seq,
        ts_ms,
        edge_id: edge_id.to_owned(),
        actor: actor.to_owned(),
        action,
        status,
        reasons,
        asn,
        network_kind,
        egress_ip,
        detail,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const EDGE_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const EDGE_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const EDGE_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const EDGE_D: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    fn directory() -> Arc<dyn IpClassifier> {
        let entries = vec![
            NetworkEntry {
                prefix: "203.0.113.0/24".into(),
                asn: Some(64500),
                kind: NetworkKind::Residential,
            },
            NetworkEntry {
                prefix: "203.0.113.128/25".into(),
                asn: Some(64501),
                kind: NetworkKind::Datacenter,
            },
            NetworkEntry {
                prefix: "198.51.100.0/24".into(),
                asn: Some(64502),
                kind: NetworkKind::ProxyVpn,
            },
            NetworkEntry {
                prefix: "2001:db8:1:2::/64".into(),
                asn: Some(64503),
                kind: NetworkKind::Residential,
            },
        ];
        Arc::new(NetworkDirectory::from_entries(entries).unwrap())
    }

    fn strict_store() -> EdgeAuthenticityStore {
        EdgeAuthenticityStore::new(directory(), AuthenticityPolicy::default()).unwrap()
    }

    fn accept_current(store: &EdgeAuthenticityStore, edge: &str, ts: u64) {
        store
            .accept_terms(edge, CURRENT_TERMS_VERSION, "op", ts)
            .unwrap();
    }

    #[test]
    fn network_directory_longest_prefix_and_unknown() {
        let dir = NetworkDirectory::from_entries(vec![
            NetworkEntry {
                prefix: "203.0.113.0/24".into(),
                asn: Some(64500),
                kind: NetworkKind::Residential,
            },
            NetworkEntry {
                prefix: "203.0.113.128/25".into(),
                asn: Some(64501),
                kind: NetworkKind::Datacenter,
            },
        ])
        .unwrap();
        let low: IpAddr = "203.0.113.10".parse().unwrap();
        let high: IpAddr = "203.0.113.200".parse().unwrap();
        let other: IpAddr = "8.8.8.8".parse().unwrap();
        assert_eq!(
            dir.classify(low),
            IpClassification {
                asn: Some(64500),
                kind: NetworkKind::Residential
            }
        );
        assert_eq!(
            dir.classify(high),
            IpClassification {
                asn: Some(64501),
                kind: NetworkKind::Datacenter
            }
        );
        assert_eq!(dir.classify(other), IpClassification::default());
        assert!(IpPrefix::parse("203.0.113.0/33").is_err());
        let json = br#"{"version":1,"entries":[{"prefix":"192.0.2.0/24","asn":64510,"kind":"residential"}]}"#;
        let loaded = NetworkDirectory::from_json(json).unwrap();
        let ip: IpAddr = "192.0.2.5".parse().unwrap();
        assert_eq!(loaded.classify(ip).asn, Some(64510));
        assert!(NetworkDirectory::from_json(br#"{"version":9,"entries":[]}"#).is_err());
    }

    #[test]
    fn report_rejects_datacenter_proxy_and_duplicate_egress() {
        let store = strict_store();
        accept_current(&store, EDGE_A, 10);
        accept_current(&store, EDGE_B, 10);
        // First edge is eligible once terms are accepted.
        let a = store.report(EDGE_A, "203.0.113.7", "gw", 100).unwrap();
        assert_eq!(a.status, EligibilityStatus::Eligible);
        assert!(a.reasons.is_empty());
        assert_eq!(a.egress_ip, "203.0.113.0/24");
        assert_eq!(a.asn, Some(64500));

        // Second edge sharing the same exit IP makes both ineligible.
        let b = store.report(EDGE_B, "203.0.113.7", "gw", 200).unwrap();
        assert_eq!(b.status, EligibilityStatus::Ineligible);
        assert_eq!(b.reasons, vec![IneligibilityReason::DuplicateEgress]);
        let a_after = store.record(EDGE_A).unwrap();
        assert_eq!(a_after.status, EligibilityStatus::Ineligible);
        assert_eq!(a_after.reasons, vec![IneligibilityReason::DuplicateEgress]);
        assert!(!store.is_eligible(EDGE_A));

        // Moving B to a unique residential IP clears both duplicate flags.
        let b_moved = store.report(EDGE_B, "203.0.113.8", "gw", 300).unwrap();
        assert_eq!(b_moved.status, EligibilityStatus::Eligible);
        assert_eq!(
            store.record(EDGE_A).unwrap().status,
            EligibilityStatus::Eligible
        );

        // Datacenter and proxy/VPN allocations are rejected. The datacenter
        // edge gets manual terms acceptance first so only the network reason
        // remains.
        accept_current(&store, EDGE_C, 10);
        let c = store.report(EDGE_C, "203.0.113.200", "gw", 400).unwrap();
        assert_eq!(c.status, EligibilityStatus::Ineligible);
        assert_eq!(c.reasons, vec![IneligibilityReason::DatacenterAsn]);
        let d = store.report(EDGE_D, "198.51.100.9", "gw", 500).unwrap();
        assert_eq!(d.status, EligibilityStatus::Ineligible);
        assert_eq!(
            d.reasons,
            vec![
                IneligibilityReason::TermsNotAccepted,
                IneligibilityReason::ProxyVpn
            ]
        );
        let history = store.history(Some(EDGE_A));
        assert!(history
            .iter()
            .any(|e| e.action == EligibilityAction::Reevaluate
                && e.reasons == vec![IneligibilityReason::DuplicateEgress]));
        assert!(history
            .iter()
            .all(|e| e.egress_ip.as_deref() == Some("203.0.113.0/24")));
    }

    #[test]
    fn manual_review_restores_and_holds_with_redacted_history() {
        let store = strict_store();
        accept_current(&store, EDGE_A, 10);
        let reported = store.report(EDGE_A, "203.0.113.200", "gw", 100).unwrap();
        assert_eq!(reported.status, EligibilityStatus::Ineligible);
        let restored = store
            .review(
                EDGE_A,
                EligibilityStatus::Eligible,
                "ISP confirmed residential line",
                "admin-1",
                200,
            )
            .unwrap();
        assert_eq!(restored.status, EligibilityStatus::Eligible);
        assert!(restored.reasons.is_empty());
        let over = restored.manual_override.as_ref().unwrap();
        assert_eq!(over.status, EligibilityStatus::Eligible);
        assert_eq!(over.actor, "admin-1");

        // Same-IP heartbeat keeps the manual restore.
        let heartbeat = store.report(EDGE_A, "203.0.113.200", "gw", 300).unwrap();
        assert_eq!(heartbeat.status, EligibilityStatus::Eligible);
        // A new IP clears the override and re-evaluates automatically.
        let moved = store.report(EDGE_A, "203.0.113.10", "gw", 400).unwrap();
        assert_eq!(moved.status, EligibilityStatus::Eligible);
        assert!(moved.manual_override.is_none());

        // Explicit manual hold wins even for a clean residential address.
        let held = store
            .review(
                EDGE_A,
                EligibilityStatus::Ineligible,
                "abuse investigation",
                "admin-1",
                500,
            )
            .unwrap();
        assert_eq!(held.status, EligibilityStatus::Ineligible);
        assert_eq!(held.reasons, vec![IneligibilityReason::ManualHold]);

        // History and views carry only masked addresses.
        let rendered = serde_json::to_string(&store.history(None)).unwrap();
        assert!(!rendered.contains("203.0.113.200"));
        assert!(!rendered.contains("203.0.113.10"));
        assert!(rendered.contains("203.0.113.0/24"));
        assert!(store
            .history(Some(EDGE_A))
            .iter()
            .any(|e| e.action == EligibilityAction::Review
                && e.detail.as_deref() == Some("ISP confirmed residential line")));
    }

    #[test]
    fn terms_are_versioned_required_and_revocable() {
        let store = strict_store();
        let reported = store.report(EDGE_A, "203.0.113.10", "gw", 100).unwrap();
        assert_eq!(
            reported.reasons,
            vec![IneligibilityReason::TermsNotAccepted]
        );
        assert!(store
            .accept_terms(EDGE_A, "residential-use-v2", "op", 110)
            .is_err());
        accept_current(&store, EDGE_A, 120);
        assert_eq!(
            store.record(EDGE_A).unwrap().status,
            EligibilityStatus::Eligible
        );

        let removed = store
            .revoke_terms(EDGE_A, "admin-1", "policy review", 130)
            .unwrap();
        assert_eq!(removed.version, CURRENT_TERMS_VERSION);
        assert_eq!(
            store.record(EDGE_A).unwrap().status,
            EligibilityStatus::Ineligible
        );
        assert_eq!(
            store.record(EDGE_A).unwrap().reasons,
            vec![IneligibilityReason::TermsNotAccepted]
        );
        assert!(store.revoke_terms(EDGE_A, "admin-1", "again", 140).is_err());

        // Accepting the current terms restores eligibility; a policy version
        // bump invalidates prior acceptance until re-accepted.
        accept_current(&store, EDGE_A, 150);
        assert!(store.is_eligible(EDGE_A));
        let policy = AuthenticityPolicy {
            require_verification: true,
            terms_version: "residential-use-v2".into(),
            blocked_domains: BTreeSet::new(),
        };
        let updated = store.set_policy(policy, "admin-1", 160).unwrap();
        assert_eq!(updated.terms_version, "residential-use-v2");
        assert_eq!(
            store.record(EDGE_A).unwrap().reasons,
            vec![IneligibilityReason::TermsNotAccepted]
        );
        store
            .accept_terms(EDGE_A, "residential-use-v2", "op", 170)
            .unwrap();
        assert!(store.is_eligible(EDGE_A));
    }

    #[test]
    fn terms_revocation_trumps_manual_restore() {
        let store = strict_store();
        accept_current(&store, EDGE_A, 10);
        store.report(EDGE_A, "203.0.113.200", "gw", 100).unwrap();
        store
            .review(
                EDGE_A,
                EligibilityStatus::Eligible,
                "misclassification",
                "admin-1",
                200,
            )
            .unwrap();
        assert!(store.is_eligible(EDGE_A));
        store
            .revoke_terms(EDGE_A, "admin-1", "consent withdrawn", 300)
            .unwrap();
        let record = store.record(EDGE_A).unwrap();
        assert_eq!(record.status, EligibilityStatus::Ineligible);
        assert!(record.manual_override.is_none());
        assert!(record
            .reasons
            .contains(&IneligibilityReason::TermsNotAccepted));
        assert!(record.reasons.contains(&IneligibilityReason::DatacenterAsn));
    }

    #[test]
    fn policy_normalizes_domains_and_matches_suffixes() {
        let policy = AuthenticityPolicy {
            require_verification: true,
            terms_version: CURRENT_TERMS_VERSION.into(),
            blocked_domains: BTreeSet::from(["Example.COM.".to_owned(), "bank.example".to_owned()]),
        }
        .normalize()
        .unwrap();
        assert!(policy.blocked_domains.contains("example.com"));
        assert!(host_matches_blocklist(
            "api.example.com",
            &policy.blocked_domains
        ));
        assert!(host_matches_blocklist(
            "EXAMPLE.com.",
            &policy.blocked_domains
        ));
        assert!(host_matches_blocklist(
            "online.bank.example",
            &policy.blocked_domains
        ));
        assert!(!host_matches_blocklist(
            "notexample.com",
            &policy.blocked_domains
        ));
        for bad in [
            "https://example.com",
            "*.example.com",
            "a..b",
            "-bad.com",
            "exa mple.com",
        ] {
            assert!(normalize_domain(bad).is_err(), "{bad} should be rejected");
        }
        let store = strict_store();
        let rejected = store.set_policy(
            AuthenticityPolicy {
                require_verification: true,
                terms_version: CURRENT_TERMS_VERSION.into(),
                blocked_domains: BTreeSet::from(["https://example.com".to_owned()]),
            },
            "admin-1",
            10,
        );
        assert!(matches!(rejected, Err(AuthenticityError::Invalid(_))));
        let good = store
            .set_policy(
                AuthenticityPolicy {
                    require_verification: true,
                    terms_version: CURRENT_TERMS_VERSION.into(),
                    blocked_domains: BTreeSet::from(["Example.COM.".to_owned()]),
                },
                "admin-1",
                11,
            )
            .unwrap();
        assert_eq!(
            good.blocked_domains,
            BTreeSet::from(["example.com".to_owned()])
        );
    }

    #[test]
    fn unverified_edges_are_ineligible_and_spans_track_transitions() {
        let strict = strict_store();
        assert!(!strict.is_eligible(EDGE_A));
        assert_eq!(strict.ineligible_spans(EDGE_A), vec![(0, None)]);
        accept_current(&strict, EDGE_A, 10);
        strict.report(EDGE_A, "203.0.113.10", "gw", 100).unwrap();
        assert!(strict.is_eligible(EDGE_A));
        assert_eq!(strict.ineligible_spans(EDGE_A), vec![(0, Some(100))]);
        strict
            .revoke_terms(EDGE_A, "admin-1", "revoke", 200)
            .unwrap();
        assert_eq!(
            strict.ineligible_spans(EDGE_A),
            vec![(0, Some(100)), (200, None)]
        );
        accept_current(&strict, EDGE_A, 300);
        assert_eq!(
            strict.ineligible_spans(EDGE_A),
            vec![(0, Some(100)), (200, Some(300))]
        );

        let permissive = EdgeAuthenticityStore::permissive(directory());
        assert!(permissive.is_eligible(EDGE_B));
        assert!(permissive.ineligible_spans(EDGE_B).is_empty());
        permissive.report(EDGE_B, "198.51.100.9", "gw", 50).unwrap();
        assert_eq!(permissive.ineligible_spans(EDGE_B), vec![(50, None)]);
        permissive
            .review(
                EDGE_B,
                EligibilityStatus::Eligible,
                "manual ok",
                "admin-1",
                80,
            )
            .unwrap();
        assert_eq!(permissive.ineligible_spans(EDGE_B), vec![(50, Some(80))]);
    }

    #[test]
    fn snapshot_roundtrip_and_validation() {
        let store = strict_store();
        accept_current(&store, EDGE_A, 10);
        store.report(EDGE_A, "203.0.113.10", "gw", 100).unwrap();
        store.report(EDGE_B, "203.0.113.10", "gw", 110).unwrap();
        store
            .review(
                EDGE_A,
                EligibilityStatus::Eligible,
                "verified line",
                "admin-1",
                120,
            )
            .unwrap();
        let snapshot = store.snapshot();
        let clone = EdgeAuthenticityStore::new(directory(), AuthenticityPolicy::default()).unwrap();
        clone.restore(snapshot.clone()).unwrap();
        assert_eq!(clone.snapshot(), snapshot);
        assert_eq!(clone.record(EDGE_A), store.record(EDGE_A));
        assert!(clone.is_eligible(EDGE_A));
        assert!(!clone.is_eligible(EDGE_B));
        assert_eq!(
            clone.ineligible_spans(EDGE_A),
            store.ineligible_spans(EDGE_A)
        );

        let mut bad = snapshot.clone();
        bad.version = 99;
        assert!(matches!(
            clone.restore(bad),
            Err(AuthenticityError::Invalid(_))
        ));
        let mut bad = snapshot.clone();
        bad.next_seq = 1;
        assert!(matches!(
            clone.restore(bad),
            Err(AuthenticityError::Invalid(_))
        ));
        let mut bad = snapshot;
        bad.policy.terms_version = String::new();
        assert!(matches!(
            clone.restore(bad),
            Err(AuthenticityError::Invalid(_))
        ));
    }
}
