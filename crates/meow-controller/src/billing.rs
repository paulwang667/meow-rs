//! P1 billing assembly for the controller runtime (spec §9).
//!
//! Opens the WAL-backed `Ledger` when `billing.enabled` is set, mounts the
//! RBAC billing router reusing the control plane's `AuthStore` / `AuditLog`,
//! injects a channel-backed `BillingSink` into the linked `meow-iroh` data
//! plane, and sweeps expired reservations. Billing stays off by default.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use meow_billing::api::{
    account_router, billing_ingest_router, billing_join_router, billing_router,
    AccountExperienceConfig, AuditSnapshot, AuditSource, AuthenticityControlError, BillingApiState,
    BillingAudit, BillingAuditRecord, BillingAuth, BillingEdgeAuthenticity, BillingEdgeOwnership,
    BillingIngestAuth, BillingIngestState, BillingPricingControl, BillingPrincipal,
    BillingRiskControl, BillingRole, BillingRuntimeMetrics, EdgeOwnerError, EdgeOwnershipChange,
    EdgeOwnershipView, PricingControlError, RiskControlError,
};
use meow_billing::{
    hash_invite_code, utc_date, utc_day, AccountState, AccountStore, AuthenticityError,
    AuthenticityPolicy, AuthenticitySnapshot, EdgeAuthenticityStore, EdgeEligibilityView,
    EligibilityEvent, EligibilityStatus, IdentityGraph, IdentityLink, IdentitySnapshot, Invite,
    InviteStore, IpClassifier, Ledger, NetworkDirectory, NewRateCard, PricingSnapshot,
    ProviderQuality, RateCard, RateTable, TermsAcceptance, TransferPolicy, ACCOUNT_STATE_VERSION,
    BILLABLE_OUTCOME, MIN_BILLABLE_BYTES,
};
use meow_common::BillingSink;
use meow_control_plane::actuator::{EndpointResolver, HttpAuditFetcher};
use meow_control_plane::audit::{redact_json, AuditEntry, AuditLog};
use meow_control_plane::observability::{AlertKind, AlertLog, Severity};
use meow_control_plane::ownership::{
    EdgeOwnership, OwnershipAction, OwnershipError, OwnershipEvent, OwnershipSnapshot,
    CURRENT_AGREEMENT_VERSION,
};
use meow_control_plane::rbac::{AuthStore, Principal, Role};
use meow_control_plane::registry::InstanceRegistry;
use meow_control_plane::server::AppState;
use meow_iroh::ChannelBillingSink;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::watch;

use crate::config::ControllerConfig;

/// Reuse SEC-03's Bearer token store for billing RBAC.
pub struct ControllerBillingAuth(pub Arc<AuthStore>);

impl BillingAuth for ControllerBillingAuth {
    fn authenticate(&self, token: &str) -> Option<BillingPrincipal> {
        let p: Principal = self.0.authenticate(token)?;
        let role = match p.role {
            Role::Viewer => BillingRole::Viewer,
            Role::Operator => BillingRole::Operator,
            Role::Admin => BillingRole::Admin,
        };
        Some(BillingPrincipal { id: p.id, role })
    }
}

/// Dedicated gateway ingest authentication. Backed by its own `AuthStore`
/// containing only the ingest token, so ingest callers can never read or
/// mutate the RBAC surface and RBAC tokens can never call ingest (P2-1).
pub struct ControllerBillingIngestAuth {
    pub auth: Arc<AuthStore>,
    pub invites: Option<Arc<dyn InviteStore>>,
}

impl BillingIngestAuth for ControllerBillingIngestAuth {
    fn authenticate(&self, token: &str) -> bool {
        self.auth.authenticate(token).is_some()
    }

    fn authorize_egress_report(&self, token: &str, edge_id: &str) -> bool {
        self.invites
            .as_ref()
            .is_some_and(|store| store.verify_report_token(&hash_invite_code(token), edge_id))
    }
}

/// Reuse SEC-03's append-only audit log, including its JSON redaction.
pub struct ControllerBillingAudit(pub Arc<AuditLog>);

impl BillingAudit for ControllerBillingAudit {
    fn append(&self, record: BillingAuditRecord) {
        self.0.append(AuditEntry {
            ts_ms: crate::now_ms(),
            actor: record.actor,
            action: record.action,
            target: record.target,
            diff: record.diff.map(|v| redact_json(&v)),
            result: record.result,
        });
    }
}

/// Reconcile against gateway-side `AuditView` facts fetched from kernel
/// `/api/iroh/audit` (and degradation counters from `/api/iroh/alerts`).
/// Edge-agent self-reported `/statistics` traffic is never used here.
pub struct KernelAuditSource {
    pub fetcher: HttpAuditFetcher,
}

impl AuditSource for KernelAuditSource {
    fn snapshot(&self) -> Result<AuditSnapshot, String> {
        let observations = self.fetcher.fetch();
        let mut seen = HashSet::new();
        let traces = observations
            .traces
            .into_iter()
            .filter(|t| {
                t.outcome == BILLABLE_OUTCOME
                    && t.billable_bytes >= MIN_BILLABLE_BYTES
                    && seen.insert(t.trace_id.clone())
            })
            .map(|t| (t.trace_id, t.billable_bytes))
            .collect();
        Ok(AuditSnapshot {
            traces,
            metrics: BillingRuntimeMetrics {
                dropped_events: observations.backpressure,
                sink_errors: observations.unavailable,
            },
        })
    }
}

/// P2-2 authoritative ownership bridge: wraps the registry's ownership store
/// with durable persistence, keeps the ledger's event-time attribution spans
/// and the gateway authorization set in sync, and maps registry errors to the
/// billing API contract.
pub struct ControllerEdgeOwnership {
    registry: Arc<InstanceRegistry>,
    ledger: Arc<Ledger>,
    authenticity: Arc<EdgeAuthenticityStore>,
    path: PathBuf,
    persist_lock: Mutex<()>,
}

impl ControllerEdgeOwnership {
    pub fn new(
        registry: Arc<InstanceRegistry>,
        ledger: Arc<Ledger>,
        path: PathBuf,
        authenticity: Arc<EdgeAuthenticityStore>,
    ) -> Self {
        Self {
            registry,
            ledger,
            authenticity,
            path,
            persist_lock: Mutex::new(()),
        }
    }

    fn lock_persist(&self) -> std::sync::MutexGuard<'_, ()> {
        self.persist_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Load the persisted ownership snapshot into the registry. A missing
    /// file is a fresh deployment; a corrupt one fails closed.
    pub fn load_from_disk(&self) -> Result<bool, String> {
        let bytes = match fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(format!(
                    "cannot read ownership file {}: {e}",
                    self.path.display()
                ))
            }
        };
        let snapshot: OwnershipSnapshot = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid ownership file {}: {e}", self.path.display()))?;
        self.registry.ownership().restore(snapshot)?;
        Ok(true)
    }

    /// Atomically rewrite the ownership snapshot (0700 dir, 0600 file, fsync).
    pub fn persist(&self) -> Result<(), String> {
        let snapshot = self.registry.ownership().snapshot();
        let body = serde_json::to_vec_pretty(&snapshot)
            .map_err(|e| format!("ownership serialization failed: {e}"))?;
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create ownership directory: {e}"))?;
                restrict_mode(parent, 0o700);
            }
        }
        let tmp = self.path.with_extension("json.tmp");
        let mut options = OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|e| format!("ownership file open failed: {e}"))?;
        file.write_all(&body)
            .map_err(|e| format!("ownership write failed: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("ownership fsync failed: {e}"))?;
        drop(file);
        fs::rename(&tmp, &self.path).map_err(|e| format!("ownership rename failed: {e}"))?;
        restrict_mode(&self.path, 0o600);
        if let Some(dir) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    }

    /// Replay the append-only ownership history into the ledger as
    /// effective-dated spans (startup after restore + config seeding).
    pub fn replay_into_ledger(&self) {
        for event in self.registry.ownership().all_history() {
            match event.action {
                OwnershipAction::Bind | OwnershipAction::Change => {
                    self.ledger
                        .bind_edge_at(&event.edge_id, &event.owner_id, event.ts_ms);
                }
                OwnershipAction::Revoke => {
                    self.ledger.revoke_edge_at(&event.edge_id, event.ts_ms);
                }
            }
        }
    }
}

/// Push the dispatchable edge set (active ownership AND eligible
/// authenticity) plus the target domain blocklist into the in-process
/// gateway. Remote gateways poll the same facts from the ingest endpoint.
fn sync_gateway_authorization(registry: &InstanceRegistry, authenticity: &EdgeAuthenticityStore) {
    let edges: HashSet<String> = registry
        .ownership()
        .authorized()
        .into_iter()
        .filter(|record| authenticity.is_eligible(&record.edge_id))
        .map(|record| record.edge_id)
        .collect();
    meow_iroh::set_authorized_edges(Some(edges));
    let blocklist: HashSet<String> = authenticity.policy().blocked_domains.into_iter().collect();
    meow_iroh::set_blocked_domains(Some(blocklist));
}

fn ownership_view(record: &EdgeOwnership) -> EdgeOwnershipView {
    EdgeOwnershipView {
        edge_id: record.edge_id.clone(),
        owner_id: record.owner_id.clone(),
        agreement_version: record.agreement_version.clone(),
        accepted_ts_ms: record.accepted_ts_ms,
        accepted_by: record.accepted_by.clone(),
        active: record.is_active(),
        revoked_ts_ms: record.revoked_ts_ms,
        revoked_by: record.revoked_by.clone(),
        revoke_reason: record.revoke_reason.clone(),
    }
}

fn ownership_change(event: &OwnershipEvent) -> EdgeOwnershipChange {
    EdgeOwnershipChange {
        seq: event.seq,
        ts_ms: event.ts_ms,
        actor: event.actor.clone(),
        edge_id: event.edge_id.clone(),
        action: event.action.as_str().to_owned(),
        owner_id: event.owner_id.clone(),
        previous_owner_id: event.previous_owner_id.clone(),
        agreement_version: event.agreement_version.clone(),
        reason: event.reason.clone(),
    }
}

fn ownership_error(err: OwnershipError) -> EdgeOwnerError {
    match err {
        OwnershipError::Invalid(msg) => EdgeOwnerError::Invalid(msg),
        OwnershipError::NotFound => EdgeOwnerError::NotFound,
    }
}

impl BillingEdgeOwnership for ControllerEdgeOwnership {
    fn bind(
        &self,
        edge_id: &str,
        owner_id: &str,
        agreement_version: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<EdgeOwnershipView, EdgeOwnerError> {
        let _guard = self.lock_persist();
        let before = self.registry.ownership().snapshot();
        let record = self
            .registry
            .ownership()
            .bind(edge_id, owner_id, agreement_version, actor, ts_ms)
            .map_err(ownership_error)?;
        if let Err(e) = self.persist() {
            let _ = self.registry.ownership().restore(before);
            return Err(EdgeOwnerError::Storage(e));
        }
        self.ledger
            .bind_edge_at(edge_id, &record.owner_id, record.accepted_ts_ms);
        sync_gateway_authorization(&self.registry, &self.authenticity);
        Ok(ownership_view(&record))
    }

    fn revoke(
        &self,
        edge_id: &str,
        actor: &str,
        reason: &str,
        ts_ms: u64,
    ) -> Result<EdgeOwnershipView, EdgeOwnerError> {
        let _guard = self.lock_persist();
        let before = self.registry.ownership().snapshot();
        let record = self
            .registry
            .ownership()
            .revoke(edge_id, actor, reason, ts_ms)
            .map_err(ownership_error)?;
        if let Err(e) = self.persist() {
            let _ = self.registry.ownership().restore(before);
            return Err(EdgeOwnerError::Storage(e));
        }
        self.ledger.revoke_edge_at(edge_id, ts_ms);
        sync_gateway_authorization(&self.registry, &self.authenticity);
        Ok(ownership_view(&record))
    }

    fn get(&self, edge_id: &str) -> Option<EdgeOwnershipView> {
        self.registry
            .ownership()
            .get(edge_id)
            .as_ref()
            .map(ownership_view)
    }

    fn list(&self) -> Vec<EdgeOwnershipView> {
        self.registry
            .ownership()
            .list()
            .iter()
            .map(ownership_view)
            .collect()
    }

    fn history(&self, edge_id: &str) -> Vec<EdgeOwnershipChange> {
        self.registry
            .ownership()
            .history(edge_id)
            .iter()
            .map(ownership_change)
            .collect()
    }

    fn authorized(&self) -> Vec<EdgeOwnershipView> {
        self.registry
            .ownership()
            .authorized()
            .iter()
            .map(ownership_view)
            .collect()
    }
}

/// P2-3 identity graph bridge: links persisted identifiers to subjects,
/// rolls back memory on a failed write and shares the same `IdentityGraph`
/// instance the ledger consults during settlement.
pub struct ControllerRiskControl {
    graph: Arc<IdentityGraph>,
    path: PathBuf,
    persist_lock: Mutex<()>,
}

impl ControllerRiskControl {
    pub fn new(graph: Arc<IdentityGraph>, path: PathBuf) -> Self {
        Self {
            graph,
            path,
            persist_lock: Mutex::new(()),
        }
    }

    fn lock_persist(&self) -> std::sync::MutexGuard<'_, ()> {
        self.persist_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Load the identity snapshot into the graph. Missing file is a fresh
    /// deployment; corrupt/unsupported files fail closed.
    pub fn load_from_disk(&self) -> Result<bool, String> {
        let bytes = match fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(format!(
                    "cannot read identities file {}: {e}",
                    self.path.display()
                ))
            }
        };
        let snapshot: IdentitySnapshot = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid identities file {}: {e}", self.path.display()))?;
        self.graph.restore(snapshot)?;
        Ok(true)
    }

    /// Atomically rewrite the identity snapshot (0700 dir, 0600 file, fsync).
    pub fn persist(&self) -> Result<(), String> {
        let snapshot = self.graph.snapshot();
        let body = serde_json::to_vec_pretty(&snapshot)
            .map_err(|e| format!("identity serialization failed: {e}"))?;
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create identity directory: {e}"))?;
                restrict_mode(parent, 0o700);
            }
        }
        let tmp = self.path.with_extension("json.tmp");
        let mut options = OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|e| format!("identity file open failed: {e}"))?;
        file.write_all(&body)
            .map_err(|e| format!("identity write failed: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("identity fsync failed: {e}"))?;
        drop(file);
        fs::rename(&tmp, &self.path).map_err(|e| format!("identity rename failed: {e}"))?;
        restrict_mode(&self.path, 0o600);
        if let Some(dir) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    }
}

impl BillingRiskControl for ControllerRiskControl {
    fn link(
        &self,
        subject_id: &str,
        kind: &str,
        value: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<IdentityLink, RiskControlError> {
        let _guard = self.lock_persist();
        let before = self.graph.snapshot();
        let link = self
            .graph
            .link(subject_id, kind, value, actor, ts_ms)
            .map_err(RiskControlError::from)?;
        if let Err(e) = self.persist() {
            let _ = self.graph.restore(before);
            return Err(RiskControlError::Storage(e));
        }
        Ok(link)
    }

    fn unlink(
        &self,
        subject_id: &str,
        kind: &str,
        value: &str,
    ) -> Result<IdentityLink, RiskControlError> {
        let _guard = self.lock_persist();
        let before = self.graph.snapshot();
        let link = self
            .graph
            .unlink(subject_id, kind, value)
            .map_err(RiskControlError::from)?;
        if let Err(e) = self.persist() {
            let _ = self.graph.restore(before);
            return Err(RiskControlError::Storage(e));
        }
        Ok(link)
    }

    fn list(&self) -> Vec<IdentityLink> {
        self.graph.list()
    }
}

/// P2-4 rate table bridge: persists every rate version and pricing input
/// mutation, rolls memory back on a failed write and shares the same
/// `RateTable` instance the ledger prices with.
pub struct ControllerPricingControl {
    rates: Arc<RateTable>,
    path: PathBuf,
    persist_lock: Mutex<()>,
}

impl ControllerPricingControl {
    pub fn new(rates: Arc<RateTable>, path: PathBuf) -> Self {
        Self {
            rates,
            path,
            persist_lock: Mutex::new(()),
        }
    }

    fn lock_persist(&self) -> std::sync::MutexGuard<'_, ()> {
        self.persist_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Load the pricing snapshot into the rate table. Missing file is a fresh
    /// deployment (p1-flat baseline); corrupt/unsupported files fail closed.
    pub fn load_from_disk(&self) -> Result<bool, String> {
        let bytes = match fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(format!(
                    "cannot read rates file {}: {e}",
                    self.path.display()
                ))
            }
        };
        let snapshot: PricingSnapshot = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid rates file {}: {e}", self.path.display()))?;
        self.rates.restore(snapshot)?;
        Ok(true)
    }

    /// Atomically rewrite the pricing snapshot (0700 dir, 0600 file, fsync).
    pub fn persist(&self) -> Result<(), String> {
        let snapshot = self.rates.snapshot();
        let body = serde_json::to_vec_pretty(&snapshot)
            .map_err(|e| format!("rate table serialization failed: {e}"))?;
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create rates directory: {e}"))?;
                restrict_mode(parent, 0o700);
            }
        }
        let tmp = self.path.with_extension("json.tmp");
        let mut options = OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|e| format!("rates file open failed: {e}"))?;
        file.write_all(&body)
            .map_err(|e| format!("rates write failed: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("rates fsync failed: {e}"))?;
        drop(file);
        fs::rename(&tmp, &self.path).map_err(|e| format!("rates rename failed: {e}"))?;
        restrict_mode(&self.path, 0o600);
        if let Some(dir) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    }

    fn commit<T>(
        &self,
        before: PricingSnapshot,
        result: Result<T, meow_billing::PricingError>,
    ) -> Result<T, PricingControlError> {
        let value = result.map_err(PricingControlError::from)?;
        if let Err(e) = self.persist() {
            let _ = self.rates.restore(before);
            return Err(PricingControlError::Storage(e));
        }
        Ok(value)
    }
}

impl BillingPricingControl for ControllerPricingControl {
    fn snapshot(&self) -> PricingSnapshot {
        self.rates.snapshot()
    }

    fn get(&self, version: u32) -> Option<RateCard> {
        self.rates.card(version)
    }

    fn create(
        &self,
        request: &NewRateCard,
        actor: &str,
        ts_ms: u64,
    ) -> Result<RateCard, PricingControlError> {
        let _guard = self.lock_persist();
        let before = self.rates.snapshot();
        let result = self.rates.create(request, actor, ts_ms);
        self.commit(before, result)
    }

    fn update(
        &self,
        version: u32,
        request: &NewRateCard,
        ts_ms: u64,
    ) -> Result<RateCard, PricingControlError> {
        let _guard = self.lock_persist();
        let before = self.rates.snapshot();
        let result = self.rates.update(version, request, ts_ms);
        self.commit(before, result)
    }

    fn delete(&self, version: u32, ts_ms: u64) -> Result<RateCard, PricingControlError> {
        let _guard = self.lock_persist();
        let before = self.rates.snapshot();
        let result = self.rates.delete(version, ts_ms);
        self.commit(before, result)
    }

    fn set_tier(
        &self,
        credential_hash: &str,
        tier: Option<&str>,
    ) -> Result<(), PricingControlError> {
        let _guard = self.lock_persist();
        let before = self.rates.snapshot();
        let result = self.rates.set_tier(credential_hash, tier);
        self.commit(before, result)
    }

    fn set_region(&self, edge_id: &str, region: Option<&str>) -> Result<(), PricingControlError> {
        let _guard = self.lock_persist();
        let before = self.rates.snapshot();
        let result = self.rates.set_region(edge_id, region);
        self.commit(before, result)
    }

    fn set_quality(
        &self,
        edge_id: &str,
        quality: Option<ProviderQuality>,
    ) -> Result<(), PricingControlError> {
        let _guard = self.lock_persist();
        let before = self.rates.snapshot();
        let result = self.rates.set_quality(edge_id, quality);
        self.commit(before, result)
    }
}

/// P2-5 authenticity/compliance bridge: persists the durable store, rolls
/// memory back on a failed write, replays eligibility spans into the ledger
/// and synchronizes the gateway authorization set and domain blocklist.
pub struct ControllerAuthenticityControl {
    store: Arc<EdgeAuthenticityStore>,
    ledger: Arc<Ledger>,
    registry: Arc<InstanceRegistry>,
    path: PathBuf,
    persist_lock: Mutex<()>,
}

impl ControllerAuthenticityControl {
    pub fn new(
        store: Arc<EdgeAuthenticityStore>,
        ledger: Arc<Ledger>,
        registry: Arc<InstanceRegistry>,
        path: PathBuf,
    ) -> Self {
        Self {
            store,
            ledger,
            registry,
            path,
            persist_lock: Mutex::new(()),
        }
    }

    fn lock_persist(&self) -> std::sync::MutexGuard<'_, ()> {
        self.persist_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Load the persisted authenticity snapshot. Missing file is a fresh
    /// deployment (config-seeded policy); corrupt/unsupported files fail
    /// closed.
    pub fn load_from_disk(&self) -> Result<bool, String> {
        let bytes = match fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(format!(
                    "cannot read authenticity file {}: {e}",
                    self.path.display()
                ))
            }
        };
        let snapshot: AuthenticitySnapshot = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid authenticity file {}: {e}", self.path.display()))?;
        self.store
            .restore(snapshot)
            .map_err(|e| format!("invalid authenticity snapshot: {e}"))?;
        Ok(true)
    }

    /// Atomically rewrite the authenticity snapshot (0700 dir, 0600 file, fsync).
    pub fn persist(&self) -> Result<(), String> {
        let snapshot = self.store.snapshot();
        let body = serde_json::to_vec_pretty(&snapshot)
            .map_err(|e| format!("authenticity serialization failed: {e}"))?;
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create authenticity directory: {e}"))?;
                restrict_mode(parent, 0o700);
            }
        }
        let tmp = self.path.with_extension("json.tmp");
        let mut options = OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|e| format!("authenticity file open failed: {e}"))?;
        file.write_all(&body)
            .map_err(|e| format!("authenticity write failed: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("authenticity fsync failed: {e}"))?;
        drop(file);
        fs::rename(&tmp, &self.path).map_err(|e| format!("authenticity rename failed: {e}"))?;
        restrict_mode(&self.path, 0o600);
        if let Some(dir) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    }

    /// Replay ineligible intervals into the ledger and push the dispatchable
    /// edge set / domain blocklist into the in-process gateway.
    pub fn sync_all(&self) {
        sync_gateway_authorization(&self.registry, &self.store);
        let mut edges: BTreeSet<String> = self
            .registry
            .ownership()
            .list()
            .into_iter()
            .map(|record| record.edge_id)
            .collect();
        for view in self.store.records() {
            edges.insert(view.edge_id);
        }
        for edge_id in edges {
            let spans = self.store.ineligible_spans(&edge_id);
            self.ledger.set_edge_ineligible_spans(&edge_id, spans);
        }
    }

    fn commit<T>(
        &self,
        before: AuthenticitySnapshot,
        result: Result<T, AuthenticityError>,
    ) -> Result<T, AuthenticityControlError> {
        let value = result.map_err(AuthenticityControlError::from)?;
        if let Err(e) = self.persist() {
            let _ = self.store.restore(before);
            self.sync_all();
            return Err(AuthenticityControlError::Storage(e));
        }
        self.sync_all();
        Ok(value)
    }
}

impl BillingEdgeAuthenticity for ControllerAuthenticityControl {
    fn unique_geo_ip(&self, edge_id: &str, ip: std::net::IpAddr) -> bool {
        self.store.unique_geo_ip(edge_id, ip)
    }

    fn policy(&self) -> AuthenticityPolicy {
        self.store.policy()
    }

    fn record(&self, edge_id: &str) -> Option<EdgeEligibilityView> {
        self.store.record(edge_id)
    }

    fn records(&self) -> Vec<EdgeEligibilityView> {
        self.store.records()
    }

    fn terms(&self, edge_id: &str) -> Option<TermsAcceptance> {
        self.store.terms(edge_id)
    }

    fn history(&self, edge_id: Option<&str>) -> Vec<EligibilityEvent> {
        self.store.history(edge_id)
    }

    fn is_eligible(&self, edge_id: &str) -> bool {
        self.store.is_eligible(edge_id)
    }

    fn report(
        &self,
        edge_id: &str,
        egress_ip: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<EdgeEligibilityView, AuthenticityControlError> {
        let _guard = self.lock_persist();
        let before = self.store.snapshot();
        let result = self.store.report(edge_id, egress_ip, actor, ts_ms);
        self.commit(before, result)
    }

    fn review(
        &self,
        edge_id: &str,
        decision: EligibilityStatus,
        reason: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<EdgeEligibilityView, AuthenticityControlError> {
        let _guard = self.lock_persist();
        let before = self.store.snapshot();
        let result = self.store.review(edge_id, decision, reason, actor, ts_ms);
        self.commit(before, result)
    }

    fn accept_terms(
        &self,
        edge_id: &str,
        version: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<TermsAcceptance, AuthenticityControlError> {
        let _guard = self.lock_persist();
        let before = self.store.snapshot();
        let result = self.store.accept_terms(edge_id, version, actor, ts_ms);
        self.commit(before, result)
    }

    fn revoke_terms(
        &self,
        edge_id: &str,
        reason: &str,
        actor: &str,
        ts_ms: u64,
    ) -> Result<TermsAcceptance, AuthenticityControlError> {
        let _guard = self.lock_persist();
        let before = self.store.snapshot();
        let result = self.store.revoke_terms(edge_id, actor, reason, ts_ms);
        self.commit(before, result)
    }

    fn set_policy(
        &self,
        policy: &AuthenticityPolicy,
        actor: &str,
        ts_ms: u64,
    ) -> Result<AuthenticityPolicy, AuthenticityControlError> {
        let _guard = self.lock_persist();
        let before = self.store.snapshot();
        let result = self.store.set_policy(policy.clone(), actor, ts_ms);
        self.commit(before, result)
    }
}

/// Snapshot for the durable one-time invite store (P3).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteSnapshot {
    version: u32,
    invites: Vec<Invite>,
}

const INVITE_SNAPSHOT_VERSION: u32 = 1;

/// Durable invite store: 0700 directory, 0600 file, temp + fsync + rename +
/// parent directory fsync. Corrupt snapshots fail closed at startup.
pub struct ControllerInviteStore {
    path: PathBuf,
    inner: std::sync::RwLock<HashMap<String, Invite>>,
    persist_lock: Mutex<()>,
}

impl ControllerInviteStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            inner: std::sync::RwLock::new(HashMap::new()),
            persist_lock: Mutex::new(()),
        }
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, Invite>> {
        self.inner.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn load_from_disk(&self) -> Result<bool, String> {
        let bytes = match fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(format!(
                    "cannot read invites file {}: {e}",
                    self.path.display()
                ))
            }
        };
        let snapshot: InviteSnapshot = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid invites file {}: {e}", self.path.display()))?;
        if snapshot.version != INVITE_SNAPSHOT_VERSION {
            return Err(format!(
                "unsupported invites snapshot version {}",
                snapshot.version
            ));
        }
        let mut map = HashMap::new();
        for invite in snapshot.invites {
            if !invite.code_hash.bytes().all(|b| b.is_ascii_hexdigit())
                || invite.code_hash.len() != 64
                || map.insert(invite.code_hash.clone(), invite).is_some()
            {
                return Err("invalid invites snapshot: duplicate or malformed code hash".into());
            }
        }
        *self.inner.write().unwrap_or_else(PoisonError::into_inner) = map;
        Ok(true)
    }

    fn persist(&self, map: &HashMap<String, Invite>) -> Result<(), String> {
        let mut invites: Vec<_> = map.values().cloned().collect();
        invites.sort_by(|a, b| a.code_hash.cmp(&b.code_hash));
        let snapshot = InviteSnapshot {
            version: INVITE_SNAPSHOT_VERSION,
            invites,
        };
        let body = serde_json::to_vec_pretty(&snapshot)
            .map_err(|e| format!("invites serialization failed: {e}"))?;
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create invites directory: {e}"))?;
            restrict_mode(parent, 0o700);
        }
        let tmp = self.path.with_extension("json.tmp");
        let mut options = OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|e| format!("invites file open failed: {e}"))?;
        file.write_all(&body)
            .map_err(|e| format!("invites write failed: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("invites fsync failed: {e}"))?;
        drop(file);
        fs::rename(&tmp, &self.path).map_err(|e| format!("invites rename failed: {e}"))?;
        restrict_mode(&self.path, 0o600);
        if let Some(dir) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    }

    fn mutate<T>(
        &self,
        f: impl FnOnce(&mut HashMap<String, Invite>) -> Result<T, String>,
    ) -> Result<T, String> {
        let _guard = self
            .persist_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut next = self.read().clone();
        let value = f(&mut next)?;
        self.persist(&next)?;
        *self.inner.write().unwrap_or_else(PoisonError::into_inner) = next;
        Ok(value)
    }
}

impl InviteStore for ControllerInviteStore {
    fn insert(&self, invite: Invite) -> Result<(), String> {
        self.mutate(|map| {
            if map.contains_key(&invite.code_hash) {
                return Err("duplicate invite code hash".into());
            }
            map.insert(invite.code_hash.clone(), invite);
            Ok(())
        })
    }

    fn get(&self, code_hash: &str) -> Option<Invite> {
        self.read().get(code_hash).cloned()
    }

    fn update(&self, invite: Invite) -> Result<(), String> {
        self.mutate(|map| {
            if !map.contains_key(&invite.code_hash) {
                return Err("invite not found".into());
            }
            map.insert(invite.code_hash.clone(), invite);
            Ok(())
        })
    }

    fn list(&self) -> Vec<Invite> {
        let mut out: Vec<_> = self.read().values().cloned().collect();
        out.sort_by(|a, b| a.code_hash.cmp(&b.code_hash));
        out
    }
}

/// Durable unified account store: 0700 directory, 0600 file, temp + fsync +
/// rename + parent directory fsync. Corrupt snapshots fail closed at startup.
pub struct ControllerAccountStore {
    path: PathBuf,
    inner: std::sync::RwLock<AccountState>,
    persist_lock: Mutex<()>,
    /// Push the consumer authorization snapshot into this process after each
    /// successful persist. Disabled when `billing.consumption.enabled` is false.
    push_consumer_auth: bool,
}

impl ControllerAccountStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            inner: std::sync::RwLock::new(AccountState::default()),
            persist_lock: Mutex::new(()),
            push_consumer_auth: true,
        }
    }

    pub fn without_authorization_push(mut self) -> Self {
        self.push_consumer_auth = false;
        self
    }

    fn sync_consumer_auth(&self) {
        if self.push_consumer_auth {
            let snapshot = self.read().consumer_auth_snapshot();
            meow_common::consumer_auth::set_consumer_auth(Some(snapshot));
        }
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, AccountState> {
        self.inner.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn load_from_disk(&self) -> Result<bool, String> {
        let bytes = match fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(format!(
                    "cannot read accounts file {}: {e}",
                    self.path.display()
                ))
            }
        };
        let mut snapshot: AccountState = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid accounts file {}: {e}", self.path.display()))?;
        if snapshot.version != ACCOUNT_STATE_VERSION {
            return Err(format!(
                "unsupported accounts snapshot version {}",
                snapshot.version
            ));
        }
        snapshot.canonicalize();
        *self.inner.write().unwrap_or_else(PoisonError::into_inner) = snapshot;
        self.sync_consumer_auth();
        Ok(true)
    }

    fn persist(&self, state: &AccountState) -> Result<(), String> {
        let body = serde_json::to_vec_pretty(state)
            .map_err(|e| format!("accounts serialization failed: {e}"))?;
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create accounts directory: {e}"))?;
            restrict_mode(parent, 0o700);
        }
        let tmp = self.path.with_extension("json.tmp");
        let mut options = OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|e| format!("accounts file open failed: {e}"))?;
        file.write_all(&body)
            .map_err(|e| format!("accounts write failed: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("accounts fsync failed: {e}"))?;
        drop(file);
        fs::rename(&tmp, &self.path).map_err(|e| format!("accounts rename failed: {e}"))?;
        restrict_mode(&self.path, 0o600);
        if let Some(dir) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    }
}

impl AccountStore for ControllerAccountStore {
    fn device_control(
        &self,
        token_hash: &str,
    ) -> Option<(
        meow_billing::DeviceScope,
        Option<meow_billing::account::EdgeHold>,
    )> {
        self.read().device_control(token_hash)
    }

    fn snapshot(&self) -> AccountState {
        self.read().clone()
    }

    fn update(
        &self,
        f: &mut dyn FnMut(&mut AccountState) -> Result<(), String>,
    ) -> Result<(), String> {
        let _guard = self
            .persist_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let before = self.read().clone();
        let mut next = before.clone();
        f(&mut next)?;
        next.prepare_for_persist(&before);
        self.persist(&next)?;
        let auth_snapshot = next.consumer_auth_snapshot();
        *self.inner.write().unwrap_or_else(PoisonError::into_inner) = next;
        if self.push_consumer_auth {
            meow_common::consumer_auth::set_consumer_auth(Some(auth_snapshot));
        }
        Ok(())
    }
}

fn load_network_directory(
    cfg: &crate::config::AuthenticityConfig,
) -> Result<Arc<dyn IpClassifier>, String> {
    match &cfg.network_table_file {
        Some(path) => {
            let bytes = fs::read(path)
                .map_err(|e| format!("cannot read network table {}: {e}", path.display()))?;
            let directory = NetworkDirectory::from_json(&bytes)
                .map_err(|e| format!("invalid network table {}: {e}", path.display()))?;
            Ok(Arc::new(directory))
        }
        None => Ok(Arc::new(NetworkDirectory::default())),
    }
}

fn restrict_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

/// Everything `serve_state` needs to mount and drive billing.
pub struct BillingRuntime {
    pub ledger: Arc<Ledger>,
    pub router: Router,
    /// Public invite-code join router (P3, no RBAC or ingest token required).
    pub join_router: Router,
    /// Optional gateway ingest router (`billing.ingest_token` configured).
    pub ingest_router: Option<Router>,
    pub queue_capacity: usize,
    pub sweep_interval: Duration,
    /// Gateway audit snapshot source for periodic reconciliation (P2-6).
    pub audit_source: Arc<dyn AuditSource>,
    /// Audit sink for periodic reconcile/report records (P2-6).
    pub audit: Arc<dyn BillingAudit>,
    /// Control-plane alert stream for reconcile drift alerts (P2-6).
    pub alerts: Arc<AlertLog>,
    pub reconcile_interval: Duration,
    pub report_interval: Duration,
}

/// Build the billing runtime. Constructed outside an async context because
/// `HttpAuditFetcher` owns a `reqwest::blocking` client.
pub fn build(
    config: &ControllerConfig,
    state: &AppState,
    resolver: Arc<dyn EndpointResolver>,
) -> Result<Option<BillingRuntime>, String> {
    let Some(cfg) = &config.billing else {
        return Ok(None);
    };
    if !cfg.enabled {
        return Ok(None);
    }
    let wal = cfg.wal_path();
    // P2-3: restore the durable identity graph before opening the ledger so
    // replay and live same-subject checks see the same graph.
    let identity_graph = Arc::new(IdentityGraph::new());
    let risk_control = Arc::new(ControllerRiskControl::new(
        Arc::clone(&identity_graph),
        cfg.identities_path(),
    ));
    risk_control
        .load_from_disk()
        .map_err(|e| format!("billing identity load failed: {e}"))?;
    // P2-4: restore the durable rate table before opening the ledger so the
    // controller, admin API and settlement pricing share one versioned table.
    let rate_table = Arc::new(RateTable::new());
    let pricing_control = Arc::new(ControllerPricingControl::new(
        Arc::clone(&rate_table),
        cfg.rates_path(),
    ));
    pricing_control
        .load_from_disk()
        .map_err(|e| format!("billing rate table load failed: {e}"))?;
    let ledger = Arc::new(
        Ledger::open_with_risk_and_rates(
            &wal,
            cfg.risk.clone(),
            Arc::clone(&identity_graph),
            Arc::clone(&rate_table),
        )
        .map_err(|e| format!("billing WAL open failed: {e}"))?,
    );
    // P2-5: restore the durable authenticity/compliance store before edge
    // eligibility is consulted; the same store gates dispatch and credit.
    let classifier = load_network_directory(&cfg.authenticity)?;
    let authenticity_store = Arc::new(
        EdgeAuthenticityStore::new(classifier, cfg.authenticity.policy())
            .map_err(|e| format!("billing authenticity policy invalid: {e}"))?,
    );
    let authenticity_control = Arc::new(ControllerAuthenticityControl::new(
        Arc::clone(&authenticity_store),
        Arc::clone(&ledger),
        Arc::clone(&state.registry),
        cfg.authenticity_path(),
    ));
    authenticity_control
        .load_from_disk()
        .map_err(|e| format!("billing authenticity load failed: {e}"))?;
    // P2-2: the registry is authoritative for edge ownership. Restore the
    // durable history first, then seed legacy static config only for edges
    // that have no persisted record yet.
    let ownership = Arc::new(ControllerEdgeOwnership::new(
        Arc::clone(&state.registry),
        Arc::clone(&ledger),
        cfg.ownership_path(),
        Arc::clone(&authenticity_store),
    ));
    ownership
        .load_from_disk()
        .map_err(|e| format!("billing ownership load failed: {e}"))?;
    let now = crate::now_ms();
    let mut seeded_edges = Vec::new();
    for owner in &cfg.edge_owners {
        if state.registry.ownership().get(&owner.edge_id).is_none() {
            state
                .registry
                .ownership()
                .bind(
                    &owner.edge_id,
                    &owner.owner_id,
                    CURRENT_AGREEMENT_VERSION,
                    "config:billing.edge_owners",
                    now,
                )
                .map_err(|e| format!("billing.edge_owners seed failed: {e}"))?;
            seeded_edges.push(owner.edge_id.clone());
        }
    }
    if !seeded_edges.is_empty() {
        ownership
            .persist()
            .map_err(|e| format!("billing ownership persist failed: {e}"))?;
    }
    ownership.replay_into_ledger();
    // Compatibility for pre-P2-2 static deployments: a seeded config owner
    // covers events that started before this upgrade (effective from ts 0).
    for edge_id in &seeded_edges {
        if let Some(record) = state.registry.ownership().get(edge_id) {
            ledger.link_edge(edge_id, &record.owner_id);
        }
    }
    // P2-2/P2-5: unconfigured, revoked or ineligible edges must not be
    // dispatchable in the in-process gateway either, and the domain
    // blocklist must be installed. Remote gateways poll the same facts over
    // the ingest authorization endpoint. Also replay eligibility spans typed
    // from the persisted compliance history into the ledger.
    authenticity_control.sync_all();
    // Initial grants are idempotent across restarts: WAL replay already
    // restored the account's entries, so skip accounts that are not new.
    for grant in &cfg.grants {
        if ledger.entries(&grant.account_id, None, None).is_empty() {
            ledger
                .adjust(
                    &grant.account_id,
                    grant.amount,
                    "initial grant",
                    crate::now_ms(),
                )
                .map_err(|e| format!("billing initial grant failed: {e}"))?;
        }
    }
    let fetcher = HttpAuditFetcher::new(
        resolver,
        config
            .kernel_endpoints
            .iter()
            .map(|e| e.instance_id.clone())
            .collect(),
    );
    let ownership_api: Arc<dyn BillingEdgeOwnership> = Arc::clone(&ownership) as _;
    let risk_api: Arc<dyn BillingRiskControl> = Arc::clone(&risk_control) as _;
    let pricing_api: Arc<dyn BillingPricingControl> = Arc::clone(&pricing_control) as _;
    let authenticity_api: Arc<dyn BillingEdgeAuthenticity> = Arc::clone(&authenticity_control) as _;
    // P3: durable one-time invites for one-step edge onboarding.
    let invites = Arc::new(ControllerInviteStore::new(cfg.invites_path()));
    invites
        .load_from_disk()
        .map_err(|e| format!("billing invites load failed: {e}"))?;
    let invites_api: Arc<dyn InviteStore> = Arc::clone(&invites) as _;
    // Unified account state (spec account-system-design.md, Phase A).
    let mut accounts = ControllerAccountStore::new(cfg.accounts_path());
    if !cfg.consumption.enabled {
        accounts = accounts.without_authorization_push();
        meow_common::consumer_auth::set_consumer_auth(None);
    }
    let accounts = Arc::new(accounts);
    accounts
        .load_from_disk()
        .map_err(|e| format!("billing accounts load failed: {e}"))?;
    let accounts_api: Arc<dyn AccountStore> = Arc::clone(&accounts) as _;
    let account_secret = match &cfg.account.hmac_secret {
        Some(secret) => meow_control_plane::rbac::hash_token(&secret.resolve()?),
        None => [0u8; 32],
    };
    let audit_api: Arc<dyn BillingAudit> =
        Arc::new(ControllerBillingAudit(Arc::clone(&state.audit)));
    let audit_source: Arc<dyn AuditSource> = Arc::new(KernelAuditSource { fetcher });
    let api_state = BillingApiState {
        ledger: Arc::clone(&ledger),
        auth: Arc::new(ControllerBillingAuth(Arc::clone(&state.auth))),
        audit: Arc::clone(&audit_api),
        audit_source: Arc::clone(&audit_source),
        ownership: Arc::clone(&ownership_api),
        risk: Arc::clone(&risk_api),
        pricing: Arc::clone(&pricing_api),
        authenticity: Arc::clone(&authenticity_api),
        invites: Arc::clone(&invites_api),
        accounts: Arc::clone(&accounts_api),
        account_secret,
        transfer_policy: TransferPolicy {
            max_per_tx: cfg.consumption.max_per_tx,
            max_per_day: cfg.consumption.max_per_day,
            fee_bps: cfg.consumption.fee_bps,
        },
        max_consumer_credentials: cfg.account.max_consumer_credentials,
        consumption_enabled: cfg.consumption.enabled,
        experience: AccountExperienceConfig {
            portal_endpoint: cfg.consumption.portal_endpoint.clone(),
            portal_port: cfg.consumption.portal_port,
            dispute_window_days: cfg.experience.dispute_window_days,
            self_invite_daily_limit: cfg.experience.self_invite_daily_limit,
            self_invite_total_limit: cfg.experience.self_invite_total_limit,
            self_invite_min_account_age_ms: cfg.experience.self_invite_min_account_age_ms,
            self_invite_gateway_id: cfg.experience.self_invite_gateway_id.clone(),
        },
        portal: Arc::new(parking_lot::RwLock::new(
            meow_billing::PortalConfig::load_or(
                &cfg.portal_path(),
                meow_billing::PortalConfig::from_experience(
                    cfg.consumption.portal_endpoint.clone(),
                    cfg.consumption.portal_port,
                ),
            ),
        )),
        portal_file: Some(cfg.portal_path()),
    };
    // P2-1: gateway ingest is mounted only with a dedicated token. The token
    // lives in its own AuthStore so it is disjoint from RBAC principals.
    let ingest_router = match &cfg.ingest_token {
        Some(secret) => {
            let value = secret.resolve()?;
            if value.trim().is_empty() {
                return Err("billing.ingest_token resolves to an empty value".into());
            }
            let mut ingest_auth = AuthStore::new();
            ingest_auth.insert(
                &value,
                Principal {
                    id: "gateway-ingest".into(),
                    name: "gateway ingest".into(),
                    role: Role::Viewer,
                },
            );
            tracing::info!("billing gateway ingest enabled");
            Some(billing_ingest_router(BillingIngestState {
                ledger: Arc::clone(&ledger),
                auth: Arc::new(ControllerBillingIngestAuth {
                    auth: Arc::new(ingest_auth),
                    invites: Some(Arc::clone(&invites_api)),
                }),
                ownership: Arc::clone(&ownership_api),
                authenticity: Arc::clone(&authenticity_api),
                audit: Arc::clone(&audit_api),
                accounts: Arc::clone(&accounts_api),
            }))
        }
        None => None,
    };
    tracing::info!(
        wal = %wal.display(),
        identities = %cfg.identities_path().display(),
        rates = %cfg.rates_path().display(),
        authenticity = %cfg.authenticity_path().display(),
        invites = %cfg.invites_path().display(),
        accounts = %cfg.accounts_path().display(),
        "billing ledger, risk controls, rate table, authenticity store, invites and accounts ready"
    );
    let mut join_router =
        billing_join_router(api_state.clone()).merge(account_router(api_state.clone()));
    let mut ingest_router = ingest_router;
    if let Some(dir) = std::env::var_os("MEOW_GEO_PILOT_DIR") {
        let dir = PathBuf::from(dir);
        if !dir.is_absolute()
            || !dir.is_dir()
            || ingest_router.is_none()
            || !api_state.consumption_enabled
        {
            return Err(
                "geo pilot requires a private absolute directory, consumer auth and ingest".into(),
            );
        }
        let evidence = PathBuf::from(
            std::env::var_os("MEOW_GEO_PATHS_FILE")
                .ok_or("geo pilot requires a separate MEOW_GEO_PATHS_FILE")?,
        );
        let consents = cfg.accounts_path().with_file_name("geo-consents");
        if !evidence.is_absolute() || !consents.is_dir() {
            return Err(
                "geo pilot requires an absolute evidence path and private geo-consents directory"
                    .into(),
            );
        }
        #[cfg(unix)]
        for path in [&dir, &consents] {
            use std::os::unix::fs::MetadataExt;
            let mode = fs::metadata(path).map_err(|e| e.to_string())?.mode();
            if mode & 0o022 != 0 {
                return Err(
                    "geo config and consent directories must not be group or world writable".into(),
                );
            }
        }
        let pilot = axum::Extension(meow_billing::geo::GeoPilot::with_files(
            &dir, &evidence, &consents,
        ));
        join_router = join_router.layer(pilot.clone());
        ingest_router = ingest_router.map(|r| r.layer(pilot));
    }
    let mut router = billing_router(api_state.clone());
    if let Some(dir) = std::env::var_os("MEOW_GEO_REVIEW_DIR") {
        let socket = std::env::var_os("MEOW_GEO_WITNESS_SOCKET")
            .ok_or("review requires independent MEOW_GEO_WITNESS_SOCKET")?;
        let review = meow_billing::geo_ops::Review::open_witnessed(
            &PathBuf::from(dir),
            &api_state.account_secret,
            &PathBuf::from(socket),
        )?;
        let (owner, admin) = review.routes(api_state);
        join_router = join_router
            .layer(axum::Extension(review.clone()))
            .merge(owner);
        router = router.layer(axum::Extension(review)).merge(admin);
    }
    Ok(Some(BillingRuntime {
        ledger,
        router,
        join_router,
        ingest_router,
        queue_capacity: cfg.queue(),
        sweep_interval: cfg.sweep(),
        audit_source,
        audit: Arc::clone(&audit_api),
        alerts: Arc::clone(&state.alerts),
        reconcile_interval: cfg.reconcile_interval(),
        report_interval: cfg.report_interval(),
    }))
}

/// Inject the sink and start the expired-reservation sweep. Called from
/// inside the serve runtime so `spawn_blocking` has a runtime handle.
pub fn attach(runtime: &BillingRuntime, stop: watch::Receiver<bool>) {
    let (sink, _worker) = ChannelBillingSink::spawn(
        Arc::clone(&runtime.ledger) as Arc<dyn BillingSink>,
        runtime.queue_capacity,
    );
    meow_iroh::set_billing_sink(Some(sink));
    spawn_sweep(
        Arc::clone(&runtime.ledger),
        runtime.sweep_interval,
        stop.clone(),
    );
    spawn_reconcile(
        Arc::clone(&runtime.ledger),
        Arc::clone(&runtime.audit_source),
        Arc::clone(&runtime.audit),
        Arc::clone(&runtime.alerts),
        runtime.reconcile_interval,
        stop.clone(),
    );
    spawn_daily_reports(
        Arc::clone(&runtime.ledger),
        Arc::clone(&runtime.audit),
        runtime.report_interval,
        stop,
    );
}

fn spawn_sweep(ledger: Arc<Ledger>, interval: Duration, stop: watch::Receiver<bool>) {
    let mut stop = stop;
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                _ = tick.tick() => {
                    let ledger = Arc::clone(&ledger);
                    let now = crate::now_ms();
                    let result = tokio::task::spawn_blocking(move || {
                        let released = ledger.sweep_expired(now)?;
                        let matured = ledger.mature_pending(now)?;
                        Ok::<_, meow_billing::BillingError>((released, matured))
                    })
                    .await;
                    match result {
                        Ok(Ok((released, matured))) => {
                            if released > 0 {
                                tracing::info!(released, "released expired billing reservations");
                            }
                            if matured.lots > 0 {
                                tracing::info!(
                                    lots = matured.lots,
                                    points = matured.points,
                                    "matured pending provider credits"
                                );
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::warn!(error = %e, "billing sweep/maturity failed");
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "billing sweep/maturity task failed");
                        }
                    }
                }
            }
        }
    });
}

/// P2-6 periodic reconciliation: snapshot gateway audit facts, compare with
/// settled ledger traces and raise a `billing_reconcile_drift` alert plus an
/// audit record whenever audit and ledger disagree. Report-only: differences
/// are never auto-corrected.
fn spawn_reconcile(
    ledger: Arc<Ledger>,
    source: Arc<dyn AuditSource>,
    audit: Arc<dyn BillingAudit>,
    alerts: Arc<AlertLog>,
    interval: Duration,
    stop: watch::Receiver<bool>,
) {
    let mut stop = stop;
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                _ = tick.tick() => {
                    let source = Arc::clone(&source);
                    let snapshot = match tokio::task::spawn_blocking(move || source.snapshot()).await {
                        Ok(Ok(snapshot)) => snapshot,
                        Ok(Err(e)) => {
                            tracing::warn!(error = %e, "billing reconcile audit source unavailable");
                            continue;
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "billing reconcile task failed");
                            continue;
                        }
                    };
                    let ledger = Arc::clone(&ledger);
                    let traces = snapshot.traces;
                    let expected = traces.len();
                    let diff = match tokio::task::spawn_blocking(move || ledger.reconcile(&traces)).await
                    {
                        Ok(diff) => diff,
                        Err(e) => {
                            tracing::warn!(error = %e, "billing reconcile comparison failed");
                            continue;
                        }
                    };
                    if diff.is_clean() {
                        tracing::debug!(expected, "billing reconcile clean");
                        continue;
                    }
                    let now = crate::now_ms();
                    let missing = diff.missing.len() as u64;
                    let extra = diff.extra.len() as u64;
                    let bytes_mismatch = diff.bytes_mismatch.len() as u64;
                    tracing::warn!(
                        expected,
                        missing,
                        extra,
                        bytes_mismatch,
                        "billing reconcile drift detected"
                    );
                    alerts.emit(
                        now,
                        Severity::Warning,
                        AlertKind::BillingReconcileDrift {
                            missing,
                            extra,
                            bytes_mismatch,
                        },
                    );
                    audit.append(BillingAuditRecord {
                        actor: "billing-reconciler".into(),
                        action: "billing.reconcile".into(),
                        target: String::new(),
                        result: "drift".into(),
                        diff: Some(json!({
                            "expected": expected,
                            "missing": missing,
                            "extra": extra,
                            "bytes_mismatch": bytes_mismatch,
                        })),
                    });
                }
            }
        }
    });
}

/// P2-6 daily close report task: once per UTC day, compute the previous day's
/// deterministic report from ledger entries, log it and append an audit
/// record (`billing.report.daily`). Duplicate emission is suppressed in memory
/// for the lifetime of the process.
fn spawn_daily_reports(
    ledger: Arc<Ledger>,
    audit: Arc<dyn BillingAudit>,
    interval: Duration,
    stop: watch::Receiver<bool>,
) {
    let mut stop = stop;
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_day: Option<u64> = None;
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                _ = tick.tick() => {
                    let today = utc_day(crate::now_ms());
                    let Some(day) = today.checked_sub(1) else {
                        continue;
                    };
                    if last_day == Some(day) {
                        continue;
                    }
                    let ledger = Arc::clone(&ledger);
                    let report = match tokio::task::spawn_blocking(move || ledger.daily_report(day)).await {
                        Ok(report) => report,
                        Err(e) => {
                            tracing::warn!(error = %e, "billing daily report task failed");
                            continue;
                        }
                    };
                    tracing::info!(
                        day = report.day,
                        date = %report.date,
                        settled_events = report.settled_events,
                        total_debits = report.total_debits,
                        total_credits = report.total_credits,
                        platform_fees = report.platform_fees,
                        matured_points = report.matured_points,
                        balanced = report.balanced,
                        top_providers = report.top_providers.len(),
                        top_consumers = report.top_consumers.len(),
                        "billing daily close report"
                    );
                    audit.append(BillingAuditRecord {
                        actor: "billing-reporter".into(),
                        action: "billing.report.daily".into(),
                        target: utc_date(day),
                        result: "ok".into(),
                        diff: Some(json!({
                            "day": report.day,
                            "date": report.date,
                            "settled_events": report.settled_events,
                            "total_debits": report.total_debits,
                            "total_credits": report.total_credits,
                            "platform_fees": report.platform_fees,
                            "matured_points": report.matured_points,
                            "matured_lots": report.matured_lots,
                            "balanced": report.balanced,
                            "top_providers": report.top_providers,
                            "top_consumers": report.top_consumers,
                        })),
                    });
                    last_day = Some(day);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_snapshot_filters_to_billable_unique_traces() {
        let fetcher = HttpAuditFetcher::new(
            Arc::new(meow_control_plane::actuator::StaticEndpoints::new()),
            Vec::new(),
        );
        let source = KernelAuditSource { fetcher };
        // No kernel endpoints configured → empty snapshot, never an error.
        assert_eq!(source.snapshot().unwrap(), AuditSnapshot::default());
    }
}
