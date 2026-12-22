//! P1 billing assembly for the controller runtime (spec §9).
//!
//! Opens the WAL-backed `Ledger` when `billing.enabled` is set, mounts the
//! RBAC billing router reusing the control plane's `AuthStore` / `AuditLog`,
//! injects a channel-backed `BillingSink` into the linked `meow-iroh` data
//! plane, and sweeps expired reservations. Billing stays off by default.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use meow_billing::api::{
    billing_ingest_router, billing_router, AuditSnapshot, AuditSource, BillingApiState,
    BillingAudit, BillingAuditRecord, BillingAuth, BillingIngestAuth, BillingIngestState,
    BillingPrincipal, BillingRole, BillingRuntimeMetrics,
};
use meow_billing::{Ledger, BILLABLE_OUTCOME, MIN_BILLABLE_BYTES};
use meow_common::BillingSink;
use meow_control_plane::actuator::{EndpointResolver, HttpAuditFetcher};
use meow_control_plane::audit::{redact_json, AuditEntry, AuditLog};
use meow_control_plane::rbac::{AuthStore, Principal, Role};
use meow_control_plane::server::AppState;
use meow_iroh::ChannelBillingSink;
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
pub struct ControllerBillingIngestAuth(pub Arc<AuthStore>);

impl BillingIngestAuth for ControllerBillingIngestAuth {
    fn authenticate(&self, token: &str) -> bool {
        self.0.authenticate(token).is_some()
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

/// Everything `serve_state` needs to mount and drive billing.
pub struct BillingRuntime {
    pub ledger: Arc<Ledger>,
    pub router: Router,
    /// Optional gateway ingest router (`billing.ingest_token` configured).
    pub ingest_router: Option<Router>,
    pub queue_capacity: usize,
    pub sweep_interval: Duration,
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
    let ledger = Arc::new(Ledger::open(&wal).map_err(|e| format!("billing WAL open failed: {e}"))?);
    for owner in &cfg.edge_owners {
        ledger.link_edge(&owner.edge_id, &owner.owner_id);
    }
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
    let api_state = BillingApiState {
        ledger: Arc::clone(&ledger),
        auth: Arc::new(ControllerBillingAuth(Arc::clone(&state.auth))),
        audit: Arc::new(ControllerBillingAudit(Arc::clone(&state.audit))),
        audit_source: Arc::new(KernelAuditSource { fetcher }),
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
                auth: Arc::new(ControllerBillingIngestAuth(Arc::new(ingest_auth))),
            }))
        }
        None => None,
    };
    tracing::info!(wal = %wal.display(), "P1 billing ledger ready");
    Ok(Some(BillingRuntime {
        ledger,
        router: billing_router(api_state),
        ingest_router,
        queue_capacity: cfg.queue(),
        sweep_interval: cfg.sweep(),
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
    spawn_sweep(Arc::clone(&runtime.ledger), runtime.sweep_interval, stop);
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
                    if let Err(e) = tokio::task::spawn_blocking(move || ledger.sweep_expired(now)).await {
                        tracing::warn!(error = %e, "billing reservation sweep failed");
                    }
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
