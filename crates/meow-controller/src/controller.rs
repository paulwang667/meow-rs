//! Production assembly and serve loop for the cluster control plane.
//!
//! Wires the real actuators (`HttpActuator`, `HttpOperationActuator`,
//! `HttpConfigFetcher`) from `EndpointResolver` configured out-of-band, the
//! versioned SEC-04 `SecurityStore`, the CP-04 agent mTLS listener, and the
//! periodic OBS-05 health/drift sweeps. When `billing.enabled` is set it also
//! mounts the P1 points ledger API and injects a channel-backed sink.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::serve::Listener as _;
use meow_control_plane::actuator::{
    EndpointResolver, HttpActuator, HttpConfigFetcher, HttpOperationActuator, KernelEndpoint,
    StaticEndpoints,
};
use meow_control_plane::agent::AgentHub;
use meow_control_plane::audit::AuditLog;
use meow_control_plane::config::ConfigStore;
use meow_control_plane::observability::{AlertKind, DriftDetector, FleetAggregator, Severity};
use meow_control_plane::operation::OperationEngine;
use meow_control_plane::rbac::{AuthStore, Principal};
use meow_control_plane::registry::InstanceRegistry;
use meow_control_plane::rollout::{MaintenanceWindow, RolloutEngine};
use tokio::sync::watch;

use meow_control_plane::server::{build_router, AppState, DEFAULT_HEARTBEAT_TTL_MS};
use meow_control_plane::tls::{SecurityStore, TransportSecurityConfig};

use crate::billing::BillingRuntime;
use crate::config::{parse_role, ControllerConfig, MaintenanceWindowConfig, SecretRef};
use crate::tls_runtime::{bind_tls, framed_link, HttpsListener};

/// Default interval for periodic drift checks when not configured.
const DEFAULT_DRIFT_INTERVAL: Duration = Duration::from_secs(60);
/// Default interval for periodic health sweeps when not configured.
const DEFAULT_HEALTH_INTERVAL: Duration = Duration::from_secs(15);

/// Resolve every configured kernel endpoint (URL + out-of-band secret).
/// Rollout, operation, drift and billing reconciliation share this shape so
/// an instance's URL and secret are configured exactly once.
fn kernel_resolver(config: &ControllerConfig) -> Result<StaticEndpoints, String> {
    let endpoints = StaticEndpoints::new();
    for ep in &config.kernel_endpoints {
        let secret = ep
            .secret
            .as_ref()
            .map(SecretRef::resolve)
            .transpose()?
            .unwrap_or_default();
        let mut endpoint = KernelEndpoint::new(&ep.base_url, secret);
        if let Some(timeout) = ep.timeout_ms {
            endpoint = endpoint.with_timeout_ms(timeout);
        }
        endpoints.insert(&ep.instance_id, endpoint);
    }
    Ok(endpoints)
}

/// Assemble the full `AppState` from a validated controller config.
///
/// All three kernel-facing components (rollout, operation, drift) share one
/// `EndpointResolver`, so an instance's URL and secret are configured once.
pub fn build_state(config: &ControllerConfig) -> Result<AppState, String> {
    config.validate()?;
    let now_ms = crate::now_ms();

    let mut auth = AuthStore::new();
    for token in &config.tokens {
        let value = token.token.resolve()?;
        if value.is_empty() {
            return Err(format!("token {} resolves to an empty value", token.id));
        }
        auth.insert(
            &value,
            Principal {
                id: token.id.clone(),
                name: token.name.clone(),
                role: parse_role(&token.role)?,
            },
        );
    }

    let resolver: Arc<dyn meow_control_plane::EndpointResolver> =
        Arc::new(kernel_resolver(config)?);

    let registry = Arc::new(InstanceRegistry::new());
    let fleet = Arc::new(FleetAggregator::new());
    let agent = Arc::new(AgentHub::new(Arc::clone(&registry)).with_fleet(Arc::clone(&fleet)));
    let security = Arc::new(SecurityStore::new());
    let sec_config = TransportSecurityConfig {
        https: config.https.to_security_https(),
        agent_mtls: config.agent_mtls.to_security_mtls(),
    };
    security
        .apply(sec_config, "startup", now_ms)
        .map_err(|issues| {
            format!(
                "transport security configuration invalid: {}",
                issues.join("; ")
            )
        })?;

    let window = config.maintenance_window.map_or_else(
        || MaintenanceWindow::new(0, 24),
        MaintenanceWindowConfig::window,
    );
    let rollout = Arc::new(RolloutEngine::new(
        Arc::new(HttpActuator::new(Arc::clone(&resolver))),
        window,
    ));
    let operation = Arc::new(OperationEngine::new(Arc::new(HttpOperationActuator::new(
        Arc::clone(&resolver),
    ))));
    let drift = Arc::new(DriftDetector::new(Arc::new(HttpConfigFetcher::new(
        resolver,
    ))));

    Ok(AppState {
        registry,
        auth: Arc::new(auth),
        audit: Arc::new(AuditLog::new()),
        config: Arc::new(ConfigStore::new()),
        rollout,
        operation,
        agent,
        security,
        alerts: Arc::new(meow_control_plane::AlertLog::new()),
        drift,
        fleet,
        heartbeat_ttl_ms: config.heartbeat_ttl_ms.unwrap_or(DEFAULT_HEARTBEAT_TTL_MS),
        agent_command_timeout_ms: meow_control_plane::server::DEFAULT_AGENT_COMMAND_TIMEOUT_MS,
    })
}

/// Assemble the optional P1 billing runtime from the same config and state.
/// Constructed outside an async context (the audit fetcher owns a blocking
/// HTTP client), so `run_on_runtime` calls this alongside `build_state`.
pub fn build_billing(
    config: &ControllerConfig,
    state: &AppState,
) -> Result<Option<BillingRuntime>, String> {
    let resolver: Arc<dyn meow_control_plane::EndpointResolver> =
        Arc::new(kernel_resolver(config)?);
    crate::billing::build(config, state, resolver)
}

/// Run the control plane until `shutdown` resolves.
///
/// When `https.enabled` is true the management API is served over BoringSSL
/// HTTPS on `listen`; otherwise `listen` is plain HTTP (intended for loopback
/// behind a TLS reverse proxy). When `agent_mtls.enabled` is true a separate
/// mTLS listener accepts CP-04 agent tunnels.
pub async fn run(
    config: ControllerConfig,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), String> {
    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        shutdown.await;
        let _ = stop_tx.send(true);
    });
    // `AppState` owns `reqwest::blocking` clients whose internal runtimes must
    // never be dropped on a tokio worker. Build and serve on a dedicated
    // runtime driven from a blocking thread, and drop the state there.
    tokio::task::spawn_blocking(move || run_on_runtime(config, stop_rx))
        .await
        .map_err(|e| format!("controller runtime stopped unexpectedly: {e}"))?
}

fn run_on_runtime(config: ControllerConfig, stop_rx: watch::Receiver<bool>) -> Result<(), String> {
    // Construct the blocking HTTP clients BEFORE entering an async context:
    // `reqwest::blocking::Client::builder().build()` creates and drops a
    // temporary runtime of its own, which panics inside tokio workers.
    let state = build_state(&config)?;
    let billing = build_billing(&config, &state)?;
    let holder = state.clone();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("controller runtime init failed: {e}"))?;
    let result =
        rt.block_on(async move { serve_state(&state, &config, stop_rx, billing.as_ref()).await });
    // Cancel all tasks on this thread (not inside an async context), then drop
    // the last `AppState` handle so the blocking HTTP clients' runtimes are
    // torn down safely.
    rt.shutdown_timeout(Duration::from_millis(200));
    drop(holder);
    result
}

async fn serve_state(
    state: &AppState,
    config: &ControllerConfig,
    stop_rx: watch::Receiver<bool>,
    billing: Option<&BillingRuntime>,
) -> Result<(), String> {
    let mut router = build_router(state.clone());
    router = router.merge(crate::console::console_router());
    router = router.merge(crate::portal::portal_router());
    // Public read-only network snapshot for the platform site. Reads coarse
    // counters from the configured kernel endpoints, never from the request.
    let kernel_endpoints = kernel_resolver(config)?;
    let snapshot_endpoints: Vec<_> = config
        .kernel_endpoints
        .iter()
        .filter_map(|ep| kernel_endpoints.resolve(&ep.instance_id))
        .collect();
    router = router.merge(crate::network_snapshot::network_snapshot_router(
        crate::network_snapshot::NetworkSnapshotState::new(snapshot_endpoints),
    ));
    if let Some(runtime) = billing {
        router = router.merge(runtime.router.clone());
        router = router.merge(runtime.join_router.clone());
        if let Some(ingest) = &runtime.ingest_router {
            router = router.merge(ingest.clone());
        }
    }

    // Background OBS-05 sweeps: health TTL and report-only drift checks.
    spawn_periodic_tasks(state, config, stop_rx.clone());

    // P1 billing: inject the channel-backed sink and sweep expired holds.
    if let Some(runtime) = billing {
        crate::billing::attach(runtime, stop_rx.clone());
    }

    // CP-04 agent mTLS listener.
    if config.agent_mtls.enabled {
        let listen = config
            .agent_mtls
            .listen
            .as_deref()
            .ok_or("agent_mtls.listen is required")?;
        let acceptor = config.agent_mtls.acceptor()?;
        let mut agent_listener = bind_tls(listen, acceptor).await?;
        tracing::info!(addr = %HttpsListener::local_addr(&agent_listener), "agent mTLS listener ready");
        let hub = Arc::clone(&state.agent);
        let mut agent_stop = stop_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = agent_stop.changed() => break,
                    (stream, _peer) = agent_listener.accept() => {
                        let link = framed_link(stream);
                        let hub = Arc::clone(&hub);
                        tokio::spawn(async move {
                            match hub.accept(link, crate::now_ms()).await {
                                Ok(id) => tracing::info!(instance_id = %id, "agent connected"),
                                Err(e) => tracing::warn!(error = %e, "agent session failed"),
                            }
                        });
                    }
                }
            }
        });
    }

    async fn wait_stop(mut rx: watch::Receiver<bool>) {
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }

    if config.https.enabled {
        let acceptor = config.https.acceptor()?;
        let listener = bind_tls(&config.listen, acceptor).await?;
        tracing::info!(addr = %HttpsListener::local_addr(&listener), "control-plane HTTPS ready");
        axum::serve(listener, router)
            .with_graceful_shutdown(wait_stop(stop_rx))
            .await
            .map_err(|e| format!("control-plane HTTPS serve failed: {e}"))
    } else {
        let listener = tokio::net::TcpListener::bind(&config.listen)
            .await
            .map_err(|e| format!("cannot bind {}: {e}", config.listen))?;
        tracing::info!(addr = %listener.local_addr().map_err(|e| e.to_string())?, "control-plane HTTP ready");
        axum::serve(listener, router)
            .with_graceful_shutdown(wait_stop(stop_rx))
            .await
            .map_err(|e| format!("control-plane HTTP serve failed: {e}"))
    }
}

fn spawn_periodic_tasks(state: &AppState, config: &ControllerConfig, stop: watch::Receiver<bool>) {
    let registry = Arc::clone(&state.registry);
    let alerts = Arc::clone(&state.alerts);
    let ttl = state.heartbeat_ttl_ms;
    let health_interval = config
        .health_sweep_interval_secs
        .map_or(DEFAULT_HEALTH_INTERVAL, Duration::from_secs)
        .max(Duration::from_millis(100));
    let mut health_stop = stop.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(health_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = health_stop.changed() => break,
                _ = tick.tick() => {
                    let now = crate::now_ms();
                    for stale in registry.sweep(ttl, now) {
                        alerts.emit(now, Severity::Warning, AlertKind::InstanceOffline {
                            instance_id: stale.id,
                            previous_state: format!("{:?}", stale.previous).to_lowercase(),
                        });
                    }
                }
            }
        }
    });

    // Drift checks perform blocking HTTP; run each tick on a blocking worker.
    let drift = Arc::clone(&state.drift);
    let alerts = Arc::clone(&state.alerts);
    let drift_interval = config
        .drift_interval_secs
        .map_or(DEFAULT_DRIFT_INTERVAL, Duration::from_secs)
        .max(Duration::from_millis(100));
    let mut drift_stop = stop;
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(drift_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = drift_stop.changed() => break,
                _ = tick.tick() => {
                    let drift = Arc::clone(&drift);
                    let Ok(drifts) = tokio::task::spawn_blocking(move || drift.check()).await else {
                        continue;
                    };
                    let now = crate::now_ms();
                    for d in drifts {
                        alerts.emit(now, Severity::Warning, AlertKind::DriftDetected {
                            instance_id: d.instance_id,
                            expected_hash: d.expected_hash,
                            actual_hash: d.actual_hash.unwrap_or_else(|| "<unreachable>".into()),
                        });
                    }
                }
            }
        }
    });
}
