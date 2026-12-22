//! Production agent daemon (CP-04 / OBS-05).
//!
//! Runs on the instance host: dials the controller's mTLS agent listener,
//! registers with a `Hello` frame, sends periodic heartbeats and real
//! `/statistics` + `/connections` metrics samples, and serves inbound
//! commands against the local kernel `external-controller`. The controller
//! secret is resolved locally and only ever added to loopback/host-local
//! requests; it never enters the wire protocol or logs.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use meow_control_plane::actuator::HttpCommandExecutor;
use meow_control_plane::agent::{Agent, AgentHeartbeat, AgentMessage, MetricsFrame};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::config::AgentConfig;
use crate::tls_runtime::{connect_mtls, framed_link};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Run the agent daemon until `shutdown` resolves. Drops and reconnects the
/// mTLS session with linear backoff on any transport failure.
pub async fn run(
    config: AgentConfig,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), String> {
    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        shutdown.await;
        let _ = stop_tx.send(true);
    });
    // The agent owns a `reqwest::blocking` client; keep its internal runtime
    // off tokio workers by running the daemon on a dedicated runtime driven
    // from a blocking thread.
    tokio::task::spawn_blocking(move || run_on_runtime(config, stop_rx))
        .await
        .map_err(|e| format!("agent runtime stopped unexpectedly: {e}"))?
}

fn run_on_runtime(config: AgentConfig, mut stop: watch::Receiver<bool>) -> Result<(), String> {
    // Build the `reqwest::blocking` executor outside an async runtime.
    let agent = build_agent(&config)?;
    let holder = Arc::clone(&agent);
    let connector = config.tls.connector()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("agent runtime init failed: {e}"))?;
    let result = rt.block_on(async move {
        let backoff = Duration::from_millis(config.reconnect_backoff_ms);
        let started = Instant::now();
        loop {
            match run_session(&config, &connector, &agent, started, &mut stop).await {
                Ok(()) => return Ok(()),
                Err(e) => tracing::warn!(error = %e, "agent session closed; reconnecting"),
            }
            tokio::select! {
                _ = stop.changed() => return Ok(()),
                _ = tokio::time::sleep(backoff) => {}
            }
        }
    });
    rt.shutdown_timeout(Duration::from_millis(200));
    drop(holder);
    result
}

fn build_agent(config: &AgentConfig) -> Result<Arc<Agent>, String> {
    config.validate()?;
    let secret = config.secret()?;
    let executor = Arc::new(HttpCommandExecutor::new(&config.controller.base_url));
    let mut agent = Agent::new(&config.instance_id, &config.name, executor);
    if let Some(secret) = secret {
        agent = agent.with_secret(secret);
    }
    if let Some(tags) = config.tags.clone() {
        agent = agent.with_tags(tags);
    }
    Ok(Arc::new(agent))
}

async fn run_session(
    config: &AgentConfig,
    connector: &boring::ssl::SslConnector,
    agent: &Arc<Agent>,
    started: Instant,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), String> {
    let connect = async {
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&config.server))
            .await
            .map_err(|_| format!("connect to {} timed out", config.server))?
            .map_err(|e| format!("connect to {} failed: {e}", config.server))?;
        connect_mtls(connector, &config.tls.server_name, tcp).await
    };
    let tls = tokio::select! {
        _ = shutdown.changed() => return Ok(()),
        res = connect => res?,
    };
    let mut link = framed_link(tls);
    agent.hello(&link).map_err(|e| e.to_string())?;
    tracing::info!(instance_id = %agent.instance_id(), "agent connected to controller");

    let (stop_tx, stop_rx) = watch::channel(false);
    let sender = link.sender();
    let latest = Arc::new(Mutex::new(None::<MetricsFrame>));
    let heartbeat_interval = Duration::from_secs(config.heartbeat_interval_secs);
    let metrics_interval = Duration::from_secs(config.metrics_interval_secs);

    let mut hb_stop = stop_rx.clone();
    let hb_sender = sender.clone();
    let hb_latest = Arc::clone(&latest);
    let hb_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(heartbeat_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = hb_stop.changed() => break,
                _ = tick.tick() => {
                    let frame = hb_latest.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
                    let hb = AgentHeartbeat {
                        controller_version: AGENT_VERSION.to_owned(),
                        config_version: String::new(),
                        config_hash: String::new(),
                        mode: "agent".into(),
                        uptime_secs: started.elapsed().as_secs(),
                        traffic_up: frame.as_ref().map_or(0, |f| f.traffic_up),
                        traffic_down: frame.as_ref().map_or(0, |f| f.traffic_down),
                        active_connections: frame.as_ref().map_or(0, |f| f.active_connections),
                    };
                    if hb_sender.send(AgentMessage::Heartbeat(hb)).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut metrics_stop = stop_rx;
    let metrics_sender = sender;
    let metrics_agent = Arc::clone(agent);
    let metrics_latest = Arc::clone(&latest);
    let metrics_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(metrics_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = metrics_stop.changed() => break,
                _ = tick.tick() => {
                    let ts = now_ms();
                    let sampler = Arc::clone(&metrics_agent);
                    let sample = tokio::task::spawn_blocking(move || {
                        sampler.sample_metrics(ts)
                    })
                    .await
                    .unwrap_or_default();
                    if let Some(frame) = sample {
                        *metrics_latest.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
                            Some(frame.clone());
                        if metrics_sender.send(AgentMessage::Metrics(frame)).is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    let result = tokio::select! {
        _ = shutdown.changed() => Ok(()),
        res = agent.serve(&mut link) => res.map_err(|e| e.to_string()),
    };
    let _ = stop_tx.send(true);
    hb_task.abort();
    metrics_task.abort();
    result
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
