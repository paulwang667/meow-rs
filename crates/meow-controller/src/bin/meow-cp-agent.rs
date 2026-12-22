//! Production agent daemon binary: `meow-cp-agent --config agent.json`.

use std::path::PathBuf;

use clap::Parser;
use meow_controller::agent_daemon;
use meow_controller::config::AgentConfig;

#[derive(Parser)]
#[command(
    name = "meow-cp-agent",
    version,
    about = "meow cluster control-plane agent"
)]
struct Args {
    /// Path to the agent JSON config (secrets referenced via env/file).
    #[arg(short = 'f', long = "config")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cfg = AgentConfig::load(&Args::parse().config)
        .map_err(|e| anyhow::anyhow!("agent config error: {e}"))?;
    agent_daemon::run(cfg, shutdown_signal())
        .await
        .map_err(|e| anyhow::anyhow!("agent daemon failed: {e}"))
}

async fn shutdown_signal() {
    match tokio::signal::ctrl_c().await {
        Ok(()) => {}
        Err(e) => tracing::warn!(error = %e, "ctrl-c listener failed"),
    }
}
