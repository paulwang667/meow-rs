//! Production control-plane binary: `meow-controller --config controller.json`.

use std::path::PathBuf;

use clap::Parser;
use meow_controller::config::ControllerConfig;
use meow_controller::controller;

#[derive(Parser)]
#[command(
    name = "meow-controller",
    version,
    about = "meow cluster control plane"
)]
struct Args {
    /// Path to the controller JSON config (secrets referenced via env/file).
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

    let cfg = ControllerConfig::load(&Args::parse().config)
        .map_err(|e| anyhow::anyhow!("controller config error: {e}"))?;
    controller::run(cfg, shutdown_signal())
        .await
        .map_err(|e| anyhow::anyhow!("controller failed: {e}"))
}

async fn shutdown_signal() {
    match tokio::signal::ctrl_c().await {
        Ok(()) => {}
        Err(e) => tracing::warn!(error = %e, "ctrl-c listener failed"),
    }
}
