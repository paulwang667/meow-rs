//! Standby rehearsal only. Fresh WAL, no billing workers, no mutating routes.
use anyhow::{ensure, Context, Result};
use axum::{
    extract::Request,
    http::{Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use meow_controller::{config::ControllerConfig, controller, tls_runtime::bind_tls};
use serde_json::json;
use std::{fs, time::Duration};

async fn read_only(req: Request, next: Next) -> Response {
    if req.method() != Method::GET
        || !matches!(
            req.uri().path(),
            "/api/v1/billing/ingest/edges/authorized" | meow_common::geo::V2_PATH
        )
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}

fn main() -> Result<()> {
    ensure!(
        !std::env::vars_os().any(|(k, _)| k.to_string_lossy().starts_with("MEOW_")),
        "unexpected service environment"
    );
    // Exclusive creation prevents accidental reuse of a previous or live ledger.
    fs::create_dir("wal").context("fresh private working directory required")?;
    let cfg: ControllerConfig = serde_json::from_value(json!({
        "listen":"127.0.0.1:0",
        "https":{"enabled":true,"min_tls_version":"tls13","cert":"ledger.crt","key":"ledger.key"},
        "tokens":[{"id":"lab","name":"lab","role":"viewer","token":{"file":"viewer.token"}}],
        "billing":{"enabled":true,"wal_dir":fs::canonicalize("wal")?,
        "ingest_token":{"file":"ingest.token"},"account":{"hmac_secret":{"file":"account.token"}},
        "consumption":{"enabled":false}}
    }))?;
    cfg.validate().map_err(anyhow::Error::msg)?;
    let state = controller::build_state(&cfg).map_err(anyhow::Error::msg)?;
    let mut runtime = controller::build_billing(&cfg, &state)
        .map_err(anyhow::Error::msg)?
        .context("missing runtime")?;
    let router = runtime
        .ingest_router
        .take()
        .context("missing ingest")?
        .layer(middleware::from_fn(read_only));
    let before = runtime.ledger.counters();
    // seq is the next entry number, starting at one for an empty WAL.
    let empty = meow_billing::LedgerCounters {
        seq: 1,
        ..Default::default()
    };
    ensure!(before == empty, "expected empty ledger");
    let tls = cfg.https.acceptor().map_err(anyhow::Error::msg)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let listener = bind_tls(&cfg.listen, tls)
                .await
                .map_err(anyhow::Error::msg)?;
            fs::write(
                "starting",
                json!({"port":listener.local_addr().port()}).to_string(),
            )?;
            fs::rename("starting", "ready.json")?;
            let serve = axum::serve(listener, router).with_graceful_shutdown(async {
                while !std::path::Path::new("stop").exists() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            });
            tokio::time::timeout(Duration::from_secs(120), async { serve.await }).await??;
            Ok::<_, anyhow::Error>(())
        })?;
    ensure!(runtime.ledger.counters() == before, "ledger changed");
    println!("ledger unchanged");
    Ok(())
}
