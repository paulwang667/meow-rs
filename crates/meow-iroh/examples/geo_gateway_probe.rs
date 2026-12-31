//! One-shot, loopback-only readiness probe. Never installs a dispatcher or sink.
use iroh::{endpoint::presets::Minimal, Endpoint, RelayMode, SecretKey};
use meow_iroh::{parse_secret_hex, wire, IrohGateway};
use serde_json::{json, Value};
use std::{collections::HashMap, error::Error, fs, time::Duration};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    if std::env::vars_os().any(|(k, _)| k.to_string_lossy().starts_with("MEOW_")) {
        return Err("unexpected service environment".into());
    }
    let port: u16 = std::env::args()
        .nth(1)
        .ok_or("missing ledger port")?
        .parse()?;
    let key = parse_secret_hex(&fs::read_to_string("gateway.key")?)?;
    let gateway = IrohGateway::new(key, Some(HashMap::new()), Duration::from_secs(2));
    let endpoint = Endpoint::builder(Minimal)
        .secret_key(SecretKey::from_bytes(&key))
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")?
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await?;
    let addrs = endpoint.bound_sockets();
    if addrs.is_empty()
        || !addrs.iter().all(|a| a.ip().is_loopback())
        || endpoint.id() != gateway.endpoint_id()
        || !gateway.admission_enabled()
    {
        return Err("unsafe endpoint".into());
    }
    gateway.install_endpoint(endpoint);
    let token = fs::read_to_string("ingest.token")?;
    let cert = reqwest::Certificate::from_pem(&fs::read("ledger.crt")?)?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tls_certs_only([cert])
        .timeout(Duration::from_secs(4))
        .build()?;
    let root = format!("https://127.0.0.1:{port}");
    let v1 = client
        .get(format!("{root}/api/v1/billing/ingest/edges/authorized"))
        .bearer_auth(token.trim())
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    if v1["edges"] != json!([]) {
        return Err("unexpected v1 authorization".into());
    }
    let v2 = client
        .get(format!(
            "{root}{}?version=2&gateway_id={}&nonce={}&credential_hash=cred_0123456789abcdef",
            meow_common::geo::V2_PATH,
            gateway.endpoint_id(),
            hex::encode(rand::random::<[u8; 16]>())
        ))
        .bearer_auth(token.trim())
        .send()
        .await?;
    if v2.status() != reqwest::StatusCode::NOT_FOUND
        || !v2.text().await?.contains("geo_disabled")
        || gateway.edge_count() != 0
        || !gateway.admission_snapshot().is_empty()
    {
        return Err("expected disabled geo and empty edge set".into());
    }
    gateway.shutdown().await;
    println!(
        "{}",
        json!({"gateway_id":gateway.endpoint_id().to_string(),"v1":0,"v2":"geo_disabled","edges":0})
    );
    Ok(())
}
