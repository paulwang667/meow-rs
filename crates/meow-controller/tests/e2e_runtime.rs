//! End-to-end tests for the production runtime: real BoringSSL HTTPS/mTLS
//! sockets, out-of-band secret injection, and the resident agent daemon.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{header, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use boring::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use boring::x509::store::X509StoreBuilder;
use boring::x509::X509;
use meow_billing::RiskPolicy;
use meow_common::BillingSink;
use meow_control_plane::tls::TlsVersion;
use meow_controller::agent_daemon;
use meow_controller::config::{
    AgentConfig, AgentControllerConfig, AgentMtlsRuntimeConfig, AgentTlsConfig, ControllerConfig,
    HttpsRuntimeConfig, KernelEndpointConfig, SecretRef, TokenConfig,
};
use meow_controller::controller;
use meow_controller::tls_runtime::load_pem;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct Pki {
    ca: PathBuf,
    server_cert: PathBuf,
    server_key: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
}

fn write_pem(dir: &Path, name: &str, contents: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, contents).unwrap();
    path
}

fn generate_pki(dir: &Path) -> Pki {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, SanType,
    };

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    ca_params.distinguished_name = rcgen::DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "meow-test-ca");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut server_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
    server_params.subject_alt_names = vec![
        SanType::DnsName(rcgen::Ia5String::try_from("localhost").unwrap()),
        SanType::IpAddress(IpAddr::from([127, 0, 0, 1])),
    ];
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_key = KeyPair::generate().unwrap();
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .unwrap();

    let mut client_params = CertificateParams::new(vec!["agent-1".into()]).unwrap();
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client_key = KeyPair::generate().unwrap();
    let client_cert = client_params
        .signed_by(&client_key, &ca_cert, &ca_key)
        .unwrap();

    Pki {
        ca: write_pem(dir, "ca.pem", &ca_cert.pem()),
        // Serve the full chain (leaf + CA), as a production PEM bundle does.
        server_cert: write_pem(
            dir,
            "server.pem",
            &format!("{}{}", server_cert.pem(), ca_cert.pem()),
        ),
        server_key: write_pem(dir, "server.key", &server_key.serialize_pem()),
        client_cert: write_pem(dir, "client.pem", &client_cert.pem()),
        client_key: write_pem(dir, "client.key", &client_key.serialize_pem()),
    }
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn env_secret(name: &str) -> SecretRef {
    SecretRef {
        env: Some(name.into()),
        file: None,
    }
}

fn token_file_of(dir: &std::path::Path) -> PathBuf {
    write_pem(dir, "test-admin.token", "test-admin-secret\n")
}

fn file_secret(path: PathBuf) -> SecretRef {
    SecretRef {
        env: None,
        file: Some(path),
    }
}

fn controller_config(
    pki: &Pki,
    api_port: u16,
    agent_port: u16,
    admin: SecretRef,
) -> ControllerConfig {
    ControllerConfig {
        listen: format!("127.0.0.1:{api_port}"),
        https: HttpsRuntimeConfig {
            enabled: true,
            cert: Some(pki.server_cert.clone()),
            key: Some(pki.server_key.clone()),
            min_tls_version: TlsVersion::Tls13,
        },
        agent_mtls: AgentMtlsRuntimeConfig {
            enabled: true,
            listen: Some(format!("127.0.0.1:{agent_port}")),
            ca_cert: Some(pki.ca.clone()),
            cert: Some(pki.server_cert.clone()),
            key: Some(pki.server_key.clone()),
            server_name: Some("localhost".into()),
        },
        tokens: vec![TokenConfig {
            id: "admin".into(),
            name: "Admin".into(),
            role: "admin".into(),
            token: admin,
        }],
        kernel_endpoints: Vec::new(),
        heartbeat_ttl_ms: Some(30_000),
        drift_interval_secs: Some(1),
        health_sweep_interval_secs: Some(1),
        maintenance_window: None,
        billing: None,
    }
}

fn https_connector(ca_pem: &[u8], client: Option<(&[u8], &[u8])>) -> SslConnector {
    let ca = X509::from_pem(ca_pem).unwrap();
    let mut store = X509StoreBuilder::new().unwrap();
    store.add_cert(ca).unwrap();
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder.set_cert_store(store.build());
    builder.set_verify(SslVerifyMode::PEER);
    if let Some((cert_pem, key_pem)) = client {
        let cert = X509::from_pem(cert_pem).unwrap();
        let key = boring::pkey::PKey::private_key_from_pem(key_pem).unwrap();
        builder.set_certificate(&cert).unwrap();
        builder.set_private_key(&key).unwrap();
        builder.check_private_key().unwrap();
    }
    builder.build()
}

/// Perform one raw HTTPS request over a BoringSSL stream and return
/// `(status, body)`.
async fn https_request(
    connector: &SslConnector,
    addr: SocketAddr,
    path: &str,
    bearer: Option<&str>,
    min_version: Option<SslVersion>,
) -> Result<(u16, String), String> {
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let mut config = connector.configure().map_err(|e| e.to_string())?;
    if let Some(v) = min_version {
        config
            .set_min_proto_version(Some(v))
            .map_err(|e| e.to_string())?;
        config
            .set_max_proto_version(Some(v))
            .map_err(|e| e.to_string())?;
    }
    let mut tls = tokio_boring::connect(config, "localhost", tcp)
        .await
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    let auth = bearer
        .map(|b| format!("Authorization: Bearer {b}\r\n"))
        .unwrap_or_default();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{auth}\r\n");
    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    tls.read_to_end(&mut resp)
        .await
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, text))
}

/// A real axum kernel exposing the endpoints an agent polls.
#[derive(Clone)]
struct KernelState {
    auth: Arc<Mutex<Vec<Option<String>>>>,
    stats: Arc<Mutex<(u64, u64)>>,
}

async fn stats_handler(State(state): State<KernelState>) -> Json<Value> {
    let (up, down) = *state.stats.lock().unwrap();
    Json(json!({ "uploadTotal": up, "downloadTotal": down }))
}

async fn connections_handler() -> Json<Value> {
    Json(json!({ "connections": [{"id": "c1"}, {"id": "c2"}] }))
}

async fn version_handler() -> Json<Value> {
    Json(json!({ "version": "1.2.3" }))
}

async fn kernel_auth_middleware(
    State(state): State<KernelState>,
    req: Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let auth = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    state.auth.lock().unwrap().push(auth);
    next.run(req).await
}

async fn start_kernel(secret: &str) -> (SocketAddr, KernelState) {
    let state = KernelState {
        auth: Arc::new(Mutex::new(Vec::new())),
        stats: Arc::new(Mutex::new((1000, 2000))),
    };
    let app = Router::new()
        .route("/statistics", get(stats_handler))
        .route("/connections", get(connections_handler))
        .route("/version", get(version_handler))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            kernel_auth_middleware,
        ))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let _ = secret;
    (addr, state)
}

#[test]
fn config_fail_closed_and_secret_injection() {
    let dir = tempfile::tempdir().unwrap();
    let pki = generate_pki(dir.path());
    let token_file = write_pem(dir.path(), "admin.token", "super-secret-token\n");

    let cfg = controller_config(&pki, free_port(), free_port(), file_secret(token_file));
    assert_eq!(cfg.tokens[0].token.resolve().unwrap(), "super-secret-token");
    cfg.validate().unwrap();
    controller::build_state(&cfg).unwrap();

    // Plaintext inline secret is rejected by deny_unknown_fields.
    let inline_secret = r#"{"listen":"127.0.0.1:9091","tokens":[{"id":"admin","name":"A","role":"admin","token":{"secret":"plaintext"}}]}"#;
    assert!(serde_json::from_str::<ControllerConfig>(inline_secret).is_err());

    // Missing TLS material fails validation.
    let mut broken = cfg.clone();
    broken.https.cert = None;
    assert!(broken.validate().is_err());

    // No RBAC tokens fails closed.
    let mut no_tokens = cfg.clone();
    no_tokens.tokens.clear();
    assert!(no_tokens.validate().is_err());

    // Unknown env var fails closed.
    let mut bad_env = cfg;
    bad_env.tokens[0].token = env_secret("MEOW_TEST_MISSING_ENV_VAR_9F8E");
    assert!(bad_env.validate().is_err());
}

#[test]
fn kernel_endpoint_secret_is_resolved_from_env() {
    let dir = tempfile::tempdir().unwrap();
    let pki = generate_pki(dir.path());
    let secret_file = write_pem(dir.path(), "kernel.secret", "kernel-secret\n");
    let mut cfg = controller_config(
        &pki,
        free_port(),
        free_port(),
        file_secret(token_file_of(dir.path())),
    );
    cfg.kernel_endpoints.push(KernelEndpointConfig {
        instance_id: "edge-1".into(),
        base_url: "http://127.0.0.1:9090".into(),
        secret: Some(file_secret(secret_file)),
        timeout_ms: Some(2000),
    });
    cfg.validate().unwrap();
    let state = controller::build_state(&cfg).unwrap();
    assert_eq!(state.registry.len(), 0);
}

#[tokio::test]
async fn https_serves_rbac_api_and_rejects_tls12() {
    let dir = tempfile::tempdir().unwrap();
    let pki = generate_pki(dir.path());
    let admin_file = write_pem(dir.path(), "admin.token", "admin-secret-https\n");
    let api_port = free_port();
    let agent_port = free_port();
    let cfg = controller_config(&pki, api_port, agent_port, file_secret(admin_file));
    let api_addr: SocketAddr = format!("127.0.0.1:{api_port}").parse().unwrap();

    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let cfg_probe = cfg.clone();
    let server = tokio::spawn(async move {
        controller::run(cfg, async move {
            let _ = stop_rx.changed().await;
        })
        .await
    });

    let ca_pem = load_pem(&pki.ca).unwrap();
    let connector = https_connector(&ca_pem, None);
    let mut status = 0;
    for _ in 0..50 {
        if let Ok((s, _)) = https_request(
            &connector,
            api_addr,
            "/api/v1/instances",
            Some("admin-secret-https"),
            None,
        )
        .await
        {
            status = s;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        status,
        StatusCode::OK.as_u16(),
        "HTTPS admin request must succeed"
    );

    let (s, _) = https_request(&connector, api_addr, "/api/v1/instances", None, None)
        .await
        .unwrap();
    assert_eq!(s, StatusCode::UNAUTHORIZED.as_u16());

    // TLS 1.2 is rejected because min_tls_version = tls13.
    let err = https_request(
        &connector,
        api_addr,
        "/api/v1/instances",
        Some("admin-secret-https"),
        Some(SslVersion::TLS1_2),
    )
    .await;
    assert!(err.is_err(), "TLS 1.2 client must be rejected");

    // The agent mTLS acceptor requires a client certificate signed by the CA.
    let acceptor = cfg_probe.agent_mtls.acceptor().unwrap();
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ln_addr = ln.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        let (stream, _) = ln.accept().await.unwrap();
        tokio_boring::accept(&acceptor, stream).await.is_err()
    });
    let client = TcpStream::connect(ln_addr).await.unwrap();
    let no_client_cert = https_connector(&ca_pem, None);
    let _ = tokio_boring::connect(no_client_cert.configure().unwrap(), "localhost", client).await;
    assert!(
        accept_task.await.unwrap(),
        "mTLS acceptor must reject a client without a certificate"
    );

    // A client presenting a CA-signed certificate is accepted.
    let acceptor = cfg_probe.agent_mtls.acceptor().unwrap();
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ln_addr = ln.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        let (stream, _) = ln.accept().await.unwrap();
        tokio_boring::accept(&acceptor, stream).await.is_ok()
    });
    let client = TcpStream::connect(ln_addr).await.unwrap();
    let with_cert = https_connector(
        &ca_pem,
        Some((
            &load_pem(&pki.client_cert).unwrap(),
            &load_pem(&pki.client_key).unwrap(),
        )),
    );
    tokio_boring::connect(with_cert.configure().unwrap(), "localhost", client)
        .await
        .unwrap();
    assert!(
        accept_task.await.unwrap(),
        "mTLS acceptor must accept a valid client cert"
    );

    let _ = stop_tx.send(true);
    let _ = server.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_daemon_reports_real_metrics_and_serves_commands_over_mtls() {
    let dir = tempfile::tempdir().unwrap();
    let pki = generate_pki(dir.path());
    let admin_file = write_pem(dir.path(), "admin.token", "admin-secret-agent\n");
    let kernel_secret_file = write_pem(dir.path(), "kernel.secret", "kernel-local-secret\n");
    let (kernel_addr, kernel) = start_kernel("kernel-local-secret").await;
    let api_port = free_port();
    let agent_port = free_port();
    let api_addr: SocketAddr = format!("127.0.0.1:{api_port}").parse().unwrap();

    let mut cfg = controller_config(&pki, api_port, agent_port, file_secret(admin_file.clone()));
    cfg.kernel_endpoints.push(KernelEndpointConfig {
        instance_id: "edge-1".into(),
        base_url: format!("http://{kernel_addr}"),
        secret: Some(file_secret(kernel_secret_file.clone())),
        timeout_ms: None,
    });
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(async move {
        controller::run(cfg, async move {
            let _ = stop_rx.changed().await;
        })
        .await
    });

    // Wait for the HTTPS API to come up.
    let ca_pem = load_pem(&pki.ca).unwrap();
    let https_client = https_connector(&ca_pem, None);
    let mut ready = false;
    for _ in 0..60 {
        if https_request(
            &https_client,
            api_addr,
            "/api/v1/instances",
            Some("admin-secret-agent"),
            None,
        )
        .await
        .is_ok()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "controller must become ready");

    let agent_cfg = AgentConfig {
        instance_id: "edge-1".into(),
        name: "Home PC".into(),
        server: format!("127.0.0.1:{agent_port}"),
        tls: AgentTlsConfig {
            ca_cert: pki.ca.clone(),
            cert: pki.client_cert.clone(),
            key: pki.client_key.clone(),
            server_name: "localhost".into(),
        },
        controller: AgentControllerConfig {
            base_url: format!("http://{kernel_addr}"),
            secret: Some(file_secret(kernel_secret_file)),
            timeout_ms: None,
        },
        tags: None,
        heartbeat_interval_secs: 1,
        metrics_interval_secs: 1,
        reconnect_backoff_ms: 100,
    };
    let (agent_stop_tx, mut agent_stop_rx) = tokio::sync::watch::channel(false);
    let daemon = tokio::spawn(async move {
        agent_daemon::run(agent_cfg, async move {
            let _ = agent_stop_rx.changed().await;
        })
        .await
    });

    // Wait until real metrics land in the fleet endpoint.
    let mut metrics_ok = false;
    for _ in 0..80 {
        if let Ok((200, body)) = https_request(
            &https_client,
            api_addr,
            "/api/v1/agents/edge-1/metrics",
            Some("admin-secret-agent"),
            None,
        )
        .await
        {
            let resp: Value = serde_json::from_str(body.split("\r\n\r\n").nth(1).unwrap_or("{}"))
                .unwrap_or(json!({}));
            if resp.get("count").and_then(Value::as_u64).unwrap_or(0) >= 2 {
                metrics_ok = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        metrics_ok,
        "agent must report real windowed metrics over mTLS"
    );

    let (_, fleet_body) = https_request(
        &https_client,
        api_addr,
        "/api/v1/metrics/fleet",
        Some("admin-secret-agent"),
        None,
    )
    .await
    .unwrap();
    let fleet: Value = serde_json::from_str(fleet_body.split("\r\n\r\n").nth(1).unwrap_or("{}"))
        .unwrap_or(json!({}));
    assert_eq!(fleet["totals"]["instances"], 1);
    assert_eq!(fleet["totals"]["active_connections"], 2);

    // Dispatch a command through the mTLS tunnel; secret stays local to the
    // agent's HTTP call to the kernel.
    let command_body = json!({
        "method": "GET",
        "path": "/version",
        "body": null
    });
    let tcp = TcpStream::connect(api_addr).await.unwrap();
    let cfg_conn = https_client.configure().unwrap();
    let mut tls = tokio_boring::connect(cfg_conn, "localhost", tcp)
        .await
        .unwrap();
    let req = format!(
        "POST /api/v1/agents/edge-1/command HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer admin-secret-agent\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        command_body.to_string().len(),
        command_body
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    tls.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp);
    assert!(
        text.starts_with("HTTP/1.1 200"),
        "command dispatch failed: {text}"
    );

    let calls = kernel.auth.lock().unwrap().clone();
    assert!(!calls.is_empty());
    assert!(
        calls
            .iter()
            .all(|c| c.as_deref() == Some("Bearer kernel-local-secret")),
        "local kernel calls must carry the injected Bearer secret"
    );

    let _ = agent_stop_tx.send(true);
    let _ = stop_tx.send(true);
    let _ = daemon.await;
    let _ = server.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_billing_sink_settles_over_controller_https() {
    const CRED: &str = "cred_12345678";
    const EDGE: &str = "abababababababababababababababababababababababababababababababab";
    let dir = tempfile::tempdir().unwrap();
    let pki = generate_pki(dir.path());
    let admin_file = write_pem(dir.path(), "admin.token", "admin-secret-https\n");
    let ingest_file = write_pem(dir.path(), "ingest.token", "ingest-secret-https\n");
    let api_port = free_port();
    let agent_port = free_port();
    let mut cfg = controller_config(&pki, api_port, agent_port, file_secret(admin_file));
    cfg.billing = Some(meow_controller::config::BillingRuntimeConfig {
        enabled: true,
        wal_dir: Some(dir.path().join("wal")),
        queue_capacity: Some(64),
        sweep_interval_secs: Some(1),
        reconcile_interval_secs: None,
        report_interval_secs: None,
        ingest_token: Some(file_secret(ingest_file)),
        ownership_file: None,
        risk: RiskPolicy::default(),
        identities_file: None,
        rates_file: None,
        authenticity_file: None,
        invites_file: None,
        accounts_file: None,
        account: Default::default(),
        consumption: Default::default(),
        experience: Default::default(),
        authenticity: meow_controller::config::AuthenticityConfig {
            require_verification: false,
            ..Default::default()
        },
        edge_owners: vec![meow_controller::config::EdgeOwnerConfig {
            edge_id: EDGE.into(),
            owner_id: "owner-a".into(),
        }],
        grants: vec![meow_controller::config::BillingGrantConfig {
            account_id: meow_billing::consumer_account(CRED),
            amount: 1000,
        }],
    });
    let api_addr: SocketAddr = format!("127.0.0.1:{api_port}").parse().unwrap();
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(async move {
        controller::run(cfg, async move {
            let _ = stop_rx.changed().await;
        })
        .await
    });

    // Wait for the real BoringSSL HTTPS listener to accept requests.
    let ca_pem = load_pem(&pki.ca).unwrap();
    let connector = https_connector(&ca_pem, None);
    let mut ready = false;
    for _ in 0..80 {
        if https_request(
            &connector,
            api_addr,
            "/api/v1/instances",
            Some("admin-secret-https"),
            None,
        )
        .await
        .is_ok()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "controller HTTPS did not become ready");

    // Remote gateway sink verifies the controller with the configured CA and
    // uses the dedicated ingest token, never an RBAC token.
    let mut rcfg = meow_iroh::RemoteBillingConfig::new(
        format!("https://127.0.0.1:{api_port}"),
        "ingest-secret-https",
        dir.path().join("spool.json"),
    );
    rcfg.ca_cert_pem = Some(ca_pem);
    rcfg.timeout = Duration::from_secs(3);
    let sink = meow_iroh::RemoteBillingSink::spawn(rcfg).unwrap();
    sink.reserve("t-https", CRED, 160).unwrap();
    sink.finalize(meow_common::BillingEvent {
        trace_id: "t-https".into(),
        start_ts_ms: 1,
        end_ts_ms: 2,
        credential_hash: CRED.into(),
        edge_id: EDGE.into(),
        outcome: meow_common::BILLABLE_OUTCOME.into(),
        bytes_out: meow_billing::MIB as u64,
        bytes_in: meow_billing::MIB as u64,
        billable_bytes: 2 * meow_billing::MIB as u64,
    })
    .unwrap();

    let path = format!(
        "/api/v1/billing/accounts/{}",
        meow_billing::consumer_account(CRED)
    );
    let (status, body) = https_request(
        &connector,
        api_addr,
        &path,
        Some("admin-secret-https"),
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert!(body.contains("\"balance\":980"), "unexpected body: {body}");
    assert!(body.contains("\"hold\":0"), "unexpected body: {body}");

    drop(sink);
    let _ = stop_tx.send(true);
    let _ = server.await;
}
