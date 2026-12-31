//! Phase A unified account acceptance: `join` creates the account and a `dev-`
//! credential, a short-lived `pair-` code yields an `acc-` session, account and
//! device state survive a controller restart, and a corrupt `accounts.json`
//! fails closed at startup.

use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use meow_billing::RiskPolicy;
use meow_control_plane::server::build_router;
use meow_control_plane::tls::TlsVersion;
use meow_controller::billing::BillingRuntime;
use meow_controller::config::{
    AccountConfig, BillingRuntimeConfig, ControllerConfig, HttpsRuntimeConfig, SecretRef,
    TokenConfig,
};
use meow_controller::controller;
use serde_json::{json, Value};
use tower::ServiceExt;

const EDGE: &str = "abababababababababababababababababababababababababababababababab";
const GATEWAY: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

fn write_secret(dir: &Path, name: &str, value: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("{value}\n")).unwrap();
    path
}

fn file_secret(path: PathBuf) -> SecretRef {
    SecretRef {
        env: None,
        file: Some(path),
    }
}

fn config(dir: &Path) -> ControllerConfig {
    let token = |id: &str, role: &str| TokenConfig {
        id: id.into(),
        name: id.into(),
        role: role.into(),
        token: file_secret(write_secret(
            dir,
            &format!("{id}.token"),
            &format!("{id}-secret"),
        )),
    };
    ControllerConfig {
        listen: "127.0.0.1:0".into(),
        https: HttpsRuntimeConfig {
            enabled: false,
            min_tls_version: TlsVersion::Tls13,
            ..Default::default()
        },
        agent_mtls: Default::default(),
        tokens: vec![
            token("viewer", "viewer"),
            token("operator", "operator"),
            token("admin", "admin"),
        ],
        kernel_endpoints: vec![],
        heartbeat_ttl_ms: None,
        drift_interval_secs: None,
        health_sweep_interval_secs: None,
        maintenance_window: None,
        billing: Some(BillingRuntimeConfig {
            enabled: true,
            wal_dir: Some(dir.join("wal")),
            queue_capacity: Some(64),
            sweep_interval_secs: Some(60),
            reconcile_interval_secs: None,
            report_interval_secs: None,
            ingest_token: None,
            ownership_file: None,
            risk: RiskPolicy::default(),
            identities_file: None,
            rates_file: None,
            authenticity_file: None,
            invites_file: None,
            accounts_file: None,
            account: AccountConfig {
                hmac_secret: Some(file_secret(write_secret(
                    dir,
                    "account-hmac.secret",
                    "0123456789abcdef0123456789abcdef",
                ))),
                ..Default::default()
            },
            consumption: Default::default(),
            experience: Default::default(),
            authenticity: meow_controller::config::AuthenticityConfig {
                require_verification: false,
                ..Default::default()
            },
            edge_owners: vec![],
            grants: vec![],
        }),
    }
}

fn mount(state: &meow_control_plane::server::AppState, billing: &BillingRuntime) -> Router {
    build_router(state.clone())
        .merge(billing.router.clone())
        .merge(billing.join_router.clone())
}

async fn build_all(
    cfg: ControllerConfig,
) -> (meow_control_plane::server::AppState, BillingRuntime) {
    tokio::task::spawn_blocking(move || {
        let state = controller::build_state(&cfg).unwrap();
        let billing = controller::build_billing(&cfg, &state).unwrap().unwrap();
        (state, billing)
    })
    .await
    .unwrap()
}

async fn call(
    router: &Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value, String) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(t) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    let req = builder
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    (
        status,
        serde_json::from_str(&text).unwrap_or(json!({})),
        set_cookie,
    )
}

#[tokio::test]
async fn join_pairing_and_account_state_survive_restart_and_corruption_fails_closed() {
    let dir = std::env::temp_dir().join(format!("meow-e2e-accounts-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = config(&dir);

    let (state, billing) = build_all(cfg.clone()).await;
    let router = mount(&state, &billing);
    let (device_token, access, cookie) = join_and_pair(&router).await;
    let (status, me, _) = call(
        &router,
        "GET",
        "/api/v1/account/me",
        Some(&access),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(me.get("geo_review").is_none());
    let (status, _, _) = call(
        &router,
        "GET",
        "/api/v1/billing/geo-review",
        Some("admin-secret"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Contact hints use the configured HMAC key; they survive a restart too.
    let (status, contact, _) = call(
        &router,
        "POST",
        "/api/v1/account/contacts",
        Some(&access),
        None,
        Some(json!({ "channel": "email", "contact": "owner@example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "contact failed: {contact}");
    assert_eq!(contact["contact"]["masked"], "o***@example.com");

    let accounts_file = dir.join("wal").join("accounts.json");
    assert!(accounts_file.exists(), "accounts.json was not persisted");

    // Restart with the same config: device credential, account session and
    // contact hint all remain valid, and a new pairing code still works.
    drop(router);
    let (state2, billing2) = build_all(cfg.clone()).await;
    let router2 = mount(&state2, &billing2);
    let (status, me, _) = call(
        &router2,
        "GET",
        "/api/v1/account/me",
        Some(&access),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "session lost across restart: {me}");
    assert_eq!(me["contacts"][0]["masked"], "o***@example.com");
    let (status, code2, _) = call(
        &router2,
        "POST",
        "/api/v1/account/pairing-codes",
        Some(&device_token),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "device credential lost across restart: {code2}"
    );
    let (status, _, _) = call(
        &router2,
        "POST",
        "/api/v1/account/pair",
        None,
        None,
        Some(json!({ "pairing_code": code2["pairing_code"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(
        &router2,
        "POST",
        "/api/v1/account/refresh",
        None,
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "refresh cookie lost across restart");

    // Corrupt accounts.json fails closed on the next startup.
    drop(router2);
    std::fs::write(&accounts_file, b"{not json").unwrap();
    let err = tokio::task::spawn_blocking(move || {
        let state = controller::build_state(&cfg).unwrap();
        controller::build_billing(&cfg, &state).err()
    })
    .await
    .unwrap()
    .unwrap();
    assert!(
        err.contains("billing accounts load failed"),
        "unexpected error: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

async fn join_and_pair(router: &Router) -> (String, String, String) {
    join_and_pair_for(router, EDGE, GATEWAY).await
}

async fn join_and_pair_for(
    router: &Router,
    endpoint: &str,
    gateway: &str,
) -> (String, String, String) {
    join_for_owner(router, endpoint, gateway, "owner-e2e", "subj-e2e").await
}

async fn join_for_owner(
    router: &Router,
    endpoint: &str,
    gateway: &str,
    owner: &str,
    subject: &str,
) -> (String, String, String) {
    let (status, invite, _) = call(
        router,
        "POST",
        "/api/v1/billing/invites",
        Some("admin-secret"),
        None,
        Some(json!({
            "owner_id": owner,
            "subject_id": subject,
            "bootstrap": { "gateway_id": gateway, "relay_urls": [] },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "invite failed: {invite}");
    let invite_code = invite["invite_code"].as_str().unwrap().to_owned();
    assert!(invite_code.starts_with("inv-"));

    let (status, joined, _) = call(
        router,
        "POST",
        "/api/v1/billing/join",
        None,
        None,
        Some(json!({
            "invite_code": invite_code,
            "endpoint_id": endpoint,
            "egress_ip": "203.0.113.10",
            "owner_consent": "self-owned",
            "accepts_tos": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "join failed: {joined}");
    let device_token = joined["device_token"].as_str().unwrap().to_owned();
    let account_id = joined["account_id"].as_str().unwrap().to_owned();
    assert!(device_token.starts_with("dev-"));
    assert!(!account_id.is_empty());

    // RBAC tokens are rejected on public account endpoints.
    let (status, _, _) = call(
        router,
        "POST",
        "/api/v1/account/pairing-codes",
        Some("admin-secret"),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, code, _) = call(
        router,
        "POST",
        "/api/v1/account/pairing-codes",
        Some(&device_token),
        None,
        Some(json!({ "label": "browser" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "pairing code failed: {code}");
    let pairing_code = code["pairing_code"].as_str().unwrap().to_owned();
    let (status, paired, set_cookie) = call(
        router,
        "POST",
        "/api/v1/account/pair",
        None,
        None,
        Some(json!({ "pairing_code": pairing_code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "pair failed: {paired}");
    let access = paired["access_token"].as_str().unwrap().to_owned();
    assert_eq!(paired["account_id"], account_id);
    assert!(set_cookie.contains("HttpOnly"));
    let cookie = set_cookie.split(';').next().unwrap().to_owned();

    (device_token, access, cookie)
}

// Scope the opt-in switch to the test child. Never mutate process-global
// environment while another controller test might be initializing.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn geo_review_controller() {
    if std::env::var_os("MEOW_TEST_REVIEW_CHILD").is_none() {
        if std::env::var_os("MEOW_TEST_AUDIT_MIRROR").is_some() {
            let status = std::process::Command::new("python3")
                .args(["-B", "../../deploy/controller/geo-audit/test_mirror.py"])
                .arg(std::env::current_exe().unwrap())
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let root = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        use meow_billing::geo_ops::witness::Witness;
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        let audit = tempfile::Builder::new()
            .prefix("geo")
            .tempdir_in("/tmp")
            .unwrap();
        let storage = audit.path().join("private");
        std::fs::create_dir(&storage).unwrap();
        std::fs::set_permissions(
            &storage,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        let socket = audit.path().join("w.sock");
        Witness::init(&storage).unwrap();
        let mut witness = Witness::open(&storage).unwrap();
        let listener = witness.bind(&socket).unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let halt = Arc::clone(&done);
        let worker = std::thread::spawn(move || {
            while !halt.load(Ordering::Relaxed) {
                witness.accept(&listener).unwrap();
            }
        });
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .env("MEOW_GEO_WITNESS_SOCKET", &socket)
            .env("MEOW_TEST_REVIEW_CHILD", "1")
            .env("MEOW_GEO_REVIEW_DIR", root.path())
            .env_remove("MEOW_GEO_PILOT_DIR")
            .env_remove("MEOW_GEO_CHECK")
            .args(["--exact", "geo_review_controller", "--nocapture"])
            .status()
            .unwrap();
        done.store(true, Ordering::Relaxed);
        drop(std::os::unix::net::UnixStream::connect(socket));
        worker.join().unwrap();
        assert!(status.success());
        let seq = if std::env::var_os("MEOW_TEST_GEO_BROWSER").is_some() {
            7
        } else {
            3
        };
        assert_eq!(Witness::open(&storage).unwrap().sequence(), seq);
        assert!(root.path().join("review.json").is_file());
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let (state, billing) = build_all(cfg.clone()).await;
    let router = mount(&state, &billing)
        .merge(meow_controller::portal::portal_router())
        .merge(meow_controller::console::console_router());
    let (dev, access, _) = join_and_pair(&router).await;
    let (status, cred, _) = call(
        &router,
        "POST",
        "/api/v1/account/credentials",
        Some(&access),
        None,
        Some(json!({"label":"isolated"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cred}");
    let hash = cred["credential_hash"].as_str().unwrap();
    let start = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
        - 90_000;
    billing
        .ledger
        .adjust(
            &meow_billing::provider_account("owner-e2e"),
            120,
            "fixture",
            start,
        )
        .unwrap();
    billing
        .ledger
        .adjust(
            &meow_billing::consumer_account(hash),
            500,
            "fixture",
            start + 1,
        )
        .unwrap();
    billing
        .ledger
        .reserve("controller-private", hash, 70, start + 2)
        .unwrap();
    billing
        .ledger
        .release("controller-private", start + 60_000)
        .unwrap();
    for n in 0..12 {
        let id = format!("page-{n}");
        billing
            .ledger
            .reserve(&id, hash, 5, start + 61_000 + n * 2)
            .unwrap();
        billing.ledger.release(&id, start + 61_001 + n * 2).unwrap();
    }
    let before = billing.ledger.counters().seq;
    let owner = "/api/v1/account/geo-review";
    let ops = "/api/v1/billing/geo-review";
    if std::env::var_os("MEOW_TEST_GEO_BROWSER").is_some() {
        let (status, code, _) = call(
            &router,
            "POST",
            "/api/v1/account/pairing-codes",
            Some(&dev),
            None,
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        browser_review(router.clone(), code["pairing_code"].as_str().unwrap()).await;
        let (_, r, _) = call(&router, "GET", ops, Some("viewer-secret"), None, None).await;
        assert_eq!(r["accounts"][0]["status"], "revoked");
        assert!(r["accounts"][0]["available"].is_null());
    }
    let (status, v, _) = call(&router, "GET", owner, Some(&access), None, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status,first,_)=call(&router,"POST",owner,Some(&access),None,Some(json!({"revision":v["revision"],"binding":v["binding"],"digest":v["digest"],"op":"consent"}))).await;
    assert_eq!(status, StatusCode::OK);
    let (_, r, _) = call(&router, "GET", ops, Some("viewer-secret"), None, None).await;
    let path = format!("{ops}/{}", r["accounts"][0]["account"].as_str().unwrap());
    let (status, next, _) = call(
        &router,
        "POST",
        &path,
        Some("operator-secret"),
        None,
        Some(json!({"op":"endorse","revision":first["revision"]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(
        &router,
        "POST",
        &path,
        Some("admin-secret"),
        None,
        Some(json!({"op":"approve","revision":next["revision"]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(before, billing.ledger.counters().seq);
    drop(router);
    drop(billing);
    drop(state);
    let (state, billing) = build_all(cfg).await;
    let router = mount(&state, &billing);
    let (status, r, _) = call(&router, "GET", ops, Some("viewer-secret"), None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(r["audit"]["independent"], true);
    assert_eq!(r["totals"]["holds"], 13);
    assert_eq!(r["accounts"][0]["available"], 620);
    assert_eq!(r["holds"][0]["status"], "released");
    assert_eq!(before, billing.ledger.counters().seq);
    assert_eq!(billing.ledger.counters().settled_events, 0);
}
#[cfg(unix)]
async fn browser_review(app: Router, pair_code: &str) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let pair_code = pair_code.to_owned();
    let result = tokio::task::spawn_blocking(move || {
        std::process::Command::new("node")
            .args([
                "../meow-billing/examples/geo_review/ops/integration-test.cjs",
                &url,
            ])
            .env("SYNTHETIC_PAIR", pair_code)
            .status()
            .unwrap()
    })
    .await
    .unwrap();
    server.abort();
    assert!(result.success());
}

/// Real account routes with a disposable WAL. Only the test launcher knows
/// this process's temporary directory. No test-only HTTP handlers.
#[cfg(unix)]
#[tokio::test]
#[ignore = "scripts/check-geo-clients.cjs"]
async fn regional_clients_controller() {
    use std::fs;
    let root = PathBuf::from(std::env::var_os("MEOW_TEST_CLIENTS").unwrap());
    assert_eq!(
        std::env::var_os("MEOW_GEO_PILOT_DIR").unwrap(),
        root.as_os_str()
    );
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let b = cfg.billing.as_mut().unwrap();
    b.ingest_token = Some(file_secret(write_secret(
        dir.path(),
        "ingest",
        "local-ingest",
    )));
    let ids = root.join("identities.json");
    let (endpoint, gateway) = if ids.is_file() {
        let ids: [String; 2] = serde_json::from_slice(&fs::read(ids).unwrap()).unwrap();
        assert!(ids
            .iter()
            .all(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit())));
        let [a, b] = ids;
        (a, b)
    } else {
        (EDGE.to_string(), GATEWAY.to_string())
    };
    if root.join("product-test").exists() {
        b.experience.self_invite_gateway_id = Some(gateway.clone());
        b.experience.self_invite_min_account_age_ms = 0;
    }
    b.consumption.enabled = true;
    fs::create_dir_all(b.accounts_path().with_file_name("geo-consents")).unwrap();
    let (state, billing) = build_all(cfg).await;
    let router = mount(&state, &billing).merge(meow_controller::portal::portal_router());
    let (dev, access, _) = join_and_pair_for(&router, &endpoint, &gateway).await;
    // Keep the test-only administrator and ledger APIs off the listening socket.
    let router = billing
        .join_router
        .clone()
        .merge(meow_controller::portal::portal_router());
    let (status, view, _) = call(
        &router,
        "GET",
        "/api/v1/account/edge-control",
        Some(&access),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let edge = &view["edges"][0];
    assert_eq!(edge["edge_id"], endpoint);
    let binding = json!({"edge_id":endpoint,"owner_id":"owner-e2e","accepted_ts_ms":edge["accepted_ts_ms"].as_u64().unwrap()});
    let policy = json!({"geo_dispatch":false,"geo_credit":false,"gateway_id":gateway,
        "accounts":["fixture"],"devices":[binding],"targets":["127.0.0.1:9099"],"approved_p1_end":0});
    fs::write(root.join("policy.json"), policy.to_string()).unwrap();
    let (status, code, _) = call(
        &router,
        "POST",
        "/api/v1/account/pairing-codes",
        Some(&dev),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let before = billing.ledger.counters().seq;
    let fixture = json!({"addr":addr,"device_token":dev,"pair":code["pairing_code"]});
    fs::write(root.join("starting"), fixture.to_string()).unwrap();
    fs::rename(root.join("starting"), root.join("fixture.json")).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(420), async {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                while !root.join("done").exists() {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            })
            .await
            .unwrap();
    })
    .await
    .unwrap();
    assert_eq!(billing.ledger.counters().seq, before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn household_pause_survives_restart_without_restoring_runtime_observations() {
    let root = tempfile::tempdir().unwrap();
    let cfg = config(root.path());
    let (state, billing) = build_all(cfg.clone()).await;
    let router = mount(&state, &billing);
    let (first, session, _) = join_and_pair(&router).await;
    let (second, _, _) = join_and_pair_for(&router, &"cc".repeat(32), GATEWAY).await;
    let path = "/api/v1/account/edge-control";
    let family = "/api/v1/account/household";
    let list = call(&router, "GET", path, Some(&session), None, None)
        .await
        .1;
    let member = |i: usize| {
        let e = &list["edges"][i];
        json!({"edge_id":e["edge_id"],"accepted_ts_ms":e["accepted_ts_ms"]})
    };
    let create = json!({"action":"create","primary":member(0),"standby":member(1)});
    assert_eq!(
        call(&router, "POST", family, Some(&session), None, Some(create))
            .await
            .0,
        StatusCode::OK
    );
    let snapshot = call(&router, "GET", path, Some(&session), None, None)
        .await
        .1;
    let pause = json!({"action":"pause","revision":snapshot["household"]["revision"]});
    assert_eq!(
        call(&router, "POST", family, Some(&session), None, Some(pause))
            .await
            .0,
        StatusCode::OK
    );
    let before = billing.ledger.counters().seq;
    drop((router, billing, state));
    let (state, billing) = build_all(cfg).await;
    let router = mount(&state, &billing);
    let snapshot = call(&router, "GET", path, Some(&session), None, None)
        .await
        .1;
    assert_eq!(snapshot["household"]["paused"], true);
    assert!(snapshot["household"]["holder"].is_null());
    assert_eq!(snapshot["edges"].as_array().unwrap().len(), 2);
    for token in [first, second] {
        let beat = json!({"connected":true,"local_paused":false,"remote_paused":false,"uptime_secs":0,"bytes_relayed":0,"active_streams":0});
        let ack = call(
            &router,
            "POST",
            "/api/v1/account/edge-heartbeat",
            Some(&token),
            None,
            Some(beat),
        )
        .await
        .1;
        assert_eq!(ack["paused"], true);
    }
    assert_eq!(billing.ledger.counters().seq, before);
}

#[tokio::test]
async fn android_code_requires_device_signature_and_cannot_issue_a_wallet() {
    android_device_flow(false).await;
}

#[tokio::test]
async fn android_precommitted_credential_recovers_after_restart_and_withdraws() {
    android_device_flow(true).await;
}

async fn android_device_flow(v2: bool) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let exp = &mut cfg.billing.as_mut().unwrap().experience;
    exp.self_invite_gateway_id = Some(GATEWAY.into());
    exp.self_invite_min_account_age_ms = 0;
    let (state, billing) = build_all(cfg.clone()).await;
    let router = mount(&state, &billing);
    let (_, session, _) = join_and_pair(&router).await;
    let key = dir.path().join("edge.key");
    let id = meow_iroh::ensure_edge_identity(&key).unwrap();
    let (status, issued, _) = call(
        &router,
        "POST",
        "/api/v1/account/device-invite",
        Some(&session),
        None,
        Some(json!({"edge_id":id,"platform":"android"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let code = issued["invite_code"].as_str().unwrap();
    let legacy =
        json!({"endpoint_id":id,"invite_code":code,"owner_consent":"owned","accepts_tos":true});
    assert!(!call(
        &router,
        "POST",
        "/api/v1/billing/join",
        None,
        None,
        Some(legacy)
    )
    .await
    .0
    .is_success());
    let path = "/api/v1/account/android-bind";
    let terms = call(
        &router,
        "GET",
        "/api/v1/billing/join/terms",
        None,
        None,
        None,
    )
    .await
    .1;
    let req = json!({"endpoint_id":id,"invite_code":code,"agreement_version":terms["agreement_version"],
      "terms_version":terms["terms_version"],"accepts_tos":true,"signature":"00".repeat(64)});
    assert_eq!(
        call(&router, "POST", path, None, None, Some(req)).await.0,
        StatusCode::FORBIDDEN
    );
    let secret: [u8; 32] = std::fs::read(key).unwrap().try_into().unwrap();
    let signed = meow_common::android_binding::Binding::signed(
        &secret,
        code,
        terms["agreement_version"].as_str().unwrap(),
        terms["terms_version"].as_str().unwrap(),
    );
    let proposed = format!("and-{}", "3f".repeat(32));
    let signed = if v2 {
        signed.with_credential(&secret, &proposed)
    } else {
        signed
    };
    let valid = serde_json::to_value(signed).unwrap();
    for (field, wrong) in [
        ("endpoint_id", json!("ab".repeat(32))),
        ("credential", json!(format!("and-{}", "a3".repeat(32)))),
        ("terms_version", json!("stale")),
        ("accepts_tos", json!(false)),
    ] {
        let mut bad = valid.clone();
        bad[field] = wrong;
        assert!(!call(&router, "POST", path, None, None, Some(bad))
            .await
            .0
            .is_success());
    }
    let (status, bound, _) = call(&router, "POST", path, None, None, Some(valid.clone())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bound["edge_id"], id);
    assert_eq!(bound["dispatch"], false);
    assert_eq!(bound["credit"], false);
    for field in ["wallet_token", "account_id", "report_token", "admission"] {
        assert!(bound.get(field).is_none());
    }
    let token = bound["device_token"].as_str().unwrap();
    for privileged in ["pairing-codes", "device-session"] {
        assert_eq!(
            call(
                &router,
                "POST",
                &format!("/api/v1/account/{privileged}"),
                Some(token),
                None,
                Some(json!({}))
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED,
            "{privileged}"
        );
    }
    let beat = json!({"connected":true,"local_paused":false,"remote_paused":false,"uptime_secs":0,"bytes_relayed":0,"active_streams":0});
    let (status, ack, _) = call(
        &router,
        "POST",
        "/api/v1/account/edge-heartbeat",
        Some(token),
        None,
        Some(beat.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ack["edge_id"], id);
    assert!(token.starts_with("and-"));
    assert_eq!(token == proposed, v2);
    drop((state, billing, router));
    let (state, billing) = build_all(cfg).await;
    let router = mount(&state, &billing);
    let control = "/api/v1/account/android-device";
    let command = |action: &str| {
        serde_json::to_value(meow_common::android_binding::Command::signed(
            &secret, token, action,
        ))
        .unwrap()
    };
    let recover = command("recover");
    let request = |msg| call(&router, "POST", control, Some(token), None, Some(msg));
    let other = meow_common::android_binding::Command::signed(&[63u8; 32], token, "unregister");
    assert!(!request(serde_json::to_value(other).unwrap())
        .await
        .0
        .is_success());
    let mut altered = recover.clone();
    altered["action"] = json!("unregister");
    assert!(!request(altered).await.0.is_success());
    assert!(!call(
        &router,
        "POST",
        control,
        Some(&session),
        None,
        Some(recover.clone())
    )
    .await
    .0
    .is_success());
    let (status, restored, _) = request(recover.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(restored["edge_id"], id);
    assert_eq!(restored["gateway_id"], bound["gateway_id"]);
    assert!(restored.get("device_token").is_none());
    assert_eq!(restored["dispatch"], false);
    assert_eq!(restored["credit"], false);
    let before = billing.ledger.counters().seq;
    for _ in 0..2 {
        let (status, result, _) = request(command("unregister")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(result["unregistered"], true);
    }
    assert!(!request(recover).await.0.is_success());
    let (status, _, _) = call(
        &router,
        "POST",
        "/api/v1/account/edge-heartbeat",
        Some(token),
        None,
        Some(beat),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(billing.ledger.counters().seq, before);
    assert!(!call(&router, "POST", path, None, None, Some(valid))
        .await
        .0
        .is_success());
}

#[tokio::test]
async fn private_compute_access() {
    let root = tempfile::tempdir().unwrap();
    let (state, billing) = build_all(config(root.path())).await;
    let router = mount(&state, &billing);
    let (dev, pc, _) = join_and_pair(&router).await;
    let path = "/api/v1/account/private-compute";
    let signal = async |token: &str, body: Value| {
        let (status, data, _) = call(&router, "POST", path, Some(token), None, Some(body)).await;
        (status, data)
    };
    let offer = "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n";
    let open = json!({"action":"open","offer":offer,"consent":"thumbnail-v1"});
    if !cfg!(feature = "private-compute") {
        assert_eq!(signal(&pc, open).await.0, StatusCode::NOT_FOUND);
        return;
    }
    for denied in [&dev[..], "admin-secret", ""] {
        assert_eq!(
            signal(denied, open.clone()).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    let (status, result) = signal(&pc, open).await;
    assert_eq!(status, StatusCode::OK);
    let code = &result["code"];
    let join = json!({"action":"join","code":code,"consent":"thumbnail-v1"});
    assert!(!signal(&pc, join.clone()).await.0.is_success());
    let (_, phone, _) = join_and_pair_for(&router, &"cc".repeat(32), GATEWAY).await;
    let before = billing.ledger.counters().seq;
    assert_eq!(signal(&phone, join.clone()).await.1["offer"], offer);
    assert!(!signal(&phone, join).await.0.is_success());
    let answer = json!({"action":"answer","code":code,"answer":offer});
    assert!(!signal(&pc, answer.clone()).await.0.is_success());
    assert_eq!(signal(&phone, answer.clone()).await.0, StatusCode::OK);
    assert!(!signal(&phone, answer).await.0.is_success());
    let poll = json!({"action":"poll","code":code});
    assert_eq!(signal(&pc, poll.clone()).await.1["answer"], offer);
    assert!(signal(&phone, poll.clone()).await.1.get("answer").is_none());
    assert_eq!(
        signal(&phone, json!({"action":"stop","code":code})).await.0,
        StatusCode::OK
    );
    assert!(!signal(&pc, poll).await.0.is_success());
    assert_eq!(before, billing.ledger.counters().seq);
}

#[cfg(feature = "collab-directory")]
#[tokio::test]
async fn collab_directory_is_scoped_and_single_use() {
    let root = tempfile::tempdir().unwrap();
    let (state, billing) = build_all(config(root.path())).await;
    let router = mount(&state, &billing);
    let (dev, session, _) = join_and_pair(&router).await;
    let (_, other, _) =
        join_for_owner(&router, &"cc".repeat(32), GATEWAY, "owner-2", "subject-2").await;
    let post = |token: &str, body: Value| {
        let router = router.clone();
        let token = token.to_owned();
        async move {
            call(
                &router,
                "POST",
                "/api/v1/account/collab-directory",
                Some(&token),
                None,
                Some(body),
            )
            .await
        }
    };
    let ticket = json!({"action":"ticket"});
    assert_ne!(post(&dev, ticket.clone()).await.0, StatusCode::OK);
    let mut grants = Vec::new();
    for (i, user) in [&session, &session, &other].into_iter().enumerate() {
        let issued = post(user, ticket.clone()).await;
        assert_eq!(issued.0, StatusCode::OK);
        let t = issued.1["ticket"].as_str().unwrap();
        let sk = iroh::SecretKey::from_bytes(&[i as u8 + 1; 32]);
        let code = format!("{}@127.0.0.1:{}", sk.public(), 8800 + i);
        let payload = format!("meow/collab/claim/1\n{t}\n{code}\ntrial");
        let mut claim =
            json!({"action":"claim","name":"trial","code":code,"proof":"00".repeat(64)});
        assert_eq!(post(t, claim.clone()).await.0, StatusCode::UNAUTHORIZED);
        claim["proof"] = json!(hex::encode(sk.sign(payload.as_bytes()).to_bytes()));
        let binding = post(t, claim.clone()).await;
        assert_eq!(binding.0, StatusCode::OK);
        assert_eq!(post(t, claim).await.0, StatusCode::UNAUTHORIZED);
        grants.push(binding.1["grant"].as_str().unwrap().to_owned());
    }
    let sync = json!({"action":"sync"});
    let visible = post(&grants[0], sync.clone()).await.1;
    assert_eq!(visible["devices"].as_array().unwrap().len(), 1);
    assert!(visible["devices"][0]["code"].is_null());
    assert_eq!(post(&grants[2], sync.clone()).await.1["devices"], json!([]));
    let trust = json!({"action":"trust","id":visible["devices"][0]["id"],"allow":true});
    assert_eq!(
        post(&grants[2], trust.clone()).await.0,
        StatusCode::NOT_FOUND
    );
    assert!(post(&grants[0], trust.clone()).await.1["devices"][0]["code"].is_null());
    let back = post(&grants[1], sync.clone()).await.1;
    let allow = json!({"action":"trust","id":back["devices"][0]["id"],"allow":true});
    assert!(post(&grants[1], allow).await.1["devices"][0]["code"].is_string());
    let initial = post(&grants[0], sync.clone()).await.1;
    let partition = &initial["devices"][0]["partition"];
    assert!(partition.is_string());
    post(&grants[1], json!({"action":"leave"})).await;
    let offline = post(&grants[0], sync.clone()).await.1;
    assert_eq!(offline["devices"][0]["online"], false);
    let t = post(&session, ticket).await.1["ticket"]
        .as_str()
        .unwrap()
        .to_owned();
    let sk = iroh::SecretKey::from_bytes(&[2; 32]);
    let code = format!("{}@127.0.0.1:9991", sk.public());
    let payload = format!("meow/collab/claim/1\n{t}\n{code}\ntrial");
    let proof = hex::encode(sk.sign(payload.as_bytes()).to_bytes());
    assert_eq!(
        post(
            &t,
            json!({"action":"claim","name":"trial","code":code,"proof":proof})
        )
        .await
        .0,
        StatusCode::OK
    );
    let reconnected = post(&grants[0], sync).await.1;
    assert_eq!(reconnected["devices"][0]["code"], code);
    let reopened: meow_billing::AccountState = serde_json::from_slice(
        &std::fs::read(config(root.path()).billing.unwrap().accounts_path()).unwrap(),
    )
    .unwrap();
    assert_eq!(reopened.collab_trust.len(), 2);
    assert_eq!(&reconnected["devices"][0]["partition"], partition);
    let revoke = json!({"action":"trust","id":visible["devices"][0]["id"],"allow":false});
    let revoked = post(&grants[0], revoke).await.1;
    assert!(revoked["devices"][0]["partition"].is_null());
    let restored = post(&grants[0], trust).await.1;
    assert!(restored["devices"][0]["partition"].is_string());
    assert_ne!(&restored["devices"][0]["partition"], partition);
}
