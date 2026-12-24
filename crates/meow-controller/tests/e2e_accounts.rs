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
    let (status, invite, _) = call(
        &router,
        "POST",
        "/api/v1/billing/invites",
        Some("admin-secret"),
        None,
        Some(json!({
            "owner_id": "owner-e2e",
            "subject_id": "subj-e2e",
            "bootstrap": { "gateway_id": GATEWAY, "relay_urls": [] },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "invite failed: {invite}");
    let invite_code = invite["invite_code"].as_str().unwrap().to_owned();
    assert!(invite_code.starts_with("inv-"));

    let (status, joined, _) = call(
        &router,
        "POST",
        "/api/v1/billing/join",
        None,
        None,
        Some(json!({
            "invite_code": invite_code,
            "endpoint_id": EDGE,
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
        &router,
        "POST",
        "/api/v1/account/pairing-codes",
        Some("admin-secret"),
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, code, _) = call(
        &router,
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
        &router,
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
