//! P2-5 acceptance: edge egress authenticity reporting through the gateway
//! ingest surface, rejection of datacenter/proxy and duplicate egress,
//! dispatch and settlement gating, manual review recovery, versioned terms
//! and policy lifecycle, domain blocklist propagation, redacted audit/history
//! and fail-closed persistence across a controller restart.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use meow_billing::{consumer_account, provider_account, RiskPolicy, MIB};
use meow_control_plane::server::build_router;
use meow_control_plane::tls::TlsVersion;
use meow_controller::billing::BillingRuntime;
use meow_controller::config::{
    AuthenticityConfig, BillingGrantConfig, BillingRuntimeConfig, ControllerConfig,
    EdgeOwnerConfig, HttpsRuntimeConfig, SecretRef, TokenConfig,
};
use meow_controller::controller;
use serde_json::{json, Value};
use tokio::sync::Mutex as AsyncMutex;
use tower::ServiceExt;

const CRED: &str = "cred_12345678";
const EDGE: &str = "abababababababababababababababababababababababababababababababab";
const EDGE2: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
const OWNER_A: &str = "owner-a";
const OWNER_B: &str = "owner-b";

/// The gateway domain blocklist is process-global; serialize the tests in
/// this binary so only one controller at a time owns it.
static E2E_LOCK: AsyncMutex<()> = AsyncMutex::const_new(());

const RAW_IPS: [&str; 5] = [
    "198.51.100.10",
    "198.51.100.22",
    "203.0.113.10",
    "203.0.113.20",
    "192.0.2.7",
];

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn write_secret(dir: &Path, name: &str, value: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("{value}\n")).unwrap();
    path
}

fn file_secret(path: std::path::PathBuf) -> SecretRef {
    SecretRef {
        env: None,
        file: Some(path),
    }
}

fn write_network_table(dir: &Path) {
    let table = json!({
        "version": 1,
        "entries": [
            {"prefix": "203.0.113.0/24", "asn": 64500, "kind": "residential"},
            {"prefix": "198.51.100.0/24", "asn": 64501, "kind": "datacenter"},
            {"prefix": "192.0.2.0/24", "asn": 64502, "kind": "proxy_vpn"}
        ]
    });
    std::fs::write(dir.join("networks.json"), table.to_string()).unwrap();
}

fn authenticity_cfg(dir: &Path) -> AuthenticityConfig {
    AuthenticityConfig {
        require_verification: true,
        terms_version: "residential-use-v1".into(),
        blocked_domains: vec!["Blocked.Example.".into()],
        network_table_file: Some(dir.join("networks.json")),
    }
}

fn owners() -> Vec<EdgeOwnerConfig> {
    vec![
        EdgeOwnerConfig {
            edge_id: EDGE.into(),
            owner_id: OWNER_A.into(),
        },
        EdgeOwnerConfig {
            edge_id: EDGE2.into(),
            owner_id: OWNER_B.into(),
        },
    ]
}

fn config(
    dir: &Path,
    authenticity: AuthenticityConfig,
    edge_owners: Vec<EdgeOwnerConfig>,
) -> ControllerConfig {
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
        kernel_endpoints: Vec::new(),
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
            ingest_token: Some(file_secret(write_secret(
                dir,
                "ingest.token",
                "ingest-secret",
            ))),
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
            authenticity,
            edge_owners,
            grants: vec![BillingGrantConfig {
                account_id: consumer_account(CRED),
                amount: 1000,
            }],
        }),
    }
}

fn mount(state: &meow_control_plane::server::AppState, billing: &BillingRuntime) -> Router {
    let mut router = build_router(state.clone()).merge(billing.router.clone());
    if let Some(ingest) = &billing.ingest_router {
        router = router.merge(ingest.clone());
    }
    router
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

async fn dispose(
    state: meow_control_plane::server::AppState,
    billing: BillingRuntime,
    router: Router,
) {
    tokio::task::spawn_blocking(move || drop((state, billing, router)))
        .await
        .unwrap();
}

async fn call(
    router: &Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value, String) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(t) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let req = builder
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    (
        status,
        serde_json::from_str(&text).unwrap_or(json!({})),
        text,
    )
}

fn billable_event(trace_id: &str, edge: &str, start: u64) -> Value {
    json!({
        "trace_id": trace_id,
        "start_ts_ms": start,
        "end_ts_ms": start + 10,
        "credential_hash": CRED,
        "edge_id": edge,
        "outcome": "established",
        "bytes_out": MIB as u64,
        "bytes_in": MIB as u64,
        "billable_bytes": 2 * MIB as u64,
    })
}

async fn authorized(router: &Router) -> Value {
    let (status, body, text) = call(
        router,
        "GET",
        "/api/v1/billing/ingest/edges/authorized",
        Some("ingest-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    body
}

async fn edge_view(router: &Router, edge: &str) -> (Value, String) {
    let (status, body, text) = call(
        router,
        "GET",
        &format!("/api/v1/billing/compliance/edges/{edge}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    (body, text)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticity_pipeline_gates_dispatch_settlement_and_survives_restart() {
    let _guard = E2E_LOCK.lock().await;
    let dir = tempfile::tempdir().unwrap();
    write_network_table(dir.path());
    let cfg = config(dir.path(), authenticity_cfg(dir.path()), owners());
    let (state, billing) = build_all(cfg).await;
    let router = mount(&state, &billing);
    let consumer = consumer_account(CRED);
    let provider_b = provider_account(OWNER_B);

    // Seed policy is normalized, visible to viewers and installed into the
    // in-process gateway blocklist; unverified edges are not dispatchable.
    let (status, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/compliance/policy",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["policy"]["require_verification"], true);
    assert_eq!(body["policy"]["terms_version"], "residential-use-v1");
    assert_eq!(
        body["policy"]["blocked_domains"],
        json!(["blocked.example"])
    );
    assert!(meow_iroh::blocked_domains_enabled());
    assert!(meow_iroh::is_target_blocked("api.blocked.example"));
    assert!(!meow_iroh::is_target_blocked("allowed.example"));

    let body = authorized(&router).await;
    assert!(body["edges"].as_array().unwrap().is_empty());
    assert_eq!(body["blocked_domains"], json!(["blocked.example"]));
    assert_eq!(body["require_verification"], true);
    assert_eq!(body["terms_version"], "residential-use-v1");

    // The ingest token is disjoint from RBAC tokens, and an edge without any
    // eligibility record is not found on the compliance surface.
    for token in [None, Some("viewer-secret"), Some("admin-secret")] {
        assert_eq!(
            call(
                &router,
                "GET",
                "/api/v1/billing/ingest/edges/authorized",
                token,
                None
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
    }
    let (status, body, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/compliance/edges/{EDGE}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "compliance_not_found");

    // Egress reports require the ingest token; malformed IPs are rejected and
    // audited as invalid compliance requests.
    for token in [None, Some("viewer-secret")] {
        assert_eq!(
            call(
                &router,
                "POST",
                &format!("/api/v1/billing/ingest/edges/{EDGE}/egress"),
                token,
                Some(json!({"egress_ip": "198.51.100.10"})),
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
    }
    let (status, body, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/ingest/edges/{EDGE}/egress"),
        Some("ingest-secret"),
        Some(json!({"egress_ip": "not-an-ip"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_compliance_request");

    // A datacenter egress is classified offline and rejected; responses,
    // history and audit carry only the /24 mask, never the raw address.
    let (status, body, text) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/ingest/edges/{EDGE}/egress"),
        Some("ingest-secret"),
        Some(json!({"egress_ip": "198.51.100.10"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let view = &body["edge"];
    assert_eq!(view["edge_id"], EDGE);
    assert_eq!(view["egress_ip"], "198.51.100.0/24");
    assert_eq!(view["asn"], 64501);
    assert_eq!(view["network_kind"], "datacenter");
    assert_eq!(view["status"], "ineligible");
    assert_eq!(
        view["reasons"],
        json!(["terms_not_accepted", "datacenter_asn"])
    );
    assert!(!text.contains("198.51.100.10"));

    let (body, text) = edge_view(&router, EDGE).await;
    assert_eq!(body["edge"]["egress_ip"], "198.51.100.0/24");
    assert_eq!(body["edge"]["status"], "ineligible");
    assert!(body["terms"].is_null());
    let history = body["history"].as_array().unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0]["action"], "report");
    assert_eq!(history[0]["egress_ip"], "198.51.100.0/24");
    assert!(!text.contains("198.51.100.10"));

    let (status, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/compliance/edges",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let edges = body["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["edge_id"], EDGE);
    assert_eq!(edges[0]["egress_ip"], "198.51.100.0/24");
    assert!(authorized(&router).await["edges"]
        .as_array()
        .unwrap()
        .is_empty());

    // Settling an event that started while the edge was ineligible releases
    // the hold without points, credits no provider and bumps the compliance
    // rejection counter (visible in Prometheus exposition).
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/reserve",
        Some("ingest-secret"),
        Some(json!({"trace_id": "t-blocked", "credential_hash": CRED, "hold": 160})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["reserved"], true);
    let blocked_start = now_ms();
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/finalize",
        Some("ingest-secret"),
        Some(billable_event("t-blocked", EDGE, blocked_start)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["accepted"], true);
    assert_eq!(body["settled"], false);
    let (status, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/events/t-blocked",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let entries = body["entries"].as_array().unwrap();
    assert!(entries
        .iter()
        .all(|e| e["kind"] == "reservation" || e["kind"] == "release"));
    let release = entries
        .iter()
        .find(|e| e["kind"] == "release")
        .expect("release entry");
    assert_eq!(release["reason"], "compliance:ineligible");
    let (status, body, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/accounts/{consumer}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["balance"], 1000);
    assert_eq!(body["hold"], 0);
    let (status, _, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/accounts/{provider_b}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, text) = call(
        &router,
        "GET",
        "/api/v1/billing/metrics/prometheus",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        text.contains("meow_billing_compliance_rejections 1"),
        "{text}"
    );

    // A residential egress still needs the current terms; operator records
    // acceptance (viewer forbidden, stale version rejected) and the edge
    // becomes dispatchable.
    let (status, body, text) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/ingest/edges/{EDGE}/egress"),
        Some("ingest-secret"),
        Some(json!({"egress_ip": "203.0.113.10"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(body["edge"]["egress_ip"], "203.0.113.0/24");
    assert_eq!(body["edge"]["asn"], 64500);
    assert_eq!(body["edge"]["network_kind"], "residential");
    assert_eq!(body["edge"]["status"], "ineligible");
    assert_eq!(body["edge"]["reasons"], json!(["terms_not_accepted"]));
    assert!(!text.contains("203.0.113.10"));

    assert_eq!(
        call(
            &router,
            "POST",
            &format!("/api/v1/billing/compliance/edges/{EDGE}/terms"),
            Some("viewer-secret"),
            Some(json!({"version": "residential-use-v1"})),
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, body, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/compliance/edges/{EDGE}/terms"),
        Some("operator-secret"),
        Some(json!({"version": "residential-use-v2"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_compliance_request");
    let (status, body, text) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/compliance/edges/{EDGE}/terms"),
        Some("operator-secret"),
        Some(json!({"version": "residential-use-v1"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(body["terms"]["version"], "residential-use-v1");
    assert_eq!(body["terms"]["accepted_by"], "operator");
    let (body, text) = edge_view(&router, EDGE).await;
    assert_eq!(body["edge"]["status"], "eligible");
    assert_eq!(body["edge"]["reasons"], json!([]));
    assert_eq!(body["terms"]["version"], "residential-use-v1");
    assert!(!text.contains("203.0.113.10"));
    let feed = authorized(&router).await;
    let edges = feed["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["edge_id"], EDGE);
    assert_eq!(edges[0]["owner_id"], OWNER_A);

    // Proxy/VPN egress on a second edge is rejected too.
    let (status, body, text) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/ingest/edges/{EDGE2}/egress"),
        Some("ingest-secret"),
        Some(json!({"egress_ip": "192.0.2.7"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(body["edge"]["egress_ip"], "192.0.2.0/24");
    assert_eq!(body["edge"]["asn"], 64502);
    assert_eq!(body["edge"]["network_kind"], "proxy_vpn");
    assert_eq!(
        body["edge"]["reasons"],
        json!(["terms_not_accepted", "proxy_vpn"])
    );
    assert!(!text.contains("192.0.2.7"));
    let edges = authorized(&router).await["edges"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["edge_id"], EDGE);

    // Two edges reporting the same egress address are both rejected; moving
    // the second edge to a unique residential address restores both.
    let (status, body, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/ingest/edges/{EDGE2}/egress"),
        Some("ingest-secret"),
        Some(json!({"egress_ip": "203.0.113.10"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["edge"]["reasons"],
        json!(["terms_not_accepted", "duplicate_egress"])
    );
    let (body, _) = edge_view(&router, EDGE).await;
    assert_eq!(body["edge"]["status"], "ineligible");
    assert_eq!(body["edge"]["reasons"], json!(["duplicate_egress"]));
    assert!(authorized(&router).await["edges"]
        .as_array()
        .unwrap()
        .is_empty());

    let (status, body, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/compliance/edges/{EDGE2}/terms"),
        Some("operator-secret"),
        Some(json!({"version": "residential-use-v1"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (body, _) = edge_view(&router, EDGE2).await;
    assert_eq!(body["edge"]["status"], "ineligible");
    assert_eq!(body["edge"]["reasons"], json!(["duplicate_egress"]));

    let (status, body, text) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/ingest/edges/{EDGE2}/egress"),
        Some("ingest-secret"),
        Some(json!({"egress_ip": "203.0.113.20"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(body["edge"]["status"], "eligible");
    assert_eq!(body["edge"]["reasons"], json!([]));
    assert!(!text.contains("203.0.113.20"));
    let (body, _) = edge_view(&router, EDGE).await;
    assert_eq!(body["edge"]["status"], "eligible");
    assert_eq!(body["edge"]["reasons"], json!([]));
    let feed = authorized(&router).await;
    let edges = feed["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 2);
    assert!(edges.iter().any(|e| e["edge_id"] == EDGE));
    assert!(edges.iter().any(|e| e["edge_id"] == EDGE2));

    // Misjudged edge: a datacenter report makes EDGE2 ineligible, then an
    // admin review restores it with a manual override; operator review and
    // invalid decisions are rejected.
    let (status, body, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/ingest/edges/{EDGE2}/egress"),
        Some("ingest-secret"),
        Some(json!({"egress_ip": "198.51.100.22"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["edge"]["reasons"], json!(["datacenter_asn"]));
    let edges = authorized(&router).await["edges"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["edge_id"], EDGE);

    let (status, _, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/compliance/edges/{EDGE2}/review"),
        Some("operator-secret"),
        Some(json!({"decision": "eligible", "reason": "not allowed"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/compliance/edges/{EDGE2}/review"),
        Some("admin-secret"),
        Some(json!({"decision": "maybe", "reason": "invalid decision"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_compliance_request");

    let (status, body, text) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/compliance/edges/{EDGE2}/review"),
        Some("admin-secret"),
        Some(json!({
            "decision": "eligible",
            "reason": "field audit confirmed residential fiber",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(body["edge"]["status"], "eligible");
    assert_eq!(body["edge"]["reasons"], json!([]));
    assert_eq!(body["edge"]["egress_ip"], "198.51.100.0/24");
    assert_eq!(body["edge"]["manual_override"]["status"], "eligible");
    assert_eq!(body["edge"]["manual_override"]["actor"], "admin");
    assert_eq!(
        body["edge"]["manual_override"]["reason"],
        "field audit confirmed residential fiber"
    );
    assert!(body["edge"]["manual_override"]["egress_ip"].is_null());
    assert!(!text.contains("198.51.100.22"));
    assert_eq!(
        authorized(&router).await["edges"].as_array().unwrap().len(),
        2
    );

    // The restored edge settles a post-restore event: 2 MiB billable at the
    // flat card debits 20 consumer points and credits 14 to owner-b.
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/reserve",
        Some("ingest-secret"),
        Some(json!({"trace_id": "t-restored", "credential_hash": CRED, "hold": 160})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let restored_start = now_ms() + 1_000;
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/finalize",
        Some("ingest-secret"),
        Some(billable_event("t-restored", EDGE2, restored_start)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["accepted"], true);
    assert_eq!(body["settled"], true);
    let (_, body, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/accounts/{consumer}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(body["balance"], 980);
    assert_eq!(body["hold"], 0);
    let (status, body, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/accounts/{provider_b}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["balance"], 14);

    // Admin can also put an edge on manual hold.
    let (status, body, text) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/compliance/edges/{EDGE}/review"),
        Some("admin-secret"),
        Some(json!({
            "decision": "ineligible",
            "reason": "abuse report pending investigation",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(body["edge"]["status"], "ineligible");
    assert_eq!(body["edge"]["reasons"], json!(["manual_hold"]));
    assert_eq!(body["edge"]["manual_override"]["status"], "ineligible");
    assert_eq!(body["edge"]["manual_override"]["actor"], "admin");
    let edges = authorized(&router).await["edges"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["edge_id"], EDGE2);

    // Revoking terms requires admin, clears the override and drops the edge
    // from dispatch until it accepts the current version again.
    let (status, _, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/compliance/edges/{EDGE}/terms/revoke"),
        Some("operator-secret"),
        Some(json!({"reason": "breach"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body, text) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/compliance/edges/{EDGE}/terms/revoke"),
        Some("admin-secret"),
        Some(json!({"reason": "terms breach confirmed"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(body["revoked"], "residential-use-v1");
    let (body, _) = edge_view(&router, EDGE).await;
    assert_eq!(body["edge"]["status"], "ineligible");
    assert_eq!(body["edge"]["reasons"], json!(["terms_not_accepted"]));
    assert!(body["terms"].is_null());
    assert!(body["edge"]["manual_override"].is_null());
    let edges = authorized(&router).await["edges"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["edge_id"], EDGE2);

    // Policy update: invalid domains and non-admin callers are rejected; the
    // admin update normalizes domains, bumps the terms version (invalidating
    // old acceptances and clearing eligible manual overrides) and pushes the
    // new blocklist into the gateway.
    let new_policy = json!({
        "require_verification": true,
        "terms_version": "residential-use-v2",
        "blocked_domains": ["Tracker.Example.", "ads.example"],
    });
    let (status, _, _) = call(
        &router,
        "PUT",
        "/api/v1/billing/compliance/policy",
        Some("operator-secret"),
        Some(new_policy.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body, _) = call(
        &router,
        "PUT",
        "/api/v1/billing/compliance/policy",
        Some("admin-secret"),
        Some(json!({
            "require_verification": true,
            "terms_version": "residential-use-v2",
            "blocked_domains": ["https://bad.example/path"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_compliance_request");
    let (status, body, text) = call(
        &router,
        "PUT",
        "/api/v1/billing/compliance/policy",
        Some("admin-secret"),
        Some(new_policy),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(body["policy"]["require_verification"], true);
    assert_eq!(body["policy"]["terms_version"], "residential-use-v2");
    assert_eq!(
        body["policy"]["blocked_domains"],
        json!(["ads.example", "tracker.example"])
    );
    assert!(meow_iroh::is_target_blocked("tracker.example"));
    assert!(meow_iroh::is_target_blocked("img.ads.example"));
    assert!(!meow_iroh::is_target_blocked("blocked.example"));

    // EDGE2 had an eligible manual override bound to the old terms; the new
    // version clears it and the datacenter classification applies again.
    let (body, _) = edge_view(&router, EDGE2).await;
    assert_eq!(body["edge"]["status"], "ineligible");
    assert_eq!(
        body["edge"]["reasons"],
        json!(["terms_not_accepted", "datacenter_asn"])
    );
    assert!(body["edge"]["manual_override"].is_null());
    assert_eq!(body["terms"]["version"], "residential-use-v1");
    assert!(authorized(&router).await["edges"]
        .as_array()
        .unwrap()
        .is_empty());

    // Accepting the stale version fails; accepting v2 restores the residential
    // edge while the datacenter edge stays ineligible.
    let (status, body, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/compliance/edges/{EDGE}/terms"),
        Some("operator-secret"),
        Some(json!({"version": "residential-use-v1"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_compliance_request");
    let (status, body, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/compliance/edges/{EDGE}/terms"),
        Some("operator-secret"),
        Some(json!({"version": "residential-use-v2"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["terms"]["version"], "residential-use-v2");
    let feed = authorized(&router).await;
    assert_eq!(feed["terms_version"], "residential-use-v2");
    let edges = feed["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["edge_id"], EDGE);
    let (status, body, _) = call(
        &router,
        "POST",
        &format!("/api/v1/billing/compliance/edges/{EDGE2}/terms"),
        Some("operator-secret"),
        Some(json!({"version": "residential-use-v2"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (body, _) = edge_view(&router, EDGE2).await;
    assert_eq!(body["edge"]["status"], "ineligible");
    assert_eq!(body["edge"]["reasons"], json!(["datacenter_asn"]));
    assert_eq!(body["terms"]["version"], "residential-use-v2");

    // Decision history is append-only and carries only masked IPs.
    let (body, text) = edge_view(&router, EDGE2).await;
    let history = body["history"].as_array().unwrap();
    for action in ["report", "terms_accept", "review", "policy_update"] {
        assert!(
            history.iter().any(|h| h["action"] == action),
            "missing history action {action}"
        );
    }
    assert!(history
        .iter()
        .any(|h| h["action"] == "review" && h["status"] == "eligible"));
    for event in history {
        let ip = event["egress_ip"].as_str().unwrap();
        assert!(ip.ends_with("/24"), "history must mask IPs, got {ip}");
    }
    for raw in RAW_IPS {
        assert!(!text.contains(raw), "history leaked raw egress IP {raw}");
    }

    // Audit trail: every compliance mutation and denial is recorded, with
    // masked IPs and no raw egress address anywhere.
    let (status, body, text) =
        call(&router, "GET", "/api/v1/audit", Some("admin-secret"), None).await;
    assert_eq!(status, StatusCode::OK);
    let events = body["events"].as_array().unwrap();
    let has = |action: &str, result: &str| {
        events
            .iter()
            .any(|e| e["action"] == action && e["result"] == result)
    };
    assert!(has("billing.compliance.egress.report", "ok"));
    assert!(has(
        "billing.compliance.egress.report",
        "invalid_compliance_request"
    ));
    assert!(has("billing.compliance.terms.accept", "ok"));
    assert!(has("billing.compliance.terms.accept", "forbidden"));
    assert!(has(
        "billing.compliance.terms.accept",
        "invalid_compliance_request"
    ));
    assert!(has("billing.compliance.terms.revoke", "ok"));
    assert!(has("billing.compliance.terms.revoke", "forbidden"));
    assert!(has("billing.compliance.eligibility.review", "ok"));
    assert!(has("billing.compliance.eligibility.review", "forbidden"));
    assert!(has(
        "billing.compliance.eligibility.review",
        "invalid_compliance_request"
    ));
    assert!(has("billing.compliance.policy.set", "ok"));
    assert!(has("billing.compliance.policy.set", "forbidden"));
    assert!(has(
        "billing.compliance.policy.set",
        "invalid_compliance_request"
    ));
    assert!(events.iter().any(|e| {
        e["action"] == "billing.compliance.egress.report"
            && e["actor"] == "gateway-ingest"
            && e["target"] == EDGE
            && e["result"] == "ok"
    }));
    let restore_audit = events
        .iter()
        .find(|e| {
            e["action"] == "billing.compliance.eligibility.review"
                && e["result"] == "ok"
                && e["target"] == EDGE2
                && e["diff"]["decision"] == "eligible"
        })
        .expect("restore review audit");
    assert_eq!(restore_audit["diff"]["egress_ip"], "198.51.100.0/24");
    assert_eq!(restore_audit["diff"]["asn"], 64501);
    assert_eq!(restore_audit["diff"]["network_kind"], "datacenter");
    assert_eq!(restore_audit["diff"]["status"], "eligible");
    let policy_audit = events
        .iter()
        .find(|e| e["action"] == "billing.compliance.policy.set" && e["result"] == "ok")
        .expect("policy audit");
    assert_eq!(policy_audit["actor"], "admin");
    assert_eq!(policy_audit["diff"]["terms_version"], "residential-use-v2");
    assert_eq!(policy_audit["diff"]["blocked_domains"], 2);
    assert_eq!(policy_audit["diff"]["require_verification"], true);
    for raw in RAW_IPS {
        assert!(!text.contains(raw), "audit leaked raw egress IP {raw}");
    }

    dispose(state, billing, router).await;

    // Restart with the original config seed: the persisted snapshot wins for
    // policy, records, terms and history; ledger ineligibility spans replay.
    let cfg2 = config(dir.path(), authenticity_cfg(dir.path()), owners());
    let (state, billing) = build_all(cfg2).await;
    let router = mount(&state, &billing);
    let (status, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/compliance/policy",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["policy"]["require_verification"], true);
    assert_eq!(body["policy"]["terms_version"], "residential-use-v2");
    assert_eq!(
        body["policy"]["blocked_domains"],
        json!(["ads.example", "tracker.example"])
    );
    assert!(meow_iroh::is_target_blocked("tracker.example"));
    assert!(meow_iroh::is_target_blocked("img.ads.example"));
    assert!(!meow_iroh::is_target_blocked("blocked.example"));

    let (body, text) = edge_view(&router, EDGE).await;
    assert_eq!(body["edge"]["status"], "eligible");
    assert_eq!(body["edge"]["reasons"], json!([]));
    assert_eq!(body["terms"]["version"], "residential-use-v2");
    assert!(!text.contains("203.0.113.10"));
    let (body, text) = edge_view(&router, EDGE2).await;
    assert_eq!(body["edge"]["status"], "ineligible");
    assert_eq!(body["edge"]["reasons"], json!(["datacenter_asn"]));
    assert!(body["edge"]["manual_override"].is_null());
    assert_eq!(body["terms"]["version"], "residential-use-v2");
    let history = body["history"].as_array().unwrap();
    assert!(history.iter().any(|h| h["action"] == "policy_update"));
    assert!(!text.contains("198.51.100.22"));

    let feed = authorized(&router).await;
    let edges = feed["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["edge_id"], EDGE);
    assert_eq!(edges[0]["owner_id"], OWNER_A);
    assert_eq!(
        feed["blocked_domains"],
        json!(["ads.example", "tracker.example"])
    );
    assert_eq!(feed["require_verification"], true);
    assert_eq!(feed["terms_version"], "residential-use-v2");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(dir.path().join("wal/authenticity.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // The earlier compliance rejection replayed from the WAL; a new event for
    // the ineligible edge is released again after restart.
    let (status, _, text) = call(
        &router,
        "GET",
        "/api/v1/billing/metrics/prometheus",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        text.contains("meow_billing_compliance_rejections 1"),
        "{text}"
    );
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/reserve",
        Some("ingest-secret"),
        Some(json!({"trace_id": "t-blocked2", "credential_hash": CRED, "hold": 160})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let blocked_start = now_ms() + 1_000;
    let (status, body, _) = call(
        &router,
        "POST",
        "/api/v1/billing/ingest/finalize",
        Some("ingest-secret"),
        Some(billable_event("t-blocked2", EDGE2, blocked_start)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["settled"], false);
    let (status, body, _) = call(
        &router,
        "GET",
        "/api/v1/billing/events/t-blocked2",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let release = body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "release")
        .expect("release entry");
    assert_eq!(release["reason"], "compliance:ineligible");
    let (status, _, text) = call(
        &router,
        "GET",
        "/api/v1/billing/metrics/prometheus",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        text.contains("meow_billing_compliance_rejections 2"),
        "{text}"
    );
    let (_, body, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/accounts/{consumer}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(body["balance"], 980);
    assert_eq!(body["hold"], 0);
    let (_, body, _) = call(
        &router,
        "GET",
        &format!("/api/v1/billing/accounts/{provider_b}"),
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(body["balance"], 14);

    dispose(state, billing, router).await;
    meow_iroh::set_blocked_domains(None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_authenticity_config_and_corrupt_state_fail_closed() {
    let _guard = E2E_LOCK.lock().await;
    let dir = tempfile::tempdir().unwrap();
    write_network_table(dir.path());

    // Invalid blocked-domain syntax fails controller config validation.
    let mut bad = authenticity_cfg(dir.path());
    bad.blocked_domains = vec!["https://tracker.example/path".into()];
    let cfg = config(dir.path(), bad, owners());
    let err = tokio::task::spawn_blocking(move || controller::build_state(&cfg).map(|_| ()))
        .await
        .unwrap()
        .expect_err("invalid blocked domain must fail closed");
    assert!(err.contains("billing.authenticity"), "unexpected: {err}");

    // Unsupported network table versions fail closed before serving.
    let dir2 = tempfile::tempdir().unwrap();
    std::fs::write(
        dir2.path().join("networks.json"),
        r#"{"version":2,"entries":[]}"#,
    )
    .unwrap();
    let cfg = config(dir2.path(), authenticity_cfg(dir2.path()), owners());
    let err = tokio::task::spawn_blocking(move || {
        let state = controller::build_state(&cfg).unwrap();
        controller::build_billing(&cfg, &state).map(|_| ())
    })
    .await
    .unwrap()
    .expect_err("unsupported network table must fail closed");
    assert!(err.contains("invalid network table"), "unexpected: {err}");

    // A corrupt persisted authenticity snapshot fails closed on restart.
    let dir3 = tempfile::tempdir().unwrap();
    write_network_table(dir3.path());
    let cfg = config(dir3.path(), authenticity_cfg(dir3.path()), owners());
    let (state, billing) = build_all(cfg).await;
    let router = mount(&state, &billing);
    let (status, _, _) = call(
        &router,
        "GET",
        "/api/v1/billing/compliance/policy",
        Some("viewer-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    dispose(state, billing, router).await;
    std::fs::write(
        dir3.path().join("wal/authenticity.json"),
        b"{ not a valid snapshot",
    )
    .unwrap();
    let cfg = config(dir3.path(), authenticity_cfg(dir3.path()), owners());
    let err = tokio::task::spawn_blocking(move || {
        let state = controller::build_state(&cfg).unwrap();
        controller::build_billing(&cfg, &state).map(|_| ())
    })
    .await
    .unwrap()
    .expect_err("corrupt authenticity snapshot must fail closed");
    assert!(
        err.contains("billing authenticity load failed"),
        "unexpected: {err}"
    );
}
