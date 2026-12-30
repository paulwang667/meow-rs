//! Entirely offline. Two authenticated QUIC peers, a real controller ingest
//! router with temporary WAL, and one exact loopback TCP echo destination.
use iroh::{endpoint::presets::Minimal, Endpoint, RelayMode, SecretKey};
use meow_billing::{
    account::{ConsumerCredential, EdgeHold},
    api::*,
    geo::GeoPilot,
    AccountStore, DeviceCredential, EdgeAuthenticityStore, Ledger, MemoryAccountStore,
    NetworkDirectory,
};
use meow_common::consumer_auth::set_consumer_auth;
use meow_iroh::{
    edge::AclPolicy,
    hash_token,
    wire::{self, Target},
    IrohGateway,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::{sleep, timeout},
};

struct Registry(Vec<EdgeOwnershipView>);
impl BillingEdgeOwnership for Registry {
    fn get(&self, id: &str) -> Option<EdgeOwnershipView> {
        self.0.iter().find(|v| v.edge_id == id).cloned()
    }
    fn list(&self) -> Vec<EdgeOwnershipView> {
        self.0.clone()
    }
    fn authorized(&self) -> Vec<EdgeOwnershipView> {
        self.list()
    }
    fn history(&self, _: &str) -> Vec<EdgeOwnershipChange> {
        vec![]
    }
    fn bind(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: u64,
    ) -> Result<EdgeOwnershipView, EdgeOwnerError> {
        unreachable!()
    }
    fn revoke(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: u64,
    ) -> Result<EdgeOwnershipView, EdgeOwnerError> {
        unreachable!()
    }
}
struct TestAuth;
impl BillingIngestAuth for TestAuth {
    fn authenticate(&self, t: &str) -> bool {
        t == "isolated-ingest"
    }
}
impl BillingAudit for TestAuth {
    fn append(&self, _: BillingAuditRecord) {}
}
struct Only(SocketAddr);
impl AclPolicy for Only {
    fn allow_ip(&self, ip: IpAddr, port: u16) -> bool {
        self.0 == SocketAddr::new(ip, port)
    }
    fn allow_target(&self, t: &Target, port: u16) -> bool {
        self.0.port() == port && *t == Target::Ipv4([127, 0, 0, 1])
    }
}

async fn endpoint(seed: u8) -> Endpoint {
    Endpoint::builder(Minimal)
        .secret_key(SecretKey::from_bytes(&[seed; 32]))
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await
        .unwrap()
}

const USER: &str = "cred_0123456789abcdef";
const PASSWORD: &str = "fixture-only";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn geo_pilot_end_to_end() {
    use meow_iroh::geo::{GeoDispatcher, GeoRequest};
    let dir = tempfile::tempdir().unwrap();
    let wal = dir.path().join("ledger.wal");
    let ledger = Arc::new(Ledger::open(&wal).unwrap());
    let original = fs::read(&wal).unwrap();
    let now = meow_iroh::observability_now_ms() / 1000;
    let accounts = Arc::new(MemoryAccountStore::new());
    let directory = NetworkDirectory::from_entries(
        ["203.0.113.0/24", "198.51.100.0/24", "192.0.2.0/24"]
            .into_iter()
            .map(|prefix| meow_billing::NetworkEntry {
                prefix: prefix.into(),
                kind: meow_billing::NetworkKind::Datacenter,
                asn: None,
            })
            .collect(),
    )
    .unwrap();
    let auth = Arc::new(
        EdgeAuthenticityStore::new(
            Arc::new(directory),
            meow_billing::AuthenticityPolicy::default(),
        )
        .unwrap(),
    );
    assert!(auth.policy().require_verification);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tokio::spawn(async move {
                let (mut r, mut w) = sock.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    let gateway = IrohGateway::new([51; 32], Some(HashMap::new()), Duration::from_secs(3));
    let gw = endpoint(51).await;
    let addr = gw.addr();
    gateway.install_endpoint(gw);
    let mut owners = vec![];
    let mut paths = vec![];
    let mut devices = vec![];
    let mut tasks = vec![];
    let mut ids = vec![];
    for (seed, cc, ip) in [
        (52, "SG", "203.0.113.11"),
        (53, "JP", "198.51.100.9"),
        (54, "US", "192.0.2.99"),
    ] {
        let ep = endpoint(seed).await;
        let id = ep.id();
        ids.push(id);
        let edge = id.to_string();
        gateway.allow_edge_with_token(id, Arc::from(cc), Some(hash_token("isolated")));
        let addr = addr.clone();
        tasks.push(tokio::spawn(async move {
            if seed == 54 {
                meow_iroh::edge::connect_and_serve_with_token(
                    &ep,
                    addr,
                    Arc::new(Only(target)),
                    "isolated",
                )
                .await
            } else {
                meow_iroh::edge::connect_and_serve_geo(
                    &ep,
                    addr,
                    Arc::new(Only(target)),
                    "isolated",
                    ip.parse().unwrap(),
                )
                .await
            }
        }));
        let owner = format!("owner-{cc}");
        owners.push(EdgeOwnershipView {
            edge_id: edge.clone(),
            owner_id: owner.clone(),
            agreement_version: "v1".into(),
            accepted_ts_ms: 1,
            accepted_by: "test".into(),
            active: true,
            revoked_ts_ms: None,
            revoked_by: None,
            revoke_reason: None,
        });
        accounts
            .update(&mut |s| {
                let account_id = s.ensure_account_for_owner(&owner, cc, 1)?;
                s.devices.push(DeviceCredential {
                    account_id,
                    owner_id: owner.clone(),
                    device_id: cc.into(),
                    edge_id: Some(edge.clone()),
                    token_hash: String::new(),
                    label: String::new(),
                    created_ts_ms: 1,
                    last_seen_ts_ms: 1,
                    revoked_ts_ms: None,
                });
                Ok(())
            })
            .unwrap();
        auth.report(&edge, ip, "gw", now * 1000).unwrap();
        auth.accept_terms(&edge, &auth.policy().terms_version, "device", now * 1000)
            .unwrap();
        let binding = json!({"edge_id":edge,"owner_id":owner,"accepted_ts_ms":1});
        devices.push(binding.clone());
        let key = hex::encode(Sha256::digest(
            serde_json::to_vec(&(&edge, &owner, 1)).unwrap(),
        ));
        fs::write(dir.path().join(format!("consent-{key}.json")),
           json!({"version":"geo-pilot-v1","binding":binding,"at_ms":1,"revision":"11223344556677889900aabbccddeeff","enabled":true}).to_string()).unwrap();
        paths.push(json!({"edge_id":edge,"owner_id":owner,"accepted_ts_ms":1,"country":cc,"kind":"datacenter",
          "egress_ip":ip,"epoch":"a","evidence_id":cc,"verified_at":now,"valid_until":now+600}));
    }
    accounts
        .update(&mut |s| {
            let account_id = s.ensure_account_for_owner("consumer", "test", 1)?;
            let mut c = ConsumerCredential {
                account_id,
                credential_hash: USER.into(),
                label: "pilot".into(),
                source: "self_issued".into(),
                created_ts_ms: 1,
                proxy_pass_digest: None,
                inbound_digest: None,
                disabled: false,
                disabled_ts_ms: None,
            };
            c.set_proxy_pass(&[66; 32], PASSWORD);
            s.consumer_credentials.push(c);
            Ok(())
        })
        .unwrap();
    let state = accounts.snapshot();
    let consumer = state.find_by_consumer_credential(USER).unwrap();
    set_consumer_auth(Some(state.consumer_auth_snapshot()));
    let write = |name: &str, data: &serde_json::Value| {
        fs::write(dir.path().join(name), data.to_string()).unwrap();
    };
    let mut policy = json!({"geo_dispatch":true,"geo_credit":false,"approved_p1_end":now-60,"gateway_id":gateway.endpoint_id().to_string(),
        "accounts":[consumer.account_id],"devices":devices,"targets":[target]});
    write("policy.json", &policy);
    let report = json!({"start":now-604860,"end":now-60,"last":now-61,"state":"REVIEW",
        "checks_to_review":[],"max_gap_s":30,"samples":20000,"pilots":{"sg":{"proofs":3},"jp":{"proofs":2}}});
    write("final.json", &report);
    write(
        "approval.json",
        &json!({"approved_at":now,"report_sha256":hex::encode(Sha256::digest(report.to_string())),
        "gateway_id":gateway.endpoint_id().to_string(),"ingest_sha256":hex::encode(Sha256::digest("isolated-ingest"))}),
    );
    let mut proofs = json!({"gateway_id":gateway.endpoint_id().to_string(),"at":now,"paths":paths});
    write("paths.json", &proofs);
    let revoke_once = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let trigger = Arc::clone(&revoke_once);
    let policy_path = dir.path().join("policy.json");
    let app = billing_ingest_router(BillingIngestState {
        ledger: Arc::clone(&ledger),
        auth: Arc::new(TestAuth),
        ownership: Arc::new(Registry(owners)),
        authenticity: Arc::clone(&auth) as Arc<dyn BillingEdgeAuthenticity>,
        audit: Arc::new(TestAuth),
        accounts: Arc::clone(&accounts) as Arc<dyn AccountStore>,
    })
    .layer(axum::Extension(GeoPilot::new(dir.path())))
    .layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let trigger = Arc::clone(&trigger);
            let policy_path = policy_path.clone();
            async move {
                let response = next.run(req).await;
                if trigger.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    fs::write(policy_path, b"{}").unwrap();
                }
                response
            }
        },
    ));
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", http.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(http, app).await.unwrap() });
    let new_dispatch =
        || GeoDispatcher::new(Arc::clone(&gateway), &url, "isolated-ingest").unwrap();
    let dispatcher = new_dispatch();
    timeout(Duration::from_secs(10), async {
        while !ids.iter().all(|id| gateway.has_edge(id)) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let request = |cc| GeoRequest {
        country: cc,
        target,
        residential: false,
        strict_edge: None,
    };
    let reject = |req: GeoRequest<'static>| {
        let d = dispatcher.clone();
        async move {
            let (a, _) = tokio::io::duplex(64);
            assert!(matches!(
                d.forward(req, USER, PASSWORD, a).await,
                Err(meow_iroh::geo::GeoError::NoMatch)
            ));
        }
    };
    for id in &ids {
        assert!(!auth.is_eligible(&id.to_string()));
    }
    for (field, value) in [
        ("geo_credit", json!(true)),
        ("accounts", json!(["other-account"])),
        ("devices", json!([])),
        ("gateway_id", json!("f".repeat(64))),
    ] {
        let mut blocked = policy.clone();
        blocked[field] = value;
        write("policy.json", &blocked);
        let result = dispatcher
            .forward(request("SG"), USER, PASSWORD, tokio::io::empty())
            .await;
        assert!(matches!(
            result,
            Err(meow_iroh::geo::GeoError::Unavailable | meow_iroh::geo::GeoError::NoMatch)
        ));
    }
    write("policy.json", &policy);
    let approval = fs::read(dir.path().join("approval.json")).unwrap();
    for (key, value) in [
        ("state", json!("HOLD")),
        ("start", json!(now - 123)),
        ("max_gap_s", json!(55)),
    ] {
        let mut failed = report.clone();
        failed[key] = value;
        write("final.json", &failed);
        let mut record: serde_json::Value = serde_json::from_slice(&approval).unwrap();
        record["report_sha256"] = json!(hex::encode(Sha256::digest(failed.to_string())));
        write("approval.json", &record);
        assert!(matches!(
            dispatcher
                .forward(request("SG"), USER, PASSWORD, tokio::io::empty())
                .await,
            Err(meow_iroh::geo::GeoError::Unavailable)
        ));
    }
    write("final.json", &report);
    fs::write(dir.path().join("approval.json"), approval).unwrap();
    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 0);
    reject(request("US")).await; // older token-authenticated edge
    reject(request("FR")).await;
    reject(GeoRequest {
        residential: true,
        ..request("SG")
    })
    .await;
    reject(GeoRequest {
        strict_edge: Some(ids[1]),
        ..request("SG")
    })
    .await;
    reject(GeoRequest {
        target: "127.0.0.1:1".parse().unwrap(),
        ..request("SG")
    })
    .await;
    assert!(dispatcher
        .forward(request("SG"), USER, "bad", tokio::io::empty())
        .await
        .is_err());
    let exchange = |d: GeoDispatcher, cc: &'static str| async move {
        let (mut a, b) = tokio::io::duplex(256);
        let task = tokio::spawn(async move {
            d.forward(
                GeoRequest {
                    country: cc,
                    target,
                    residential: false,
                    strict_edge: None,
                },
                USER,
                PASSWORD,
                b,
            )
            .await
        });
        a.write_all(cc.as_bytes()).await.unwrap();
        let mut data = [0; 2];
        timeout(Duration::from_secs(5), a.read_exact(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&data, cc.as_bytes());
        (a, task)
    };
    for i in 0..1000 {
        let (mut client, task) =
            exchange(dispatcher.clone(), if i % 2 == 0 { "SG" } else { "JP" }).await;
        client.shutdown().await.unwrap();
        assert_eq!(task.await.unwrap().unwrap(), ids[i % 2]);
    }
    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 1000);
    // Save a previously valid controller response, then restart the actual
    // gateway endpoint with the same key and reconnect the same edge.
    let old=reqwest::Client::builder().no_proxy().build().unwrap()
        .get(format!("{url}{}?version=2&gateway_id={}&nonce=0123456789abcdef0123456789abcdef&credential_hash={USER}",
            meow_common::geo::V2_PATH,gateway.endpoint_id())).bearer_auth("isolated-ingest")
        .send().await.unwrap().error_for_status().unwrap().bytes().await.unwrap();
    assert_eq!(
        serde_json::from_slice::<meow_common::geo::GeoSnapshot>(&old)
            .unwrap()
            .edges
            .len(),
        3
    );
    for task in tasks.drain(..) {
        task.abort();
    }
    gateway.shutdown().await;
    let gateway = IrohGateway::new([51; 32], Some(HashMap::new()), Duration::from_secs(3));
    let gw = endpoint(51).await;
    let address = gw.addr();
    gateway.install_endpoint(gw);
    for (i, ip) in ["203.0.113.11", "198.51.100.9"].iter().copied().enumerate() {
        let edge = endpoint(52 + u8::try_from(i).unwrap()).await;
        assert_eq!(edge.id(), ids[i]);
        gateway.allow_edge_with_token(ids[i], Arc::from("restarted"), Some(hash_token("isolated")));
        let address = address.clone();
        tasks.push(tokio::spawn(async move {
            meow_iroh::edge::connect_and_serve_geo(
                &edge,
                address,
                Arc::new(Only(target)),
                "isolated",
                ip.parse().unwrap(),
            )
            .await
        }));
    }
    timeout(Duration::from_secs(10), async {
        while !ids[..2].iter().all(|id| gateway.has_edge(id)) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let replay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cached = GeoDispatcher::new(
        Arc::clone(&gateway),
        &format!("http://{}", replay.local_addr().unwrap()),
        "isolated-ingest",
    )
    .unwrap();
    let replay_task = tokio::spawn(async move {
        let app = axum::Router::new().route(
            meow_common::geo::V2_PATH,
            axum::routing::get(move || async move { old }),
        );
        axum::serve(replay, app).await.unwrap();
    });
    assert!(matches!(
        cached
            .forward(request("SG"), USER, PASSWORD, tokio::io::empty())
            .await,
        Err(meow_iroh::geo::GeoError::Unavailable)
    ));
    replay_task.abort();
    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 1000);
    let new_dispatch =
        || GeoDispatcher::new(Arc::clone(&gateway), &url, "isolated-ingest").unwrap();
    let dispatcher = new_dispatch();
    let reject = |req: GeoRequest<'static>| {
        let d = dispatcher.clone();
        async move {
            let (a, _) = tokio::io::duplex(64);
            assert!(d.forward(req, USER, PASSWORD, a).await.is_err());
        }
    };
    let (mut client, task) = exchange(dispatcher.clone(), "SG").await;
    accounts
        .update(&mut |s| {
            s.edge_holds.push(EdgeHold {
                owner_id: "owner-SG".into(),
                edge_id: ids[0].to_string(),
                accepted_ts_ms: 1,
            });
            Ok(())
        })
        .unwrap();
    assert!(timeout(Duration::from_secs(4), task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    assert!(client.write_all(b"old").await.is_err());
    reject(request("SG")).await;
    accounts
        .update(&mut |s| {
            s.edge_holds.clear();
            Ok(())
        })
        .unwrap();
    // Even a stale gateway credential feed cannot preserve a rotated password.
    let (_client, task) = exchange(new_dispatch(), "SG").await;
    accounts
        .update(&mut |s| {
            s.consumer_credentials[0].set_proxy_pass(&[3; 32], "rotated");
            Ok(())
        })
        .unwrap();
    assert!(timeout(Duration::from_secs(4), task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    reject(request("SG")).await;
    accounts
        .update(&mut |s| {
            s.consumer_credentials[0].set_proxy_pass(&[3; 32], PASSWORD);
            Ok(())
        })
        .unwrap();
    let (_client, task) = exchange(new_dispatch(), "SG").await;
    proofs["paths"][0]["country"] = json!("JP");
    write("paths.json", &proofs);
    assert!(timeout(Duration::from_secs(4), task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    reject(request("SG")).await;
    let (_client, task) = exchange(new_dispatch(), "JP").await;
    policy["geo_dispatch"] = json!(false);
    write("policy.json", &policy);
    assert!(timeout(Duration::from_secs(4), task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    reject(request("JP")).await;
    policy["geo_dispatch"] = json!(true);
    write("policy.json", &policy);
    let (_client, task) = exchange(new_dispatch(), "JP").await;
    let mut stale = proofs.clone();
    stale["at"] = json!(now - 60);
    write("paths.json", &stale);
    assert!(timeout(Duration::from_secs(4), task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    reject(request("JP")).await;
    write("paths.json", &proofs);
    let req = GeoRequest {
        strict_edge: Some(ids[1]),
        ..request("JP")
    };
    let audit = dir.path().join("audit");
    // A configured, unavailable journal must refuse *before* opening the stream.
    assert!(new_dispatch()
        .check_echo_traced(req, USER, PASSWORD, Some(&audit))
        .await
        .is_err());
    fs::create_dir(&audit).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&audit, fs::Permissions::from_mode(0o700)).unwrap();
    }
    // Simulate revocation immediately after selection, while the journal syncs.
    revoke_once.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        new_dispatch()
            .check_echo_traced(req, USER, PASSWORD, Some(&audit))
            .await,
        Err(meow_iroh::geo::GeoError::Revoked)
    ));
    let denied = fs::read_dir(&audit).unwrap().next().unwrap().unwrap();
    assert!(fs::read_to_string(denied.path())
        .unwrap()
        .contains("geo_revoked"));
    write("policy.json", &policy);
    let (edge, trace) = new_dispatch()
        .check_echo_traced(req, USER, PASSWORD, Some(&audit))
        .await
        .unwrap();
    assert_eq!(edge, ids[1]);
    let path = audit.join(format!("{trace}.jsonl"));
    let raw = fs::read_to_string(&path).unwrap();
    for private in [
        USER,
        PASSWORD,
        &ids[1].to_string(),
        "198.51.100.9",
        "127.0.0.1",
    ] {
        assert!(!raw.contains(private));
    }
    let rows: Vec<serde_json::Value> = raw
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["trace"], trace);
    assert_eq!(rows[0]["country"], "JP");
    assert_eq!(rows[0]["service"], "geo_probe");
    assert_eq!(rows[1]["trace"], trace);
    assert_eq!(rows[1]["outcome"], "verified");
    assert_eq!(rows[1]["echo_bytes"], 32);
    assert_eq!(rows[1]["credit_enabled"], false);
    let (_client, task) = exchange(new_dispatch(), "JP").await;
    server.abort();
    assert!(timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    reject(request("JP")).await;
    // The 1000 matrix connections plus 7 positive fault-injection/echo probes.
    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 1007);
    for id in &ids {
        assert!(!auth.is_eligible(&id.to_string()));
    }
    assert_eq!(fs::read(wal).unwrap(), original);
    assert_eq!(ledger.counters().entries, 0);
    assert_eq!(ledger.counters().settled_events, 0);
    assert_eq!(ledger.counters().open_reservations, 0);
    for task in tasks {
        task.abort();
    }
    gateway.shutdown().await;
}
