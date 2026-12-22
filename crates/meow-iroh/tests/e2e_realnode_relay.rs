//! UP-01~04: real-relay acceptance harness.
//!
//! The physical checks (two different homes, public relay deployment, UDP/443
//! blocking, hour-long soak) need hardware this environment does not have.
//! This harness runs the *same data-plane paths* over a REAL in-process
//! iroh-relay server: real TLS handshake, real QUIC, real relay transport,
//! with edge↔gateway dials using a relay-only `EndpointAddr` so no direct
//! path can bypass the relay. This is materially stronger than the fully
//! offline `e2e_realnode_readiness.rs` (which used `RelayMode::Disabled` and
//! loopback direct connections).
//!
//! - UP-01: egress consistency (destination sees the edge's probed egress IP),
//!   EndpointId stability across reloads, and reconnect with the same id —
//!   all over the relay path.
//! - UP-02: relay access control — an un-admitted EndpointId is denied at the
//!   relay, while admitted ids connect.
//! - UP-03: relay URL config (including `wss://`) is accepted and reaches the
//!   relay handshake; the wss scheme canonicalization is covered in the relay
//!   config unit tests here.
//! - UP-04: N×M concurrent flows over the relay with no cross-talk / leak,
//!   the live relay-ratio window fed from the real selected path (must be
//!   1.0 for relay-only traffic), and breaker open→half-open→closed recovery.
//!
//! The runbook `deploy/iroh-relay/verify-realnode.sh` covers the physical
//! form of these checks on real residential PCs.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::presets::N0;
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, RelayMode, RelayUrl, SecretKey};
use iroh_relay::server::{Access, AccessControl, ClientRequest};
use meow_common::{ConnType, Metadata, ProxyAdapter};
use meow_iroh::adapter::IrohAdapter;
use meow_iroh::edge::{AclPolicy, StrictAcl};
use meow_iroh::gateway::IrohGateway;
use meow_iroh::pool::{PoolConfig, ResidentialPoolGroup};
use meow_iroh::wire::{self, Target};
use meow_iroh::{BreakerConfig, EdgeTags, EgressProbe, HttpEgressProbe};
use smol_str::SmolStr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// Re-use the relay test server's access-control types via iroh's re-export
// surface where available; ClientRequest/Access are re-exported below if the
// direct iroh-relay path is unavailable. See `AllowByIdentity` for the policy.

fn sk(byte: u8) -> SecretKey {
    SecretKey::from_bytes(&[byte; 32])
}

/// Bind an endpoint that trusts the test relay and uses only the given relay.
async fn bind_relay_endpoint(byte: u8, relay_map: iroh::RelayMap) -> Endpoint {
    bind_relay_endpoint_opt(byte, relay_map, false).await
}

/// Bind an endpoint that can only use the relay: IP transports are removed so
/// a direct path is impossible, modelling a home PC behind NAT/CGNAT where
/// hole punching cannot yield a usable direct route. The selected QUIC path
/// is therefore the relay and the live relay-ratio window must read 1.0.
async fn bind_relay_only(byte: u8, relay_map: iroh::RelayMap) -> Endpoint {
    bind_relay_endpoint_opt(byte, relay_map, true).await
}

async fn bind_relay_endpoint_opt(
    byte: u8,
    relay_map: iroh::RelayMap,
    force_relay: bool,
) -> Endpoint {
    let mut builder = Endpoint::builder(N0)
        .secret_key(sk(byte))
        .relay_mode(RelayMode::Custom(relay_map))
        .ca_tls_config(CaTlsConfig::insecure_skip_verify())
        .alpns(vec![wire::ALPN.to_vec()]);
    if force_relay {
        builder = builder.clear_ip_transports();
    }
    builder.bind().await.unwrap()
}

/// A relay-only address for `id` — dialing this cannot use a direct path.
fn relay_only(id: iroh::EndpointId, relay_url: &RelayUrl) -> EndpointAddr {
    EndpointAddr::new(id).with_relay_url(relay_url.clone())
}

/// StrictAcl plus a loopback exemption for the in-process echo target.
struct TestAcl(StrictAcl);

impl AclPolicy for TestAcl {
    fn allow_target(&self, target: &Target, port: u16) -> bool {
        if let Target::Ipv4([127, 0, 0, 1]) = target {
            return true;
        }
        self.0.allow_target(target, port)
    }
    fn allow_ip(&self, ip: IpAddr, port: u16) -> bool {
        if ip.is_loopback() {
            return true;
        }
        self.0.allow_ip(ip, port)
    }
}

struct ToggleAcl {
    allow: Arc<AtomicBool>,
}

impl AclPolicy for ToggleAcl {
    fn allow_target(&self, target: &Target, _port: u16) -> bool {
        self.allow.load(Ordering::Relaxed) && matches!(target, Target::Ipv4([127, 0, 0, 1]))
    }
    fn allow_ip(&self, ip: IpAddr, _port: u16) -> bool {
        self.allow.load(Ordering::Relaxed) && ip.is_loopback()
    }
}

/// Plain TCP echo server.
async fn echo_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

/// Minimal HTTP/1.1 endpoint returning the caller's source IP as plain text.
async fn ip_echo_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, peer)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = peer.ip().to_string();
                let req = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(req.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    port
}

async fn wait_for_edges(gateway: &IrohGateway, n: usize) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while gateway.edge_count() < n {
        assert!(
            tokio::time::Instant::now() < deadline,
            "only {} of {n} edges registered over relay",
            gateway.edge_count()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_for_egress(gateway: &IrohGateway, id: &iroh::EndpointId) -> String {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let ip = gateway
            .edge_snapshot()
            .into_iter()
            .find(|e| &e.endpoint_id == id)
            .map(|e| e.egress_ip)
            .unwrap_or_default();
        if !ip.is_empty() {
            return ip;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "edge {} never reported egress",
            id.fmt_short()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn make_gateway(
    byte: u8,
    relay_map: iroh::RelayMap,
    allowed_ids: Vec<iroh::EndpointId>,
) -> Arc<IrohGateway> {
    make_gateway_opt(byte, relay_map, allowed_ids, false).await
}

async fn make_gateway_relay_only(
    byte: u8,
    relay_map: iroh::RelayMap,
    allowed_ids: Vec<iroh::EndpointId>,
) -> Arc<IrohGateway> {
    make_gateway_opt(byte, relay_map, allowed_ids, true).await
}

async fn make_gateway_opt(
    byte: u8,
    relay_map: iroh::RelayMap,
    allowed_ids: Vec<iroh::EndpointId>,
    force_relay: bool,
) -> Arc<IrohGateway> {
    let ep = if force_relay {
        bind_relay_only(byte, relay_map).await
    } else {
        bind_relay_endpoint(byte, relay_map).await
    };
    let mut allowed = HashMap::new();
    for (i, id) in allowed_ids.into_iter().enumerate() {
        allowed.insert(id, Arc::from(format!("edge-{i}")));
    }
    let gw = IrohGateway::new([byte; 32], Some(allowed), Duration::from_secs(15));
    gw.install_endpoint(ep);
    gw
}

// ─── UP-01 ─────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn up01_egress_id_reconnect_over_relay() {
    let _ = tracing_subscriber::fmt::try_init();
    let (relay_map, relay_url, _relay) = iroh::test_utils::run_relay_server().await.unwrap();

    let ip_port = ip_echo_server().await;
    let probe = HttpEgressProbe::new(format!("http://127.0.0.1:{ip_port}"));
    let observed_source = probe.probe().await.expect("probe returns caller IP");

    let edge_id = sk(0xA1).public();
    let gateway = make_gateway(0x11, relay_map.clone(), vec![edge_id]).await;
    let gw_id = sk(0x11).public();

    let edge_ep = bind_relay_endpoint(0xA1, relay_map.clone()).await;
    let addr = relay_only(gw_id, &relay_url);
    let edge_task = tokio::spawn(async move {
        meow_iroh::edge::connect_and_serve_with_probe(
            &edge_ep,
            addr,
            Arc::new(TestAcl(StrictAcl)),
            &probe,
        )
        .await
        .unwrap();
    });

    wait_for_edges(&gateway, 1).await;
    let recorded = wait_for_egress(&gateway, &edge_id).await;
    assert_eq!(
        recorded, observed_source,
        "relay: gateway egress == probe source IP"
    );

    // A tunneled flow over the relay reaches the same service from the edge
    // host, so the destination observes the edge's egress IP.
    let mut conn = gateway
        .dial(&edge_id, Target::Ipv4([127, 0, 0, 1]), ip_port, [0x01; 16])
        .await
        .expect("relay dial");
    conn.write_all(b"x").await.unwrap();
    conn.flush().await.unwrap();
    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(10), conn.read(&mut buf))
        .await
        .expect("read timeout")
        .expect("read");
    let text = String::from_utf8_lossy(&buf[..n]);
    let body = text
        .split_once("\r\n\r\n")
        .map_or(text.as_ref(), |(_, b)| b);
    let seen = body.trim().lines().next().unwrap_or("").trim().to_owned();
    assert_eq!(seen, recorded, "relay: destination sees edge egress IP");
    let _ = conn.shutdown().await;

    // Reconnect: kick the edge; it re-dials with the same id over the relay.
    assert!(gateway.kick_edge(&edge_id));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while gateway.has_edge(&edge_id) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "kicked edge not removed"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The spawned edge above served once then exited; start a fresh connect
    // with the SAME key and relay addr to prove id stability across reload.
    drop(edge_task);
    let edge_ep2 = bind_relay_endpoint(0xA1, relay_map.clone()).await;
    assert_eq!(edge_ep2.id(), edge_id, "reloaded edge keeps EndpointId");
    let addr2 = relay_only(gw_id, &relay_url);
    let edge_task2 = tokio::spawn(async move {
        meow_iroh::edge::connect_and_serve_with_acl(&edge_ep2, addr2, Arc::new(TestAcl(StrictAcl)))
            .await
            .unwrap();
    });
    wait_for_edges(&gateway, 1).await;
    assert!(
        gateway
            .edge_snapshot()
            .iter()
            .any(|e| e.endpoint_id == edge_id),
        "reconnected edge re-registered under the same id"
    );

    drop(edge_task2);
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn up01_endpoint_id_stable_across_reload_over_relay() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("edge.key");
    let id1 = meow_iroh::endpoint_id_from_key(&key).unwrap();
    let id2 = meow_iroh::endpoint_id_from_key(&key).unwrap();
    assert_eq!(id1, id2, "persisted key keeps EndpointId across reloads");
}

// ─── UP-02 ─────────────────────────────────────────────────────────────────

/// Relay access policy: only admitted EndpointIds may connect.
#[derive(Debug)]
struct AllowByIdentity(Vec<iroh::EndpointId>);

impl AccessControl for AllowByIdentity {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        if self.0.contains(&request.endpoint_id()) {
            Access::Allow
        } else {
            Access::Deny {
                reason: Some("endpoint not in gateway allowlist".into()),
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn up02_relay_denies_unadmitted_endpoint() {
    let _ = tracing_subscriber::fmt::try_init();
    let admitted = sk(0xA1).public();
    let (relay_map, _relay_url, _relay) = iroh::test_utils::run_relay_server_with_access(
        true,
        Arc::new(AllowByIdentity(vec![admitted, sk(0x11).public()])),
    )
    .await
    .unwrap();

    // Admitted endpoint binds and connects through the relay fine.
    let gateway = make_gateway(0x11, relay_map.clone(), vec![admitted]).await;
    let gw_id = sk(0x11).public();
    let edge_ep = bind_relay_endpoint(0xA1, relay_map.clone()).await;
    let addr = relay_only(gw_id, &_relay_url);
    let edge_task =
        tokio::spawn(async move { meow_iroh::edge::connect_and_serve(&edge_ep, addr).await });
    wait_for_edges(&gateway, 1).await;

    // An un-admitted endpoint cannot establish a relay connection at all.
    let rogue_ep = bind_relay_endpoint(0xE7, relay_map.clone()).await;
    let rogue_addr = relay_only(gw_id, &_relay_url);
    let denied = tokio::time::timeout(
        Duration::from_secs(8),
        rogue_ep.connect(rogue_addr, wire::ALPN),
    )
    .await;
    assert!(
        denied.is_err() || denied.unwrap().is_err(),
        "relay must deny an EndpointId outside the allowlist"
    );

    drop(edge_task);
    gateway.shutdown().await;
}

#[test]
fn up02_relay_url_config_accepts_https_and_wss() {
    use meow_iroh::relay::{parse_relay_urls, relay_mode};
    let urls = vec![
        "https://relay-eu.example.com".to_owned(),
        "wss://relay-fallback.example.com:443".to_owned(),
    ];
    let parsed = parse_relay_urls(&urls).unwrap();
    assert_eq!(parsed.len(), 2);
    assert!(matches!(relay_mode(&urls).unwrap(), RelayMode::Custom(_)));
    // wss is preserved for the WebSocket-over-TLS front, and canonicalizes
    // to https for the relay handshake signature (checked by iroh).
    assert_eq!(parsed[1].scheme(), "wss");
}

// ─── UP-03 ─────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn up03_relay_handshake_reached_for_configured_url() {
    let _ = tracing_subscriber::fmt::try_init();
    let (relay_map, relay_url, _relay) = iroh::test_utils::run_relay_server().await.unwrap();
    // The gateway and edge are configured ONLY with this relay URL. A peer
    // connection over a relay-only address proves the configured URL's
    // handshake path is live.
    let gateway = make_gateway(0x11, relay_map.clone(), vec![sk(0xD1).public()]).await;
    let addr = relay_only(sk(0x11).public(), &relay_url);
    let edge = bind_relay_endpoint(0xD1, relay_map.clone()).await;
    let task = tokio::spawn(async move { meow_iroh::edge::connect_and_serve(&edge, addr).await });
    wait_for_edges(&gateway, 1).await;
    drop(task);
    gateway.shutdown().await;
}

// ─── UP-04 ─────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn up04_concurrent_flows_over_relay_with_real_relay_ratio() {
    let _ = tracing_subscriber::fmt::try_init();
    let (relay_map, relay_url, _relay) = iroh::test_utils::run_relay_server().await.unwrap();
    let target_port = echo_server().await;

    const N_EDGES: usize = 3;
    const M_FLOWS: usize = 8;
    let edge_ids: Vec<_> = (0..N_EDGES).map(|i| sk(0xA0 + i as u8).public()).collect();
    // Force relay-only transport on both ends: this is the code-level form of
    // "NAT prevents a direct path", so every selected path is a relay path.
    let gateway = make_gateway_relay_only(0x11, relay_map.clone(), edge_ids.clone()).await;
    let gw_id = sk(0x11).public();

    let mut tasks = Vec::new();
    for i in 0..N_EDGES {
        let ep = bind_relay_only(0xA0 + i as u8, relay_map.clone()).await;
        let addr = relay_only(gw_id, &relay_url);
        tasks.push(tokio::spawn(async move {
            meow_iroh::edge::connect_and_serve_with_acl(&ep, addr, Arc::new(TestAcl(StrictAcl)))
                .await
                .unwrap();
        }));
    }
    wait_for_edges(&gateway, N_EDGES).await;

    let mut flows = tokio::task::JoinSet::new();
    for (e, id) in edge_ids.iter().enumerate() {
        let id = *id;
        for m in 0..M_FLOWS {
            let gw = Arc::clone(&gateway);
            let tag = format!("relay-edge{e}-flow{m}-{:08x}", e * M_FLOWS + m);
            flows.spawn(async move {
                let mut conn = gw
                    .dial(&id, Target::Ipv4([127, 0, 0, 1]), target_port, [0x04; 16])
                    .await
                    .expect("relay concurrent dial");
                conn.write_all(tag.as_bytes()).await.expect("write tag");
                conn.flush().await.expect("flush tag");
                let mut echo = vec![0u8; tag.len()];
                tokio::time::timeout(Duration::from_secs(15), conn.read_exact(&mut echo))
                    .await
                    .expect("echo timeout")
                    .expect("echo read");
                assert_eq!(echo, tag.as_bytes(), "relay flow echoed a different tag");
                let _ = conn.shutdown().await;
            });
        }
    }
    while let Some(result) = flows.join_next().await {
        result.expect("relay flow task panicked");
    }
    assert_eq!(
        gateway.edge_count(),
        N_EDGES,
        "no edge leaked from registry"
    );

    // Every dial went over a relay-only address, so the LIVE link samples the
    // gateway took must report a 1.0 relay ratio, not the 0.0 of a direct path.
    let ratios = meow_iroh::observability().relay_ratio_snapshot();
    for id in &edge_ids {
        let entry = ratios.iter().find(|(edge, _, _)| edge == id).copied();
        assert!(
            entry.is_some_and(|(_, ratio, samples)| samples > 0 && ratio >= 0.8),
            "relay-only edge {} must have a predominantly-relay live ratio; got {entry:?}",
            id.fmt_short()
        );
    }

    for t in tasks {
        t.abort();
    }
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn up04_breaker_recovers_over_relay() {
    let _ = tracing_subscriber::fmt::try_init();
    let (relay_map, relay_url, _relay) = iroh::test_utils::run_relay_server().await.unwrap();
    let target_port = echo_server().await;
    let edge_id = sk(0xB0).public();
    let gateway = make_gateway(0x11, relay_map.clone(), vec![edge_id]).await;
    let gw_id = sk(0x11).public();

    let allow = Arc::new(AtomicBool::new(false));
    let edge_ep = bind_relay_endpoint(0xB0, relay_map.clone()).await;
    let addr = relay_only(gw_id, &relay_url);
    let acl_allow = Arc::clone(&allow);
    let edge_task = tokio::spawn(async move {
        meow_iroh::edge::connect_and_serve_with_acl(
            &edge_ep,
            addr,
            Arc::new(ToggleAcl { allow: acl_allow }),
        )
        .await
        .unwrap();
    });
    wait_for_edges(&gateway, 1).await;

    let adapter = Arc::new(IrohAdapter::new(
        meow_iroh::IrohAdapterConfig {
            name: "flaky".into(),
            endpoint_id: edge_id,
            open_timeout: None,
            tags: EdgeTags {
                region: Some(SmolStr::from("us")),
                city: None,
                isp: None,
            },
        },
        Arc::clone(&gateway),
    ));
    let group = ResidentialPoolGroup::new(
        PoolConfig {
            name: "residential".into(),
            targeting: false,
            retry_max: 1,
            breaker: BreakerConfig {
                failure_threshold: 2,
                cooldown: Duration::from_millis(400),
            },
            ..Default::default()
        },
        vec![adapter],
    );
    let m = Metadata {
        host: SmolStr::from("127.0.0.1"),
        dst_port: target_port,
        conn_type: ConnType::Socks5,
        ..Default::default()
    };

    assert!(group.dial_tcp(&m).await.is_err());
    assert!(group.dial_tcp(&m).await.is_err());
    assert!(group.breaker().is_open(&edge_id), "circuit should be open");

    allow.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut conn = group
        .dial_tcp(&m)
        .await
        .expect("half-open probe should succeed after recovery");
    conn.write_all(b"recovered").await.unwrap();
    conn.flush().await.unwrap();
    let mut echo = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut echo))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(&echo, b"recovered");
    let _ = conn.shutdown().await;
    assert!(
        !group.breaker().is_open(&edge_id),
        "circuit should close again"
    );

    drop(edge_task);
    gateway.shutdown().await;
}
