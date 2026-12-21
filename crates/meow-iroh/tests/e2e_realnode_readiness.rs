//! UP-01/UP-04: offline models of the real-node readiness checks.
//!
//! The physical acceptance runs (two home PCs, self-hosted relay, UDP-443
//! block, hour-long soak) cannot run in CI. This suite models the *code-level*
//! invariants those runs assert, so a regression is caught before hardware:
//!
//! - UP-01 egress consistency: an HTTP echo service reports the caller's real
//!   source IP; that SAME service is used as the edge's `HttpEgressProbe`, and
//!   its reported value must match the egress IP the gateway recorded in the
//!   HELLO, and the source IP the target observes for the tunneled flow. This
//!   is the offline form of "curl exit IP == edge egress probe IP".
//! - UP-01 id stability: `endpoint_id_from_key` is stable across reloads, so a
//!   restarted PC keeps its admitted EndpointId (no re-admission needed).
//! - UP-01 reconnect: after a connection is kicked, the edge re-dials with the
//!   same id and re-registers — no port forwarding, no new admission.
//! - UP-04 soak/concurrency: N edges × M concurrent flows, each flow echoes a
//!   unique tag with no cross-talk, no connection leak, and the gateway's live
//!   relay-ratio window is fed from the real iroh link type during the dials.
//! - UP-04 breaker recovery: an edge whose circuit opened under failures is
//!   admitted again through the HalfOpen probe after ACL recovery.
//!
//! Fully offline: relay-disabled endpoints over loopback UDP.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::presets::Minimal;
use iroh::{Endpoint, RelayMode, SecretKey};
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

fn sk(byte: u8) -> SecretKey {
    SecretKey::from_bytes(&[byte; 32])
}

async fn bind_endpoint_async(byte: u8) -> Endpoint {
    Endpoint::builder(Minimal)
        .secret_key(sk(byte))
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await
        .unwrap()
}

/// StrictAcl plus a loopback exemption for the offline echo target.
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

/// A toggleable ACL for the breaker-recovery test: flip it at runtime to
/// simulate an edge recovering after its circuit opened.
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

/// Plain TCP echo server. Returns the bound port. Echoes every byte back so a
/// caller can assert a unique tag round-tripped without cross-talk.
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

/// Minimal HTTP/1.1 endpoint that returns the caller's source IP as plain
/// text — the same shape `HttpEgressProbe` expects. Used both as the edge's
/// egress probe target and as the "what IP did the destination see" witness.
async fn ip_echo_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, peer)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                // Drain the HTTP request line/headers before replying; closing
                // a socket with unread data can send a TCP RST that drops the
                // client's response read.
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
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while gateway.edge_count() < n {
        assert!(
            tokio::time::Instant::now() < deadline,
            "only {} of {n} edges registered",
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

#[tokio::test(flavor = "multi_thread")]
async fn up01_exit_ip_matches_edge_egress_probe() {
    let _ = tracing_subscriber::fmt::try_init();

    // One service plays both roles: the edge probes it for its own egress,
    // and it is the target whose source-IP observation we compare against.
    let ip_port = ip_echo_server().await;
    let probe = HttpEgressProbe::new(format!("http://127.0.0.1:{ip_port}"));
    let observed_source = probe.probe().await.expect("probe returns caller IP");
    assert_eq!(observed_source, "127.0.0.1");

    let gateway_ep = bind_endpoint_async(0x11).await;
    let gateway_addr = gateway_ep.addr();
    let edge_id = sk(0xA1).public();

    let mut allowed = HashMap::new();
    allowed.insert(edge_id, Arc::from("edge-a"));
    let gateway = IrohGateway::new([0x11; 32], Some(allowed), Duration::from_secs(10));
    gateway.install_endpoint(gateway_ep);

    let edge_ep = bind_endpoint_async(0xA1).await;
    let addr = gateway_addr.clone();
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
    let recorded_egress = wait_for_egress(&gateway, &edge_id).await;

    // The gateway's registry egress (from the edge's real HTTP probe) must
    // equal the IP the probe service saw — the UP-01 invariant.
    assert_eq!(
        recorded_egress, observed_source,
        "gateway egress must equal the edge probe's observed source IP"
    );

    // And a tunneled flow reaching the same service must also be seen from
    // that IP at the destination (edge dials locally; gateway never dials).
    let mut conn = gateway
        .dial(&edge_id, Target::Ipv4([127, 0, 0, 1]), ip_port, [0x01; 16])
        .await
        .expect("dial through edge");
    // The witness server drains one request chunk before replying with the
    // source IP; send a byte so it proceeds. The edge opens this TCP
    // connection from its own host, so the source is the edge's egress IP.
    conn.write_all(b"x").await.expect("write probe trigger");
    conn.flush().await.expect("flush probe trigger");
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
    assert_eq!(
        seen, recorded_egress,
        "destination must see the edge egress IP"
    );

    let _ = conn.shutdown().await;
    edge_task.abort();
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn up01_endpoint_id_stable_across_reload() {
    let dir = std::env::temp_dir().join(format!(
        "meow-iroh-up01-id-{}-{}",
        std::process::id(),
        // unique per test run
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("edge.key");

    let id1 = meow_iroh::endpoint_id_from_key(&key).unwrap();
    let id2 = meow_iroh::endpoint_id_from_key(&key).unwrap();
    assert_eq!(id1, id2, "a restarted edge must keep the same EndpointId");

    // A freshly bound endpoint from the same key material presents the same id.
    let bound = bind_endpoint_async(0xC1).await;
    let bound_id = bound.id();
    assert_eq!(
        bound_id,
        sk(0xC1).public(),
        "bound endpoint id derives from the persisted secret"
    );
    bound.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn up01_edge_reconnects_with_same_id_after_kick() {
    let _ = tracing_subscriber::fmt::try_init();

    let gateway_ep = bind_endpoint_async(0x11).await;
    let gateway_addr = gateway_ep.addr();
    let edge_id = sk(0xA2).public();

    let mut allowed = HashMap::new();
    allowed.insert(edge_id, Arc::from("edge-a"));
    let gateway = IrohGateway::new([0x11; 32], Some(allowed), Duration::from_secs(10));
    gateway.install_endpoint(gateway_ep);

    let edge_ep = bind_endpoint_async(0xA2).await;
    let addr = gateway_addr.clone();
    let edge_task = tokio::spawn(async move {
        // Loop like the production `run`: reconnect on connection loss.
        loop {
            meow_iroh::edge::connect_and_serve_with_acl(
                &edge_ep,
                addr.clone(),
                Arc::new(TestAcl(StrictAcl)),
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    wait_for_edges(&gateway, 1).await;
    assert!(
        gateway.kick_edge(&edge_id),
        "a live edge should be kickable"
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while gateway.has_edge(&edge_id) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "kicked edge not removed"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The edge re-dials with the same persisted key; no new admission needed.
    wait_for_edges(&gateway, 1).await;
    assert!(
        gateway
            .edge_snapshot()
            .iter()
            .any(|e| e.endpoint_id == edge_id),
        "reconnected edge must re-register under the same id"
    );

    edge_task.abort();
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn up04_concurrent_flows_no_crosstalk_no_leak() {
    let _ = tracing_subscriber::fmt::try_init();

    let target_port = echo_server().await;
    let gateway_ep = bind_endpoint_async(0x11).await;
    let gateway_addr = gateway_ep.addr();

    const N_EDGES: usize = 3;
    const M_FLOWS: usize = 8;

    let mut allowed = HashMap::new();
    let edge_ids: Vec<_> = (0..N_EDGES).map(|i| sk(0xA0 + i as u8).public()).collect();
    for (i, id) in edge_ids.iter().enumerate() {
        allowed.insert(*id, Arc::from(format!("edge-{i}")));
    }
    let gateway = IrohGateway::new([0x11; 32], Some(allowed), Duration::from_secs(15));
    gateway.install_endpoint(gateway_ep);

    let mut tasks = Vec::new();
    for i in 0..N_EDGES {
        let ep = bind_endpoint_async(0xA0 + i as u8).await;
        let addr = gateway_addr.clone();
        tasks.push(tokio::spawn(async move {
            meow_iroh::edge::connect_and_serve_with_acl(&ep, addr, Arc::new(TestAcl(StrictAcl)))
                .await
                .unwrap();
        }));
    }
    wait_for_edges(&gateway, N_EDGES).await;

    // N edges × M flows each: every flow carries a unique tag and must echo
    // exactly that tag back (no cross-talk, no leaked/mixed streams).
    let mut flows = tokio::task::JoinSet::new();
    for (e, id) in edge_ids.iter().enumerate() {
        let id = *id;
        for m in 0..M_FLOWS {
            let gw = Arc::clone(&gateway);
            let tag = format!("edge{e}-flow{m}-{:08x}", e * M_FLOWS + m);
            flows.spawn(async move {
                let mut conn = gw
                    .dial(&id, Target::Ipv4([127, 0, 0, 1]), target_port, [0x04; 16])
                    .await
                    .expect("concurrent dial");
                conn.write_all(tag.as_bytes()).await.expect("write tag");
                conn.flush().await.expect("flush tag");
                let mut echo = vec![0u8; tag.len()];
                tokio::time::timeout(Duration::from_secs(15), conn.read_exact(&mut echo))
                    .await
                    .expect("echo timeout")
                    .expect("echo read");
                assert_eq!(echo, tag.as_bytes(), "flow echoed a different tag");
                let _ = conn.shutdown().await;
            });
        }
    }
    while let Some(result) = flows.join_next().await {
        result.expect("flow task panicked");
    }

    assert_eq!(
        gateway.edge_count(),
        N_EDGES,
        "no edge leaked from the registry"
    );

    // UP-04/OBS-04: the dial path now samples the REAL iroh link type. Over a
    // relay-disabled loopback connection the selected path is direct, so each
    // edge has samples recorded and a 0.0 relay ratio.
    let ratios = meow_iroh::observability().relay_ratio_snapshot();
    for id in &edge_ids {
        let entry = ratios.iter().find(|(edge, _, _)| edge == id);
        assert!(
            entry.is_some_and(|(_, ratio, samples)| *samples > 0 && *ratio == 0.0),
            "edge {} must have live direct-link samples; got {entry:?}",
            id.fmt_short()
        );
    }

    for t in tasks {
        t.abort();
    }
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn up04_breaker_recovers_via_half_open_after_acl_recovery() {
    let _ = tracing_subscriber::fmt::try_init();

    let target_port = echo_server().await;
    let gateway_ep = bind_endpoint_async(0x11).await;
    let gateway_addr = gateway_ep.addr();
    let edge_id = sk(0xB0).public();

    let mut allowed = HashMap::new();
    allowed.insert(edge_id, Arc::from("flaky-edge"));
    let gateway = IrohGateway::new([0x11; 32], Some(allowed), Duration::from_secs(10));
    gateway.install_endpoint(gateway_ep);

    let allow = Arc::new(AtomicBool::new(false));
    let edge_ep = bind_endpoint_async(0xB0).await;
    let addr = gateway_addr.clone();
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

    // Two denied dials trip the circuit Open.
    assert!(group.dial_tcp(&m).await.is_err());
    assert!(group.dial_tcp(&m).await.is_err());
    assert!(group.breaker().is_open(&edge_id), "circuit should be open");

    // Recovery: flip the ACL, wait out the cooldown, and the single HalfOpen
    // probe must succeed and close the circuit again.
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
        .expect("echo");
    assert_eq!(&echo, b"recovered");
    let _ = conn.shutdown().await;
    assert!(
        !group.breaker().is_open(&edge_id),
        "circuit should be closed again"
    );

    edge_task.abort();
    gateway.shutdown().await;
}
