//! Phase 1 end-to-end test for the residential edge POOL.
//!
//! Proves the Phase 1 exit criteria from `residential-edge-pool.md`:
//!   - N edges dial IN and register with the gateway concurrently;
//!   - each edge reports its own observed egress IP (HELLO control stream),
//!     recorded in the gateway's exit registry — url-test can then rank edges;
//!   - traffic dialed through a specific edge exits via that edge;
//!   - a disconnected edge is removed from the registry (as a dead edge must
//!     be, so url-test stops selecting it);
//!   - an unregistered edge is refused at admission (allow-list mode).
//!
//! Fully offline: relay-disabled endpoints connect over loopback UDP, a local
//! echo server stands in for the target, and egress IPs are injected via a
//! static probe instead of hitting the network.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::presets::Minimal;
use iroh::{Endpoint, EndpointId, RelayMode, SecretKey};
use meow_iroh::egress::StaticEgressProbe;
use meow_iroh::edge::{AclPolicy, StrictAcl};
use meow_iroh::gateway::IrohGateway;
use meow_iroh::wire::{self, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sk(byte: u8) -> SecretKey {
    SecretKey::from_bytes(&[byte; 32])
}

/// The real StrictAcl, plus a loopback exemption so the offline echo target is
/// reachable. This still exercises the full OPEN → ACL → dial → copy path.
struct TestAcl(StrictAcl);

impl AclPolicy for TestAcl {
    fn allow_target(&self, target: &Target, port: u16) -> bool {
        if let Target::Ipv4([127, 0, 0, 1]) = target {
            return true;
        }
        self.0.allow_target(target, port)
    }
    fn allow_ip(&self, ip: std::net::IpAddr, port: u16) -> bool {
        if ip.is_loopback() {
            return true;
        }
        self.0.allow_ip(ip, port)
    }
}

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

async fn bind_endpoint(byte: u8) -> Endpoint {
    Endpoint::builder(Minimal)
        .secret_key(sk(byte))
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await
        .unwrap()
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

/// Wait until an edge's HELLO has been processed and its egress IP recorded.
async fn wait_for_egress(gateway: &IrohGateway, id: &EndpointId) -> String {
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
async fn two_edges_register_report_egress_and_route() {
    let _ = tracing_subscriber::fmt::try_init();

    let target_port = echo_server().await;
    let gateway_ep = bind_endpoint(0x11).await;
    let gateway_addr = gateway_ep.addr();

    let id_a = sk(0xA1).public();
    let id_b = sk(0xB1).public();

    // Admission-list mode: only the two declared edges may connect.
    let mut allowed = HashMap::new();
    allowed.insert(id_a, Arc::from("edge-a"));
    allowed.insert(id_b, Arc::from("edge-b"));
    let gateway = IrohGateway::new([0x11; 32], Some(allowed), Duration::from_secs(10));
    assert!(gateway.admission_enabled());
    gateway.install_endpoint(gateway_ep);

    // Two edges with DIFFERENT reported egress IPs. Keep a handle to edge B's
    // endpoint so we can close it later to test lifecycle cleanup.
    let edge_a = bind_endpoint(0xA1).await;
    let edge_b = bind_endpoint(0xB1).await;
    let edge_b_handle = edge_b.clone();
    let addr_a = gateway_addr.clone();
    let addr_b = gateway_addr.clone();
    let task_a = tokio::spawn(async move {
        meow_iroh::edge::connect_and_serve_with_probe(
            &edge_a,
            addr_a,
            Arc::new(TestAcl(StrictAcl)),
            &StaticEgressProbe("198.51.100.10".into()),
        )
        .await
        .unwrap();
    });
    let task_b = tokio::spawn(async move {
        meow_iroh::edge::connect_and_serve_with_probe(
            &edge_b,
            addr_b,
            Arc::new(TestAcl(StrictAcl)),
            &StaticEgressProbe("203.0.113.20".into()),
        )
        .await
        .unwrap();
    });

    wait_for_edges(&gateway, 2).await;
    assert_eq!(wait_for_egress(&gateway, &id_a).await, "198.51.100.10");
    assert_eq!(wait_for_egress(&gateway, &id_b).await, "203.0.113.20");

    let snapshot = gateway.edge_snapshot();
    assert_eq!(snapshot.len(), 2);
    assert!(snapshot.iter().any(|e| e.egress_ip == "198.51.100.10"));
    assert!(snapshot.iter().any(|e| e.egress_ip == "203.0.113.20"));

    // Dial through EACH edge to the echo target — proves each registered edge
    // is independently usable (the basis for url-test selection).
    for (id, tag) in [(&id_a, "via-A"), (&id_b, "via-B")] {
        let mut conn = gateway
            .dial(id, Target::Ipv4([127, 0, 0, 1]), target_port, [0xCD; 16])
            .await
            .expect("dial through registered edge");
        let payload = format!("pool-{tag}");
        conn.write_all(payload.as_bytes()).await.unwrap();
        conn.flush().await.unwrap();
        let mut echo = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut echo))
            .await
            .expect("read timeout")
            .expect("read echo");
        assert_eq!(echo, payload.as_bytes());
        let _ = conn.shutdown().await;
    }

    // Lifecycle: close edge B's endpoint; the gateway's watcher must remove it
    // so a dead edge stops being selected by url-test.
    edge_b_handle.close().await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while gateway.has_edge(&id_b) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "disconnected edge B was not removed from the registry"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(gateway.edge_count(), 1, "only edge A should remain");
    assert!(gateway.has_edge(&id_a));

    task_a.abort();
    task_b.abort();
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unregistered_edge_is_refused() {
    let _ = tracing_subscriber::fmt::try_init();

    let gateway_ep = bind_endpoint(0x11).await;
    let gateway_addr = gateway_ep.addr();

    // Allow-list has only edge A; edge B is unknown.
    let allowed_id = sk(0xA1).public();
    let mut allowed = HashMap::new();
    allowed.insert(allowed_id, Arc::from("edge-a"));
    let gateway = IrohGateway::new([0x11; 32], Some(allowed), Duration::from_secs(10));
    gateway.install_endpoint(gateway_ep);

    let rogue = bind_endpoint(0xB1).await;
    let rogue_addr_handle = rogue.clone();
    let rogue_task = tokio::spawn(async move {
        // A rogue edge still connects at the QUIC level; admission rejects it
        // after connect. serve_connection then sees an immediate close.
        let _ = meow_iroh::edge::connect_and_serve(&rogue, gateway_addr).await;
    });

    // Give the rogue a moment to be rejected.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        gateway.edge_count(),
        0,
        "unregistered edge must not appear in the registry"
    );

    rogue_addr_handle.close().await;
    rogue_task.abort();
    gateway.shutdown().await;
}
