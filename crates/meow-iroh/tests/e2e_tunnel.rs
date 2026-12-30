//! Offline end-to-end test for the residential edge tunnel.
//!
//! Proves the core invariant of `residential-edge-pool.md`: the gateway never
//! dials the destination. It opens an iroh stream to the edge; the edge opens
//! the real TCP connection from its own host. The test target is a loopback
//! echo server bound in THIS process — it is reachable because the "edge" and
//! the target share a host, exactly modeling a residential PC dialing a site
//! from its own network. Data flowing back proves the whole chain:
//!
//!   gateway.dial() → iroh stream → edge.accept_bi → OPEN → ACL → TcpStream
//!   → echo server → reply → raw bytes back to the gateway conn.
//!
//! No public relay or internet is needed: both endpoints disable relay and
//! connect directly over loopback UDP using each other's `EndpointAddr`.

use std::time::Duration;

use iroh::endpoint::presets::Minimal;
use iroh::{Endpoint, RelayMode, SecretKey};
use meow_common::ProxyConn;
use meow_iroh::edge::{AclPolicy, StrictAcl};
use meow_iroh::gateway::IrohGateway;
use meow_iroh::wire::{self, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sk(byte: u8) -> SecretKey {
    SecretKey::from_bytes(&[byte; 32])
}

/// Test-only policy: the real StrictAcl for everything, but also permit the
/// loopback echo target that lives in this test process. This keeps the test
/// offline while still exercising the entire tunnel path.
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

#[tokio::test(flavor = "multi_thread")]
async fn curl_equivalent_flow_exits_via_edge() {
    let _ = tracing_subscriber::fmt::try_init();

    // Target reachable from the "edge" host (loopback in this process).
    let target_port = echo_server().await;

    let gateway_sk = sk(0x11);
    let edge_sk = sk(0x22);
    let edge_id = edge_sk.public();

    // Both endpoints disable relay: on one host they connect directly over
    // loopback UDP, so no internet or relay server is needed.
    let gateway_ep = Endpoint::builder(Minimal)
        .secret_key(gateway_sk)
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let gateway_addr = gateway_ep.addr();

    let edge_ep = Endpoint::builder(Minimal)
        .secret_key(edge_sk)
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await
        .unwrap();

    // Gateway runtime with the injected endpoint.
    let gateway = IrohGateway::new([0x11; 32], None, Duration::from_secs(10));
    gateway.install_endpoint(gateway_ep);

    // Edge connects to the gateway and serves data streams in the background.
    let edge_task = tokio::spawn(async move {
        meow_iroh::edge::connect_and_serve_with_acl(
            &edge_ep,
            gateway_addr,
            std::sync::Arc::new(TestAcl(StrictAcl)),
        )
        .await
        .unwrap();
        let _ = edge_ep.close().await;
    });

    // Wait for the edge to register with the gateway.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while !gateway.has_edge(&edge_id) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "edge did not register"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(gateway.edge_count(), 1);

    // Dial a logical flow through the edge to the loopback echo server. The
    // gateway itself never connects to 127.0.0.1:target_port — only the edge
    // does, via its own TcpStream::connect in handle_open.
    let mut conn = gateway
        .dial(
            &edge_id,
            Target::Ipv4([127, 0, 0, 1]),
            target_port,
            [0xAB; 16],
        )
        .await
        .expect("gateway.dial through edge");

    let payload = b"residential-exit-proven";
    conn.write_all(payload).await.unwrap();
    conn.flush().await.unwrap();

    let mut echo = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut echo))
        .await
        .expect("read did not time out")
        .expect("read echoed bytes");
    assert_eq!(
        &echo, payload,
        "echoed bytes must round-trip through the edge"
    );

    assert_eq!(
        conn.remote_destination(),
        format!("127.0.0.1:{target_port}")
    );

    // Half-close: finishing the send side must not break the read side.
    conn.shutdown().await.unwrap();
    drop(conn);
    // Closing the gateway endpoint drops edge connections, which ends the
    // edge serve loop and lets it close its own endpoint gracefully.
    gateway.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(5), edge_task).await;
}

#[tokio::test]
async fn gateway_rejects_edge_not_connected() {
    let gateway = IrohGateway::new([0x33; 32], None, Duration::from_secs(1));
    let other: iroh::EndpointId = sk(0x44).public();
    let result = gateway
        .dial(&other, Target::Domain("example.com".into()), 443, [0; 16])
        .await;
    match result {
        Ok(_) => panic!("dial to an unconnected edge must fail"),
        Err(err) => assert!(err.to_string().contains("not connected")),
    }
    gateway.shutdown().await;
}
