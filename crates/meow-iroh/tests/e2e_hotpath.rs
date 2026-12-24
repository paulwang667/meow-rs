//! Offline end-to-end tests for the edge data-plane hot path (P1-3).
//!
//! Covers bulk two-way transfer through the tiered 4 KiB -> 32 KiB copy
//! buffers and the half-close teardown linger that releases a stream permit
//! when the surviving direction goes silent.

use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::endpoint::presets::Minimal;
use iroh::{Endpoint, EndpointId, RelayMode, SecretKey};
use meow_iroh::edge::{
    connect_and_serve_with_options, AclPolicy, EdgeTimeouts, StreamAdmission, StrictAcl,
};
use meow_iroh::gateway::IrohGateway;
use meow_iroh::transport::{edge_transport_config, transport_config};
use meow_iroh::wire::{self, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sk(byte: u8) -> SecretKey {
    SecretKey::from_bytes(&[byte; 32])
}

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

async fn bind_endpoint(secret: SecretKey, config: iroh::endpoint::QuicTransportConfig) -> Endpoint {
    Endpoint::builder(Minimal)
        .secret_key(secret)
        .transport_config(config)
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await
        .unwrap()
}

async fn wait_edge(gateway: &IrohGateway, id: &EndpointId) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !gateway.has_edge(id) {
        assert!(Instant::now() < deadline, "edge did not register");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_until(mut cond: impl FnMut() -> bool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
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
                let mut buf = vec![0u8; 64 * 1024];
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

/// Accept one connection, drain it until the peer half-closes, signal `saw_eof`
/// and then keep the socket open without writing anything.
async fn silent_after_eof_server() -> (u16, tokio::sync::oneshot::Receiver<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 64];
        loop {
            match sock.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        let _ = tx.send(());
        tokio::time::sleep(Duration::from_secs(10)).await;
        drop(sock);
    });
    (port, rx)
}

#[tokio::test(flavor = "multi_thread")]
async fn bulk_two_way_transfer_crosses_tiered_copy_buffers() {
    let _ = tracing_subscriber::fmt::try_init();
    let target_port = echo_server().await;

    let gateway_sk = sk(0x91);
    let edge_sk = sk(0x92);
    let edge_id = edge_sk.public();
    let gateway_ep = bind_endpoint(gateway_sk, transport_config(8)).await;
    let gateway_addr = gateway_ep.addr();
    let edge_ep = bind_endpoint(edge_sk, edge_transport_config(8)).await;

    let gateway = IrohGateway::new([0x91; 32], None, Duration::from_secs(10));
    gateway.install_endpoint(gateway_ep);

    let admission = Arc::new(StreamAdmission::new(8));
    let edge_admission = Arc::clone(&admission);
    let edge_task = tokio::spawn(async move {
        connect_and_serve_with_options(
            &edge_ep,
            gateway_addr,
            Arc::new(TestAcl(StrictAcl)),
            None,
            edge_admission,
            EdgeTimeouts::default(),
        )
        .await
        .unwrap();
        let _ = edge_ep.close().await;
    });
    wait_edge(&gateway, &edge_id).await;

    let mut conn = gateway
        .dial(
            &edge_id,
            Target::Ipv4([127, 0, 0, 1]),
            target_port,
            [0xB1; 16],
        )
        .await
        .expect("dial through edge");

    // 512 KiB each way: both copy directions cross the 128 KiB bulk-upgrade
    // threshold and exercise the 32 KiB scratch buffer.
    const TOTAL: usize = 512 * 1024;
    let payload: Vec<u8> = (0..TOTAL).map(|i| (i % 251) as u8).collect();
    conn.write_all(&payload).await.unwrap();
    conn.flush().await.unwrap();

    let mut echoed = vec![0u8; TOTAL];
    tokio::time::timeout(Duration::from_secs(20), conn.read_exact(&mut echoed))
        .await
        .expect("bulk echo timed out")
        .expect("bulk echo read failed");
    assert_eq!(echoed.len(), payload.len());
    assert!(echoed == payload, "bulk payload must round-trip intact");

    let _ = conn.shutdown().await;
    drop(conn);
    wait_until(|| admission.active() == 0, "bulk stream permit release").await;
    gateway.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(5), edge_task).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn half_close_teardown_linger_releases_stream_and_permit() {
    let _ = tracing_subscriber::fmt::try_init();
    let echo_port = echo_server().await;
    let (silent_port, saw_eof) = silent_after_eof_server().await;

    let gateway_sk = sk(0xA1);
    let edge_sk = sk(0xA2);
    let edge_id = edge_sk.public();
    let gateway_ep = bind_endpoint(gateway_sk, transport_config(4)).await;
    let gateway_addr = gateway_ep.addr();
    let edge_ep = bind_endpoint(edge_sk, edge_transport_config(1)).await;

    let gateway = IrohGateway::new([0xA1; 32], None, Duration::from_secs(10));
    gateway.install_endpoint(gateway_ep);

    let admission = Arc::new(StreamAdmission::new(1));
    let edge_admission = Arc::clone(&admission);
    let timeouts = EdgeTimeouts {
        teardown: Duration::from_millis(200),
        ..EdgeTimeouts::default()
    };
    let edge_task = tokio::spawn(async move {
        connect_and_serve_with_options(
            &edge_ep,
            gateway_addr,
            Arc::new(TestAcl(StrictAcl)),
            None,
            edge_admission,
            timeouts,
        )
        .await
        .unwrap();
        let _ = edge_ep.close().await;
    });
    wait_edge(&gateway, &edge_id).await;

    let mut conn = gateway
        .dial(
            &edge_id,
            Target::Ipv4([127, 0, 0, 1]),
            silent_port,
            [0xC1; 16],
        )
        .await
        .expect("dial to silent target");
    conn.write_all(b"half-close").await.unwrap();
    conn.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), saw_eof)
        .await
        .expect("target did not observe EOF")
        .expect("target dropped before EOF");
    wait_until(|| admission.active() == 1, "stream admitted").await;

    // The target stays silent with its write half open; the edge must reap
    // the surviving direction after the teardown linger.
    let mut buf = [0u8; 8];
    let read = tokio::time::timeout(Duration::from_secs(3), conn.read(&mut buf))
        .await
        .expect("teardown linger did not close the gateway stream");
    match read {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("unexpected {n} bytes from silent target"),
    }
    wait_until(|| admission.active() == 0, "linger permit release").await;

    // The released slot admits a normal stream on the same edge.
    let mut conn = gateway
        .dial(
            &edge_id,
            Target::Ipv4([127, 0, 0, 1]),
            echo_port,
            [0xC2; 16],
        )
        .await
        .expect("dial after linger release");
    conn.write_all(b"still-alive").await.unwrap();
    conn.flush().await.unwrap();
    let mut echoed = [0u8; 11];
    tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut echoed))
        .await
        .expect("echo after linger timed out")
        .expect("echo after linger failed");
    assert_eq!(&echoed, b"still-alive");

    let _ = conn.shutdown().await;
    drop(conn);
    wait_until(|| admission.active() == 0, "final permit release").await;
    gateway.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(5), edge_task).await;
}
