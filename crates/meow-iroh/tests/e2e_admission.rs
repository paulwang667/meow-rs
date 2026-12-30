//! Offline end-to-end tests for edge stream admission (P1-1).
//!
//! Covers: raising the QUIC stream cap above iroh's 100-stream default,
//! rejecting overflow streams with `REPLY_BUSY` while keeping admitted
//! streams alive, and releasing an admission permit when OPEN read times out.

use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::endpoint::presets::Minimal;
use iroh::{Endpoint, EndpointId, RelayMode, SecretKey};
use meow_iroh::edge::{
    connect_and_serve_with_options, AclPolicy, EdgeTimeouts, StreamAdmission, StrictAcl,
};
use meow_iroh::gateway::IrohGateway;
use meow_iroh::transport::{edge_transport_config, transport_config, DEFAULT_MAX_BIDI_STREAMS};
use meow_iroh::wire::{self, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sk(byte: u8) -> SecretKey {
    SecretKey::from_bytes(&[byte; 32])
}

/// Test-only policy: the real StrictAcl plus loopback for the local echo.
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

async fn dial_and_echo(
    gateway: &IrohGateway,
    edge_id: &EndpointId,
    port: u16,
    tag: &str,
    trace_byte: u8,
) -> meow_iroh::IrohStreamConn {
    let mut conn = gateway
        .dial(
            edge_id,
            Target::Ipv4([127, 0, 0, 1]),
            port,
            [trace_byte; 16],
        )
        .await
        .unwrap_or_else(|e| panic!("dial {tag}: {e}"));
    conn.write_all(tag.as_bytes()).await.unwrap();
    conn.flush().await.unwrap();
    let mut echo = vec![0u8; tag.len()];
    tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut echo))
        .await
        .unwrap_or_else(|_| panic!("echo {tag} timed out"))
        .unwrap_or_else(|e| panic!("echo {tag} read failed: {e}"));
    assert_eq!(echo, tag.as_bytes());
    conn
}

#[tokio::test(flavor = "multi_thread")]
async fn edge_admits_more_than_default_100_concurrent_streams() {
    let _ = tracing_subscriber::fmt::try_init();
    const STREAMS: usize = 130;
    let target_port = echo_server().await;

    let gateway_sk = sk(0x61);
    let edge_sk = sk(0x62);
    let edge_id = edge_sk.public();

    let gateway_ep = bind_endpoint(gateway_sk, transport_config(DEFAULT_MAX_BIDI_STREAMS)).await;
    let gateway_addr = gateway_ep.addr();
    let edge_ep = bind_endpoint(edge_sk, edge_transport_config(DEFAULT_MAX_BIDI_STREAMS)).await;

    let gateway = IrohGateway::new([0x61; 32], None, Duration::from_secs(10));
    gateway.install_endpoint(gateway_ep);

    let admission = Arc::new(StreamAdmission::new(DEFAULT_MAX_BIDI_STREAMS));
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

    let (tx, mut rx) =
        tokio::sync::mpsc::channel::<Result<meow_iroh::IrohStreamConn, String>>(STREAMS);
    for i in 0..STREAMS {
        let gateway = Arc::clone(&gateway);
        let tx = tx.clone();
        tokio::spawn(async move {
            let mut conn = match gateway
                .dial(
                    &edge_id,
                    Target::Ipv4([127, 0, 0, 1]),
                    target_port,
                    [i as u8; 16],
                )
                .await
            {
                Ok(c) => c,
                Err(e) => {
                    let _ = tx.send(Err(format!("stream {i}: {e}"))).await;
                    return;
                }
            };
            let payload = format!("admission-stream-{i}");
            let result = async {
                conn.write_all(payload.as_bytes()).await?;
                conn.flush().await?;
                let mut echo = vec![0u8; payload.len()];
                tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut echo))
                    .await
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "echo"))??;
                if echo != payload.as_bytes() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "echo mismatch",
                    ));
                }
                Ok::<(), std::io::Error>(())
            }
            .await;
            match result {
                Ok(()) => {
                    let _ = tx.send(Ok(conn)).await;
                }
                Err(e) => {
                    let _ = tx.send(Err(format!("stream {i}: {e}"))).await;
                }
            }
        });
    }
    drop(tx);

    let mut held = Vec::with_capacity(STREAMS);
    for idx in 0..STREAMS {
        let msg = tokio::time::timeout(Duration::from_secs(20), rx.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for stream {idx}"));
        match msg {
            Some(Ok(conn)) => held.push(conn),
            Some(Err(e)) => panic!("stream failed: {e}"),
            None => panic!("channel closed after {} streams", held.len()),
        }
    }
    assert_eq!(held.len(), STREAMS);
    assert_eq!(
        admission.active(),
        STREAMS,
        "all {STREAMS} streams must be simultaneously admitted"
    );
    assert_eq!(admission.busy_rejects(), 0);

    // Closing every gateway stream lets the edge handlers release permits.
    for mut conn in held {
        let _ = tokio::time::timeout(Duration::from_secs(2), conn.shutdown()).await;
    }
    wait_until(|| admission.active() == 0, "permits to drain").await;

    gateway.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(5), edge_task).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn edge_rejects_overflow_stream_with_busy_and_recovers() {
    let _ = tracing_subscriber::fmt::try_init();
    let target_port = echo_server().await;

    let gateway_sk = sk(0x71);
    let edge_sk = sk(0x72);
    let edge_id = edge_sk.public();

    // Production-style construction: admission cap 2 with the shared edge
    // transport headroom so the third stream reaches the gate and gets BUSY
    // instead of stalling in open_bi waiting for QUIC stream credit.
    let gateway_ep = bind_endpoint(gateway_sk, transport_config(DEFAULT_MAX_BIDI_STREAMS)).await;
    let gateway_addr = gateway_ep.addr();
    let edge_ep = bind_endpoint(edge_sk, edge_transport_config(2)).await;

    let gateway = IrohGateway::new([0x71; 32], None, Duration::from_secs(5));
    gateway.install_endpoint(gateway_ep);

    let admission = Arc::new(StreamAdmission::new(2));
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

    let mut first = dial_and_echo(&gateway, &edge_id, target_port, "first", 0x01).await;
    let mut second = dial_and_echo(&gateway, &edge_id, target_port, "second", 0x02).await;
    assert_eq!(admission.active(), 2);

    let err = gateway
        .dial(
            &edge_id,
            Target::Ipv4([127, 0, 0, 1]),
            target_port,
            [0x03; 16],
        )
        .await;
    match err {
        Ok(_) => panic!("third stream must be refused while admission is full"),
        Err(e) => {
            assert!(
                e.is_edge_busy(),
                "REPLY_BUSY must map to an EdgeBusy error, got: {e}"
            );
            let msg = e.to_string();
            assert!(
                msg.contains("code=4"),
                "expected REPLY_BUSY refusal, got: {msg}"
            );
        }
    }
    assert_eq!(admission.busy_rejects(), 1);
    assert_eq!(admission.active(), 2);

    // Releasing one admitted stream returns its permit; a new stream is admitted.
    first.shutdown().await.unwrap();
    drop(first);
    wait_until(|| admission.active() == 1, "first permit release").await;

    let fourth = dial_and_echo(&gateway, &edge_id, target_port, "fourth", 0x04).await;
    assert_eq!(admission.active(), 2);
    assert_eq!(admission.busy_rejects(), 1);

    second.shutdown().await.unwrap();
    drop(second);
    let mut fourth = fourth;
    fourth.shutdown().await.unwrap();
    drop(fourth);
    wait_until(|| admission.active() == 0, "all permits released").await;

    gateway.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(5), edge_task).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn open_read_timeout_releases_permit_and_stream_slot() {
    let _ = tracing_subscriber::fmt::try_init();
    let target_port = echo_server().await;

    let gateway_sk = sk(0x81);
    let edge_sk = sk(0x82);
    let gateway_ep = bind_endpoint(gateway_sk, transport_config(4)).await;
    let gateway_addr = gateway_ep.addr();
    let edge_ep = bind_endpoint(edge_sk, edge_transport_config(1)).await;

    let admission = Arc::new(StreamAdmission::new(1));
    let edge_admission = Arc::clone(&admission);
    let timeouts = EdgeTimeouts {
        open_read: Duration::from_millis(150),
        resolve: Duration::from_secs(1),
        connect: Duration::from_secs(2),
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

    let incoming = tokio::time::timeout(Duration::from_secs(5), gateway_ep.accept())
        .await
        .expect("gateway accept timed out")
        .expect("endpoint closed");
    let conn = incoming.await.expect("incoming connection failed");

    // Send only the first byte of OPEN and stall; the edge must time out and
    // reply BAD_REQUEST, then release the single admission permit.
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    AsyncWriteExt::write_all(&mut send, &[wire::WIRE_VERSION])
        .await
        .unwrap();
    send.flush().await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), wire::read_reply(&mut recv))
        .await
        .expect("no refusal after open read timeout")
        .expect("read reply");
    assert_eq!(reply.code, wire::REPLY_BAD_REQUEST);
    assert!(
        reply.msg.contains("timed out"),
        "unexpected reply: {reply:?}"
    );
    drop(send);
    drop(recv);
    wait_until(|| admission.active() == 0, "timeout permit release").await;

    // The freed slot admits a normal stream on the same connection.
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let open = wire::OpenRequest {
        target: Target::Ipv4([127, 0, 0, 1]),
        port: target_port,
        trace_id: [0x44; 16],
        flags: 0,
    };
    wire::write_open(&mut send, &open).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), wire::read_reply(&mut recv))
        .await
        .expect("read ok reply timed out")
        .expect("read ok reply");
    wire::ensure_ok(&reply).expect("stream should be admitted after timeout");
    wait_until(|| admission.active() == 1, "new stream admitted").await;

    send.write_all(b"after-timeout").await.unwrap();
    send.flush().await.unwrap();
    let mut echo = [0u8; 13];
    AsyncReadExt::read_exact(&mut recv, &mut echo)
        .await
        .unwrap();
    assert_eq!(&echo, b"after-timeout");

    let _ = send.finish();
    drop(send);
    drop(recv);
    conn.close(0u32.into(), b"done");
    wait_until(|| admission.active() == 0, "cleanup permit release").await;
    let _ = gateway_ep.close().await;
    let _ = tokio::time::timeout(Duration::from_secs(5), edge_task).await;
}

/// A confirmed pause must stop traffic even on streams opened before the pause.
#[tokio::test(flavor = "multi_thread")]
async fn confirmed_pause_stops_existing_stream() {
    use meow_iroh::{ControlCommand, EdgeControl};

    let port = echo_server().await;
    let dir = tempfile::tempdir().unwrap();
    let control = EdgeControl::new("test-edge", "test-owner", Some(dir.path().to_owned())).unwrap();
    let edge_control = Arc::clone(&control);
    let gateway_ep = bind_endpoint(sk(0x71), transport_config(8)).await;
    let gateway_addr = gateway_ep.addr();
    let gateway = IrohGateway::new([0x71; 32], None, Duration::from_secs(10));
    gateway.install_endpoint(gateway_ep.clone());
    let edge_ep = bind_endpoint(sk(0x72), edge_transport_config(8)).await;
    let edge_id = edge_ep.id();
    let admission = Arc::new(StreamAdmission::new(8));
    let edge_admission = Arc::clone(&admission);
    let runner = edge_ep.clone();
    let task = tokio::spawn(async move {
        connect_and_serve_with_options(
            &runner,
            gateway_addr,
            Arc::new(TestAcl(StrictAcl)),
            Some(edge_control),
            edge_admission,
            EdgeTimeouts::default(),
        )
        .await
    });
    wait_edge(&gateway, &edge_id).await;
    let mut live = dial_and_echo(&gateway, &edge_id, port, "before", 1).await;
    control.apply(ControlCommand::Pause);
    wait_until(
        || admission.active() == 0,
        "pause to release active streams",
    )
    .await;
    assert!(control.is_paused());
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        gateway.dial(&edge_id, Target::Ipv4([127, 0, 0, 1]), port, [2; 16]),
    )
    .await
    .expect("paused edge should refuse without waiting");
    assert!(result.is_err_and(|e| e.is_edge_busy()));
    control.apply(ControlCommand::Resume);
    let resumed = dial_and_echo(&gateway, &edge_id, port, "resumed", 3).await;
    let mut buf = [0; 5];
    assert!(
        tokio::time::timeout(Duration::from_secs(2), live.read_exact(&mut buf))
            .await
            .unwrap()
            .is_err()
    );
    control.apply(ControlCommand::Pause);
    control.apply(ControlCommand::Resume);
    wait_until(
        || admission.active() == 0,
        "rapid pause/resume to cancel old streams",
    )
    .await;
    drop(resumed);
    control.stop();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::join!(edge_ep.close(), gateway_ep.close());
}
