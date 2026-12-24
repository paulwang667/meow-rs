//! P1-4 decision benchmark: single QUIC connection vs two connections per
//! edge under 200 concurrent tunneled streams.
//!
//! Before a multi-connection edge registry exists, the two-connection case is
//! modelled as two edge endpoints (two distinct edge ids, one QUIC connection
//! each) connected to the same gateway, with the 200 streams split evenly
//! across them. The single-connection case puts all 200 streams on one edge
//! connection.
//!
//! Each stream dials a loopback TCP echo target through the full edge path
//! (`gateway.dial -> OPEN -> edge ACL -> TCP -> copy`), sends `stream_bytes`
//! while concurrently reading the echo, and verifies the returned payload.
//!
//! Run with:
//!   cargo run --release -p meow-iroh --example p1_4_bench -- \
//!       --connections 1 --streams 200 --stream-bytes 524288
//!
//! Use `/usr/bin/time -l` around the binary to collect process user/sys CPU
//! and peak RSS.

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
use tokio::sync::Barrier;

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

struct Config {
    connections: usize,
    streams: usize,
    stream_bytes: usize,
}

fn parse_args() -> Config {
    let mut config = Config {
        connections: 1,
        streams: 200,
        stream_bytes: 512 * 1024,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .unwrap_or_else(|| panic!("missing value for {arg}"))
        };
        match arg.as_str() {
            "--connections" => config.connections = value().parse().expect("connections"),
            "--streams" => config.streams = value().parse().expect("streams"),
            "--stream-bytes" => {
                config.stream_bytes = value().parse().expect("stream-bytes");
            }
            other => panic!("unknown argument: {other}"),
        }
    }
    assert!(
        (1..=4).contains(&config.connections),
        "connections must be 1..=4"
    );
    assert!(config.streams > 0 && config.stream_bytes > 0);
    config
}

async fn echo_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let _ = sock.set_nodelay(true);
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

async fn bind_endpoint(
    secret: SecretKey,
    transport: iroh::endpoint::QuicTransportConfig,
) -> Endpoint {
    Endpoint::builder(Minimal)
        .secret_key(secret)
        .transport_config(transport)
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await
        .unwrap()
}

async fn wait_edge(gateway: &IrohGateway, id: &EndpointId) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !gateway.has_edge(id) {
        assert!(Instant::now() < deadline, "edge {id} did not register");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

struct TransferOutcome {
    elapsed: Duration,
    ok: usize,
    first_error: Option<String>,
}

async fn run_transfer(
    gateway: Arc<IrohGateway>,
    edges: Vec<EndpointId>,
    target_port: u16,
    config: &Config,
) -> TransferOutcome {
    let payload = Arc::new(
        (0..config.stream_bytes)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<u8>>(),
    );
    let barrier = Arc::new(Barrier::new(config.streams + 1));
    let mut tasks = Vec::with_capacity(config.streams);

    for stream_idx in 0..config.streams {
        let gateway = Arc::clone(&gateway);
        let edges = edges.clone();
        let payload = Arc::clone(&payload);
        let barrier = Arc::clone(&barrier);
        let edge_idx = stream_idx % edges.len();
        let edge_id = edges[edge_idx];
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            let conn = gateway
                .dial(
                    &edge_id,
                    Target::Ipv4([127, 0, 0, 1]),
                    target_port,
                    [stream_idx as u8; 16],
                )
                .await
                .map_err(|e| format!("dial: {e}"))?;
            let mut received = vec![0u8; payload.len()];
            {
                let (mut rd, mut wr) = tokio::io::split(conn);
                let write = async {
                    wr.write_all(&payload).await?;
                    wr.flush().await?;
                    wr.shutdown().await
                };
                let read = async {
                    rd.read_exact(&mut received).await?;
                    Ok::<(), std::io::Error>(())
                };
                let (w, r) = tokio::join!(write, read);
                w.map_err(|e| format!("write: {e}"))?;
                r.map_err(|e| format!("read: {e}"))?;
            }
            if received != *payload {
                return Err("echoed payload mismatch".to_owned());
            }
            Ok::<(), String>(())
        }));
    }

    let start = Instant::now();
    barrier.wait().await;
    let mut ok = 0usize;
    let mut first_error = None;
    for task in tasks {
        match task.await {
            Ok(Ok(())) => ok += 1,
            Ok(Err(e)) => {
                if first_error.is_none() {
                    first_error = Some(e);
                }
            }
            Err(e) => {
                if first_error.is_none() {
                    first_error = Some(format!("join error: {e}"));
                }
            }
        }
    }
    let elapsed = start.elapsed();
    TransferOutcome {
        elapsed,
        ok,
        first_error,
    }
}

#[tokio::main]
async fn main() {
    let config = parse_args();
    let target_port = echo_server().await;

    let gateway = IrohGateway::new([0x41; 32], None, Duration::from_secs(10));
    let gateway_ep = bind_endpoint(
        SecretKey::from_bytes(&[0x41; 32]),
        transport_config(DEFAULT_MAX_BIDI_STREAMS),
    )
    .await;
    let gateway_addr = gateway_ep.addr();
    gateway.install_endpoint(gateway_ep);

    let mut edges = Vec::with_capacity(config.connections);
    let mut edge_tasks = Vec::with_capacity(config.connections);
    for i in 0..config.connections {
        let edge_sk = SecretKey::from_bytes(&[0x80 + i as u8; 32]);
        let edge_id = edge_sk.public();
        let edge_ep = bind_endpoint(edge_sk, edge_transport_config(DEFAULT_MAX_BIDI_STREAMS)).await;
        let admission = Arc::new(StreamAdmission::new(DEFAULT_MAX_BIDI_STREAMS));
        let gateway_addr = gateway_addr.clone();
        edge_tasks.push(tokio::spawn(async move {
            connect_and_serve_with_options(
                &edge_ep,
                gateway_addr,
                Arc::new(TestAcl(StrictAcl)),
                None,
                admission,
                EdgeTimeouts::default(),
            )
            .await
            .expect("edge serve failed");
            let _ = edge_ep.close().await;
        }));
        edges.push(edge_id);
    }
    for edge_id in &edges {
        wait_edge(&gateway, edge_id).await;
    }

    let outcome = run_transfer(Arc::clone(&gateway), edges.clone(), target_port, &config).await;

    let payload_bytes = (config.streams as u64) * (config.stream_bytes as u64);
    let bidir_bytes = payload_bytes * 2;
    let secs = outcome.elapsed.as_secs_f64();
    let one_way_mib = payload_bytes as f64 / (1024.0 * 1024.0);
    let bidir_mib = bidir_bytes as f64 / (1024.0 * 1024.0);
    println!(
        "bench connections={} streams={} stream_bytes={} ok={} elapsed_s={:.3} one_way_MiB={:.1} bidir_MiB={:.1} one_way_MiBps={:.1} bidir_MiBps={:.1}",
        config.connections,
        config.streams,
        config.stream_bytes,
        outcome.ok,
        secs,
        one_way_mib,
        bidir_mib,
        one_way_mib / secs,
        bidir_mib / secs,
    );
    if let Some(err) = outcome.first_error {
        eprintln!("first error: {err}");
        std::process::exit(1);
    }
    if outcome.ok != config.streams {
        eprintln!(
            "only {} of {} streams completed",
            outcome.ok, config.streams
        );
        std::process::exit(1);
    }

    gateway.shutdown().await;
    for edge_task in edge_tasks {
        let _ = tokio::time::timeout(Duration::from_secs(5), edge_task).await;
    }
}
