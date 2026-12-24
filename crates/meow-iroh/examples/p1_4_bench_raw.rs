//! Faithful P1-4 transport benchmark: ONE edge endpoint and ONE gateway
//! endpoint, with 1 vs N QUIC connections between them (all connections come
//! from the same edge endpoint, matching the planned multi-connection design).
//!
//! This bypasses the single-connection edge registry on purpose so the only
//! variable is the QUIC connection count. Each stream uses the same wire
//! OPEN/REPLY handshake and a loopback TCP echo target, with concurrent
//! bidirectional 32 KiB copy loops on the edge side.
//!
//!   cargo run --release -p meow-iroh --example p1_4_bench_raw -- \
//!       --connections 1 --streams 200 --stream-bytes 524288

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::endpoint::presets::Minimal;
use iroh::endpoint::{Connection, QuicTransportConfig};
use iroh::{Endpoint, RelayMode, SecretKey};
use meow_iroh::edge::{AclPolicy, StrictAcl};
use meow_iroh::transport::{edge_transport_config, transport_config, DEFAULT_MAX_BIDI_STREAMS};
use meow_iroh::wire::{self, OpenReply, OpenRequest, Target};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Barrier;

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

async fn bind_endpoint(secret: SecretKey, transport: QuicTransportConfig) -> Endpoint {
    Endpoint::builder(Minimal)
        .secret_key(secret)
        .transport_config(transport)
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await
        .unwrap()
}

async fn copy_buf<R, W>(reader: &mut R, writer: &mut W) -> io::Result<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut buf = [0u8; 32 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return Ok(total);
        }
        writer.write_all(&buf[..n]).await?;
        total += n as u64;
    }
}

async fn serve_raw_connection(conn: Connection, policy: Arc<dyn AclPolicy>) {
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let policy = Arc::clone(&policy);
        tokio::spawn(async move {
            let Ok(open) = wire::read_open(&mut recv).await else {
                return;
            };
            let allowed = policy.allow_target(&open.target, open.port);
            let addr = if allowed {
                match &open.target {
                    Target::Ipv4(b) => Some(SocketAddr::from((*b, open.port))),
                    _ => None,
                }
            } else {
                None
            };
            let Some(addr) = addr else {
                let _ = wire::write_reply(
                    &mut send,
                    &OpenReply::refused(wire::REPLY_ACL_DENIED, "blocked"),
                )
                .await;
                return;
            };
            let upstream = match TcpStream::connect(addr).await {
                Ok(s) => s,
                Err(e) => {
                    let _ = wire::write_reply(
                        &mut send,
                        &OpenReply::refused(wire::REPLY_DIAL_FAILED, e.to_string()),
                    )
                    .await;
                    return;
                }
            };
            let _ = upstream.set_nodelay(true);
            if wire::write_reply(&mut send, &OpenReply::ok())
                .await
                .is_err()
            {
                return;
            }
            let (mut up_read, mut up_write) = tokio::io::split(upstream);
            let c2s = async {
                let res = copy_buf(&mut recv, &mut up_write).await;
                let _ = up_write.shutdown().await;
                res
            };
            let s2c = async {
                let res = copy_buf(&mut up_read, &mut send).await;
                let _ = send.finish();
                res
            };
            let _ = tokio::join!(c2s, s2c);
        });
    }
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

#[tokio::main]
async fn main() {
    let config = parse_args();
    let target_port = echo_server().await;

    let gateway_ep = bind_endpoint(
        SecretKey::from_bytes(&[0x51; 32]),
        transport_config(DEFAULT_MAX_BIDI_STREAMS),
    )
    .await;
    let gateway_addr = gateway_ep.addr();
    let edge_ep = bind_endpoint(
        SecretKey::from_bytes(&[0x61; 32]),
        edge_transport_config(DEFAULT_MAX_BIDI_STREAMS),
    )
    .await;

    // Edge side: create N connections from the SAME edge endpoint to the same
    // gateway endpoint, each served by its own accept loop.
    let edge_server_ep = edge_ep.clone();
    let edge_connect_addr = gateway_addr.clone();
    let policy: Arc<dyn AclPolicy> = Arc::new(TestAcl(StrictAcl));
    let edge_task = tokio::spawn(async move {
        for _ in 0..config.connections {
            let conn = edge_server_ep
                .connect(edge_connect_addr.clone(), wire::ALPN)
                .await
                .expect("edge connect");
            let policy = Arc::clone(&policy);
            tokio::spawn(serve_raw_connection(conn, policy));
        }
    });

    // Gateway side: accept the N incoming connections from that edge endpoint.
    let mut conns = Vec::with_capacity(config.connections);
    for _ in 0..config.connections {
        let incoming = tokio::time::timeout(Duration::from_secs(20), gateway_ep.accept())
            .await
            .expect("gateway accept timed out")
            .expect("gateway endpoint closed");
        conns.push(incoming.await.expect("incoming connection failed"));
    }
    edge_task.await.expect("edge connect task failed");

    let payload = Arc::new(
        (0..config.stream_bytes)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<u8>>(),
    );
    let conns = Arc::new(conns);
    let barrier = Arc::new(Barrier::new(config.streams + 1));
    let mut tasks = Vec::with_capacity(config.streams);

    for stream_idx in 0..config.streams {
        let conns = Arc::clone(&conns);
        let payload = Arc::clone(&payload);
        let barrier = Arc::clone(&barrier);
        let conn = conns[stream_idx % conns.len()].clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            let (mut send, mut recv) = conn.open_bi().await.map_err(|e| format!("open_bi: {e}"))?;
            let open = OpenRequest {
                target: Target::Ipv4([127, 0, 0, 1]),
                port: target_port,
                trace_id: [stream_idx as u8; 16],
                flags: 0,
            };
            wire::write_open(&mut send, &open)
                .await
                .map_err(|e| format!("write open: {e}"))?;
            let reply = wire::read_reply(&mut recv)
                .await
                .map_err(|e| format!("read reply: {e}"))?;
            wire::ensure_ok(&reply).map_err(|e| format!("reply: {e}"))?;

            let mut received = vec![0u8; payload.len()];
            let write = async {
                AsyncWriteExt::write_all(&mut send, &payload).await?;
                AsyncWriteExt::flush(&mut send).await?;
                AsyncWriteExt::shutdown(&mut send).await
            };
            let read = async {
                AsyncReadExt::read_exact(&mut recv, &mut received).await?;
                Ok::<(), io::Error>(())
            };
            let (w, r) = tokio::join!(write, read);
            w.map_err(|e| format!("write: {e}"))?;
            r.map_err(|e| format!("read: {e}"))?;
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
    let payload_bytes = (config.streams as u64) * (config.stream_bytes as u64);
    let bidir_bytes = payload_bytes * 2;
    let secs = elapsed.as_secs_f64();
    let one_way_mib = payload_bytes as f64 / (1024.0 * 1024.0);
    let bidir_mib = bidir_bytes as f64 / (1024.0 * 1024.0);
    println!(
        "bench_raw connections={} streams={} stream_bytes={} ok={} elapsed_s={:.3} one_way_MiB={:.1} bidir_MiB={:.1} one_way_MiBps={:.1} bidir_MiBps={:.1}",
        config.connections,
        config.streams,
        config.stream_bytes,
        ok,
        secs,
        one_way_mib,
        bidir_mib,
        one_way_mib / secs,
        bidir_mib / secs,
    );
    if let Some(err) = first_error {
        eprintln!("first error: {err}");
        std::process::exit(1);
    }
    if ok != config.streams {
        eprintln!("only {ok} of {} streams completed", config.streams);
        std::process::exit(1);
    }

    let _ = gateway_ep.close().await;
    let _ = edge_ep.close().await;
}
