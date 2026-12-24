//! Offline end-to-end test for P1-2: busy-aware pool routing.
//!
//! Covers:
//!   - the gateway maps `REPLY_BUSY` to a distinct `MeowError::EdgeBusy`
//!     (never a generic dial failure) and counts the refusal;
//!   - a BUSY edge is healthy: it does not trip the circuit breaker, only a
//!     short soft busy cooldown;
//!   - `residential-pool` moves past a BUSY edge to the next candidate even
//!     when `retry_max == 1`;
//!   - active-stream counts are exposed on `EdgeInfo` / the adapter and return
//!     to zero when the tunnelled connections are dropped.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::endpoint::presets::Minimal;
use iroh::{Endpoint, EndpointId, RelayMode, SecretKey};
use meow_common::{ConnType, Metadata, ProxyAdapter};
use meow_iroh::adapter::IrohAdapter;
use meow_iroh::breaker::BreakerConfig;
use meow_iroh::edge::{connect_and_serve_with_options, AclPolicy, EdgeTimeouts, StreamAdmission};
use meow_iroh::gateway::IrohGateway;
use meow_iroh::pool::{PoolConfig, ResidentialPoolGroup};
use meow_iroh::transport::{edge_transport_config, transport_config, DEFAULT_MAX_BIDI_STREAMS};
use meow_iroh::wire::{self, Target};
use meow_iroh::EdgeTags;
use smol_str::SmolStr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sk(byte: u8) -> SecretKey {
    SecretKey::from_bytes(&[byte; 32])
}

struct AllowLoopback;

impl AclPolicy for AllowLoopback {
    fn allow_target(&self, target: &Target, _port: u16) -> bool {
        matches!(target, Target::Ipv4([127, 0, 0, 1]))
    }
    fn allow_ip(&self, ip: std::net::IpAddr, _port: u16) -> bool {
        ip.is_loopback()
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

fn meta(user: &str, host: &str, port: u16) -> Metadata {
    Metadata {
        host: SmolStr::from(host),
        dst_port: port,
        conn_type: ConnType::Socks5,
        in_user: Some(SmolStr::from(user)),
        ..Default::default()
    }
}

fn adapter(name: &str, byte: u8, gateway: &Arc<IrohGateway>) -> Arc<IrohAdapter> {
    Arc::new(IrohAdapter::new(
        meow_iroh::IrohAdapterConfig {
            name: name.into(),
            endpoint_id: sk(byte).public(),
            open_timeout: None,
            tags: EdgeTags::default(),
        },
        Arc::clone(gateway),
    ))
}

#[tokio::test(flavor = "multi_thread")]
async fn busy_edge_is_skipped_without_tripping_breaker() {
    let _ = tracing_subscriber::fmt::try_init();
    let target_port = echo_server().await;

    let gateway_sk = sk(0x81);
    let gateway_ep = bind_endpoint(gateway_sk, transport_config(DEFAULT_MAX_BIDI_STREAMS)).await;
    let gateway_addr = gateway_ep.addr();
    let busy_id = sk(0x82).public();
    let good_id = sk(0x83).public();

    let mut allowed = HashMap::new();
    allowed.insert(busy_id, Arc::from("a-busy"));
    allowed.insert(good_id, Arc::from("b-good"));
    let gateway = IrohGateway::new([0x81; 32], Some(allowed), Duration::from_secs(10));
    gateway.install_endpoint(gateway_ep);

    let busy_ep = bind_endpoint(sk(0x82), edge_transport_config(1)).await;
    let good_ep = bind_endpoint(sk(0x83), edge_transport_config(DEFAULT_MAX_BIDI_STREAMS)).await;
    let addr_busy = gateway_addr.clone();
    let addr_good = gateway_addr;
    let busy_task = tokio::spawn(async move {
        connect_and_serve_with_options(
            &busy_ep,
            addr_busy,
            Arc::new(AllowLoopback),
            None,
            Arc::new(StreamAdmission::new(1)),
            EdgeTimeouts::default(),
        )
        .await
        .unwrap();
    });
    let good_task = tokio::spawn(async move {
        connect_and_serve_with_options(
            &good_ep,
            addr_good,
            Arc::new(AllowLoopback),
            None,
            Arc::new(StreamAdmission::new(DEFAULT_MAX_BIDI_STREAMS)),
            EdgeTimeouts::default(),
        )
        .await
        .unwrap();
    });
    wait_edge(&gateway, &busy_id).await;
    wait_edge(&gateway, &good_id).await;

    // Occupy the busy edge's only permit and one stream on the healthy edge,
    // so both report one active stream and the tie-break rotation (candidate
    // order: a-busy, b-good) offers the busy edge first.
    let busy_held = gateway
        .dial(
            &busy_id,
            Target::Ipv4([127, 0, 0, 1]),
            target_port,
            [0x01; 16],
        )
        .await
        .expect("busy edge admits its first stream");
    let good_held = gateway
        .dial(
            &good_id,
            Target::Ipv4([127, 0, 0, 1]),
            target_port,
            [0x02; 16],
        )
        .await
        .expect("good edge admits the held stream");

    let counts: HashMap<EndpointId, usize> = gateway
        .edge_snapshot()
        .into_iter()
        .map(|e| (e.endpoint_id, e.active_streams))
        .collect();
    assert_eq!(counts.get(&busy_id), Some(&1));
    assert_eq!(counts.get(&good_id), Some(&1));

    let group = ResidentialPoolGroup::new(
        PoolConfig {
            name: "residential".into(),
            targeting: false,
            // One regular attempt, and a breaker that would open on the very
            // first failure: only BUSY-specific handling lets this dial pass.
            retry_max: 1,
            breaker: BreakerConfig {
                failure_threshold: 1,
                cooldown: Duration::from_secs(60),
            },
            ..Default::default()
        },
        vec![
            adapter("a-busy", 0x82, &gateway),
            adapter("b-good", 0x83, &gateway),
        ],
    );

    let m = meta("acme", "127.0.0.1", target_port);
    let mut conn = group
        .dial_tcp(&m)
        .await
        .expect("BUSY on the first candidate must fail over to the healthy edge");
    conn.write_all(b"busy").await.unwrap();
    conn.flush().await.unwrap();
    let mut echo = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut echo))
        .await
        .expect("echo timeout")
        .expect("echo");
    assert_eq!(&echo, b"busy");

    // The busy edge is healthy: no failure recorded, circuit not open, soft
    // busy cooldown set, and the gateway counted the REPLY_BUSY refusal.
    assert!(
        !group.breaker().is_open(&busy_id),
        "REPLY_BUSY must not open the busy edge's circuit"
    );
    assert!(
        group.breaker().is_busy(&busy_id),
        "REPLY_BUSY must set a soft busy cooldown"
    );
    assert!(group
        .breaker_snapshot()
        .circuits
        .iter()
        .all(|c| c.endpoint_id != busy_id || c.failures == 0));
    assert!(!group.breaker().is_open(&good_id));
    assert!(
        meow_iroh::observability().edge_busy_replies(&busy_id) >= 1,
        "gateway must count the REPLY_BUSY refusal"
    );

    // Audit records the healthy edge as the one that finally carried the flow.
    let audit = meow_iroh::observability().audit_snapshot();
    assert!(
        audit.iter().rev().any(|e| {
            e.outcome == meow_iroh::DialOutcome::Established && e.edge == Some(good_id)
        }),
        "audit must show the healthy edge established the tunnel"
    );

    // Metrics expose the per-edge load and busy counters.
    let prom = meow_iroh::observability().prometheus_text();
    assert!(prom.contains("meow_edge_active_streams{"), "{prom}");
    assert!(prom.contains("meow_edge_busy_replies_total{"), "{prom}");

    // Dropping every tunnel returns both edges' active-stream counts to zero.
    drop(conn);
    drop(busy_held);
    drop(good_held);
    wait_until(
        || {
            gateway
                .edge_snapshot()
                .into_iter()
                .all(|e| e.active_streams == 0)
                && meow_iroh::observability().edge_active_streams(&busy_id) == 0
                && meow_iroh::observability().edge_active_streams(&good_id) == 0
        },
        "active stream counters return to zero",
    )
    .await;

    busy_task.abort();
    good_task.abort();
    gateway.shutdown().await;
}
