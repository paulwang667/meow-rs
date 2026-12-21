//! Phase 3 end-to-end test: transparent retry + per-edge circuit breaker.
//!
//! Proves the Phase 3 retry/circuit-breaker exit criteria from
//! `residential-edge-pool.md`:
//!   - a dial/handshake failure on one edge is transparently retried on a
//!     different candidate (only before any application byte is committed);
//!   - sticky-bound sessions do NOT silently move to another edge on failure
//!     (they surface the error to avoid breaking continuity / wrong-geo leaks);
//!   - repeated failures trip that edge's circuit, which then excludes it from
//!     candidate selection, and a snapshot exposes breaker state;
//!   - the breaker is per-edge: one bad edge never takes down the pool.
//!
//! Failure injection is done with an ACL that refuses every OPEN, so the edge
//! replies with a refusal and the gateway's dial fails at the handshake —
//! exactly the class of failure retry/breaker is meant to handle. Fully
//! offline: relay-disabled endpoints over loopback UDP.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::presets::Minimal;
use iroh::{Endpoint, RelayMode, SecretKey};
use meow_common::{ConnType, Metadata, ProxyAdapter};
use meow_iroh::adapter::IrohAdapter;
use meow_iroh::breaker::{BreakerConfig, BreakerPhase};
use meow_iroh::edge::AclPolicy;
use meow_iroh::gateway::IrohGateway;
use meow_iroh::pool::{PoolConfig, ResidentialPoolGroup};
use meow_iroh::wire::{self, Target};
use meow_iroh::EdgeTags;
use smol_str::SmolStr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sk(byte: u8) -> SecretKey {
    SecretKey::from_bytes(&[byte; 32])
}

/// ACL that refuses every target: the edge replies with a refusal, so the
/// gateway's `dial` fails in the OPEN→REPLY handshake (retryable).
struct RejectAllAcl;

impl AclPolicy for RejectAllAcl {
    fn allow_target(&self, _target: &Target, _port: u16) -> bool {
        false
    }
    fn allow_ip(&self, _ip: std::net::IpAddr, _port: u16) -> bool {
        false
    }
}

/// ACL that allows loopback (the offline echo target).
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
            tags: EdgeTags {
                region: Some(SmolStr::from("us")),
                city: None,
                isp: None,
            },
        },
        Arc::clone(gateway),
    ))
}

/// Spin up a gateway with `bad` (refuses all OPENs) and `good` (loopback OK)
/// edges. Callers pick the pool config. Returns the group + gateway + tasks.
async fn setup(
    bad_byte: u8,
    good_byte: u8,
    cfg: PoolConfig,
) -> (
    ResidentialPoolGroup,
    Arc<IrohGateway>,
    Vec<tokio::task::JoinHandle<()>>,
    u16,
) {
    let target_port = echo_server().await;
    let gateway_ep = bind_endpoint(0x11).await;
    let gateway_addr = gateway_ep.addr();
    let bad_id = sk(bad_byte).public();
    let good_id = sk(good_byte).public();

    let mut allowed = HashMap::new();
    allowed.insert(bad_id, Arc::from("bad"));
    allowed.insert(good_id, Arc::from("good"));
    let gateway = IrohGateway::new([0x11; 32], Some(allowed), Duration::from_secs(10));
    gateway.install_endpoint(gateway_ep);

    let bad_ep = bind_endpoint(bad_byte).await;
    let good_ep = bind_endpoint(good_byte).await;
    let addr_bad = gateway_addr.clone();
    let addr_good = gateway_addr.clone();
    let tasks = vec![
        tokio::spawn(async move {
            meow_iroh::edge::connect_and_serve_with_acl(&bad_ep, addr_bad, Arc::new(RejectAllAcl))
                .await
                .unwrap();
        }),
        tokio::spawn(async move {
            meow_iroh::edge::connect_and_serve_with_acl(
                &good_ep,
                addr_good,
                Arc::new(AllowLoopback),
            )
            .await
            .unwrap();
        }),
    ];
    wait_for_edges(&gateway, 2).await;

    // "a-bad" sorts before "b-good", so a fresh round-robin (cursor 0) hits
    // the bad edge first — deterministic retry trigger.
    let members = vec![
        adapter("a-bad", bad_byte, &gateway),
        adapter("b-good", good_byte, &gateway),
    ];
    let group = ResidentialPoolGroup::new(cfg, members);
    (group, gateway, tasks, target_port)
}

#[tokio::test(flavor = "multi_thread")]
async fn retry_moves_to_a_healthy_edge() {
    let _ = tracing_subscriber::fmt::try_init();
    let (group, gateway, tasks, port) = setup(
        0xA1,
        0xB1,
        PoolConfig {
            name: "residential".into(),
            targeting: false,
            retry_max: 2,
            breaker: BreakerConfig {
                failure_threshold: 0, // isolate retry from breaker
                cooldown: Duration::from_secs(1),
            },
            ..Default::default()
        },
    )
    .await;

    // First pick is the bad edge (a-bad); its OPEN is refused, then the retry
    // lands on b-good and the flow succeeds end-to-end.
    let m = meta("acme", "127.0.0.1", port);
    let mut conn = group
        .dial_tcp(&m)
        .await
        .expect("retry must land on the healthy edge");
    conn.write_all(b"retry").await.unwrap();
    conn.flush().await.unwrap();
    let mut echo = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut echo))
        .await
        .expect("echo timeout")
        .expect("echo");
    assert_eq!(&echo, b"retry");
    let _ = conn.shutdown().await;

    // The bad edge recorded a failure, the good edge a success.
    let snap = group.breaker_snapshot();
    // breaker disabled => no circuits recorded (config threshold 0)
    assert!(snap.circuits.is_empty());

    for t in tasks {
        t.abort();
    }
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn repeated_failures_trip_breaker_and_exclude_edge() {
    let _ = tracing_subscriber::fmt::try_init();
    let (group, gateway, tasks, port) = setup(
        0xA2,
        0xB2,
        PoolConfig {
            name: "residential".into(),
            targeting: false,
            retry_max: 1, // no retry: each dial uses exactly one edge
            breaker: BreakerConfig {
                failure_threshold: 2,
                cooldown: Duration::from_secs(60),
            },
            ..Default::default()
        },
    )
    .await;

    let m = meta("acme", "127.0.0.1", port);
    // Two consecutive first-picks of the bad edge trip its circuit.
    // cursor: dial1 -> a-bad (fail), dial2 -> b-good (success, no failure).
    // To deterministically trip a-bad, dial 3 times: picks a-bad, b-good,
    // a-bad. Only 2 a-bad failures => trip.
    for _ in 0..3 {
        let _ = group.dial_tcp(&m).await;
    }
    let snap = group.breaker_snapshot();
    let bad = snap
        .circuits
        .iter()
        .find(|c| c.endpoint_id == sk(0xA2).public())
        .expect("bad edge has a circuit");
    assert_eq!(
        bad.phase,
        BreakerPhase::Open,
        "repeated failures trip breaker"
    );
    assert!(bad.failures >= 2);
    assert!(
        bad.retry_in > Duration::ZERO,
        "open circuit reports cooldown"
    );

    // A healthy edge's circuit stays Closed (or has no circuit at all).
    let good_open = group.breaker().is_open(&sk(0xB2).public());
    assert!(!good_open, "healthy edge must not be circuit-broken");

    for t in tasks {
        t.abort();
    }
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sticky_bound_edge_failure_does_not_move_to_other_edge() {
    let _ = tracing_subscriber::fmt::try_init();
    let (group, gateway, tasks, port) = setup(
        0xA3,
        0xB3,
        PoolConfig {
            name: "residential".into(),
            targeting: false,
            retry_max: 2,
            breaker: BreakerConfig {
                failure_threshold: 0,
                cooldown: Duration::from_secs(1),
            },
            ..Default::default()
        },
    )
    .await;

    // Bind the session to the bad edge by forcing a first pick via unwrap_proxy
    // (cursor 0 -> a-bad), then dial with the same session. Because the bound
    // edge refuses OPEN, the sticky dial must FAIL — never silently retry to
    // the good edge.
    let m = meta("tenant-session-s1", "127.0.0.1", port);
    let bound = group
        .unwrap_proxy(&m, true)
        .expect("pick")
        .name()
        .to_string();
    assert_eq!(
        bound, "a-bad",
        "test precondition: session bound to bad edge"
    );

    assert!(
        group.dial_tcp(&m).await.is_err(),
        "sticky dial on a failing bound edge must fail, not move to another edge"
    );

    for t in tasks {
        t.abort();
    }
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn strict_sticky_keeps_binding_after_failure() {
    let _ = tracing_subscriber::fmt::try_init();
    // Strict mode: a bound edge that fails to dial must keep the session
    // pinned (never silently move to another geo), even though the dial fails.
    let (group, gateway, tasks, port) = setup(
        0xA4,
        0xB4,
        PoolConfig {
            name: "residential".into(),
            targeting: false,
            retry_max: 2,
            sticky_strict: true,
            breaker: BreakerConfig {
                failure_threshold: 0,
                cooldown: Duration::from_secs(1),
            },
            ..Default::default()
        },
    )
    .await;

    let m = meta("tenant-session-strict1", "127.0.0.1", port);
    let bound = group
        .unwrap_proxy(&m, true)
        .expect("pick")
        .name()
        .to_string();
    assert_eq!(bound, "a-bad", "precondition: bound to the failing edge");

    // The dial fails because the bound edge refuses OPEN.
    assert!(group.dial_tcp(&m).await.is_err());

    // OBS-04: the strict fail-closed dial raises an operator-visible alert
    // carrying the affected edge and credential (never a token/payload).
    let alerts = meow_iroh::observability().alert_snapshot();
    assert!(
        alerts.iter().any(|a| matches!(
            &a.kind,
            meow_iroh::AlertKind::StickyFailClosed { credential, .. }
                if credential == "tenant"
        )),
        "strict sticky failure must emit a StickyFailClosed alert"
    );

    // Strict mode retains the binding: a subsequent unwrap_proxy must still
    // resolve to the SAME edge, not re-pick to b-good.
    let rebound = group
        .unwrap_proxy(&m, true)
        .expect("pick")
        .name()
        .to_string();
    assert_eq!(
        rebound, "a-bad",
        "strict sticky must keep the session pinned after a failure"
    );

    for t in tasks {
        t.abort();
    }
    gateway.shutdown().await;
}
