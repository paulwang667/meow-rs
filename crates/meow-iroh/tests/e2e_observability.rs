//! E2E verification of OBS-01/02: a real tunneled dial through the
//! `residential-pool` group must leave an audit record and increment the
//! per-credential byte/request meters.
//!
//! Fully offline: relay-disabled endpoints over loopback UDP and a local
//! echo server standing in for the destination.

use std::collections::HashMap;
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
use meow_iroh::EdgeTags;
use smol_str::SmolStr;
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
async fn pool_dial_records_audit_and_meters_bytes() {
    let _ = tracing_subscriber::fmt::try_init();
    let target_port = echo_server().await;

    let gateway_ep = Endpoint::builder(Minimal)
        .secret_key(sk(0x11))
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let gateway_addr = gateway_ep.addr();
    let edge_id = sk(0xA1).public();

    let mut allowed = HashMap::new();
    allowed.insert(edge_id, Arc::from("edge-a"));
    let gateway = IrohGateway::new([0x11; 32], Some(allowed), Duration::from_secs(10));
    gateway.install_endpoint(gateway_ep);

    let edge_ep = Endpoint::builder(Minimal)
        .secret_key(sk(0xA1))
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let addr = gateway_addr.clone();
    let edge_task = tokio::spawn(async move {
        meow_iroh::edge::connect_and_serve_with_acl(&edge_ep, addr, Arc::new(TestAcl(StrictAcl)))
            .await
            .unwrap();
    });

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while !gateway.has_edge(&edge_id) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "edge did not register"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let member = Arc::new(IrohAdapter::new(
        meow_iroh::IrohAdapterConfig {
            name: "edge-a".into(),
            endpoint_id: edge_id,
            open_timeout: None,
            tags: EdgeTags::default(),
        },
        Arc::clone(&gateway),
    ));
    let group = ResidentialPoolGroup::new(
        PoolConfig {
            name: "residential".into(),
            targeting: false,
            ..Default::default()
        },
        vec![member],
    );

    let credential = "obs-e2e-credential";
    let meta = Metadata {
        host: SmolStr::from("127.0.0.1"),
        dst_port: target_port,
        conn_type: ConnType::Socks5,
        in_user: Some(SmolStr::from(credential)),
        ..Default::default()
    };
    let payload = b"obs-e2e-payload";
    let mut conn = group.dial_tcp(&meta).await.expect("dial via pool");
    conn.write_all(payload).await.unwrap();
    conn.flush().await.unwrap();
    let mut echo = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut echo))
        .await
        .expect("echo timeout")
        .expect("echo");
    assert_eq!(echo, payload);
    let _ = conn.shutdown().await;

    let obs = meow_iroh::observability();
    let audit = obs
        .audit_snapshot()
        .into_iter()
        .find(|e| e.credential == credential)
        .expect("audit event recorded");
    assert_eq!(audit.outcome, meow_iroh::DialOutcome::Established);
    assert_eq!(audit.edge, Some(edge_id));
    // OBS-01: every dial carries a process-unique trace id, and the audit
    // view reports the tunnel's live byte totals without back-filling.
    assert!(audit.trace_id.contains('-'), "trace id present");
    assert_eq!(audit.target, format!("127.0.0.1:{target_port}"));
    assert!(
        audit.bytes_out >= payload.len() as u64,
        "audit view upload bytes counted"
    );
    assert!(
        audit.bytes_in >= payload.len() as u64,
        "audit view download bytes counted"
    );

    let meter = obs
        .meter_snapshot()
        .into_iter()
        .find(|m| m.credential == credential)
        .expect("meter recorded");
    assert_eq!(meter.requests, 1);
    assert!(
        meter.bytes_out >= payload.len() as u64,
        "upload bytes counted"
    );
    assert!(
        meter.bytes_in >= payload.len() as u64,
        "download bytes counted"
    );

    edge_task.abort();
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn egress_update_control_stream_updates_gateway() {
    let _ = tracing_subscriber::fmt::try_init();
    let gateway_ep = Endpoint::builder(Minimal)
        .secret_key(sk(0x21))
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let gateway_addr = gateway_ep.addr();
    let edge_id = sk(0xB2).public();

    let mut allowed = HashMap::new();
    allowed.insert(edge_id, Arc::from("edge-b"));
    let gateway = IrohGateway::new([0x21; 32], Some(allowed), Duration::from_secs(10));
    gateway.install_endpoint(gateway_ep);

    let edge_ep = Endpoint::builder(Minimal)
        .secret_key(sk(0xB2))
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let conn = edge_ep
        .connect(gateway_addr.clone(), wire::ALPN)
        .await
        .unwrap();

    // First control stream: HELLO with the initial egress.
    let mut s = conn.open_uni().await.unwrap();
    wire::write_hello(
        &mut s,
        &wire::HelloFrame {
            version: wire::WIRE_VERSION,
            egress_ip: "203.0.113.20".into(),
            capabilities: 0,
            proto: "meow-edge/1".into(),
            token: String::new(),
        },
    )
    .await
    .unwrap();
    s.finish().unwrap();

    // Wait until HELLO has been processed (initial egress recorded).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let snap = meow_iroh::observability().egress_snapshot();
        if snap
            .iter()
            .any(|(id, o)| *id == edge_id && o.ip == "203.0.113.20")
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "HELLO egress not recorded"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Second control stream: periodic egress update with a new IP.
    let mut s2 = conn.open_uni().await.unwrap();
    wire::write_egress_update(&mut s2, "203.0.113.21")
        .await
        .unwrap();
    s2.finish().unwrap();

    // Poll until the gateway's egress view reflects the new IP.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let snap = meow_iroh::observability().egress_snapshot();
        let obs = snap.into_iter().find(|(id, _)| *id == edge_id);
        if let Some((_, o)) = obs {
            if o.ip == "203.0.113.21" && o.changes >= 1 {
                break;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "egress update not observed"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    conn.close(0u32.into(), b"done");
    gateway.shutdown().await;
}
