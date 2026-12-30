//! Offline negotiation tests, with no relay, global gateway or environment changes.
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{presets::Minimal, Connection};
use iroh::{Endpoint, RelayMode, SecretKey};
use meow_iroh::{hash_token, wire, IrohGateway};
use tokio::time::timeout;

async fn endpoint(key: u8) -> Endpoint {
    Endpoint::builder(Minimal)
        .secret_key(SecretKey::from_bytes(&[key; 32]))
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await
        .unwrap()
}

async fn hello(conn: &Connection, ip: &str, token: &str) {
    let mut send = conn.open_uni().await.unwrap();
    wire::write_hello(
        &mut send,
        &wire::HelloFrame {
            version: wire::WIRE_VERSION,
            egress_ip: ip.into(),
            capabilities: 1 << 1,
            proto: "meow-edge/1".into(),
            token: token.into(),
        },
    )
    .await
    .unwrap();
    send.finish().unwrap();
}

async fn wait_ip(gateway: &IrohGateway, ip: &str) {
    timeout(Duration::from_secs(5), async {
        while !gateway.edge_snapshot().iter().any(|e| e.egress_ip == ip) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stale_control_cannot_mutate_or_remove_the_replacement_connection() {
    let server = endpoint(81).await;
    let client = endpoint(82).await;
    let address = server.addr();
    let gateway = IrohGateway::new([81; 32], Some(HashMap::new()), Duration::from_secs(1));
    gateway.allow_edge_with_token(client.id(), Arc::from("home"), Some(hash_token("valid")));
    gateway.install_endpoint(server);

    let first = client.connect(address.clone(), wire::ALPN).await.unwrap();
    hello(&first, "192.0.2.1", "valid").await;
    wait_ip(&gateway, "192.0.2.1").await;
    let second = client.connect(address, wire::ALPN).await.unwrap();
    hello(&second, "192.0.2.2", "valid").await;
    wait_ip(&gateway, "192.0.2.2").await;

    // A rejected token closes the old connection, so waiting for close
    // establishes that the gateway processed the preceding control frames.
    hello(&first, "192.0.2.3", "valid").await;
    let mut update = first.open_uni().await.unwrap();
    wire::write_egress_update(&mut update, "192.0.2.4")
        .await
        .unwrap();
    update.finish().unwrap();
    hello(&first, "192.0.2.5", "invalid").await;
    timeout(Duration::from_secs(5), first.closed())
        .await
        .unwrap();
    let edges = gateway.edge_snapshot();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].egress_ip, "192.0.2.2");
    gateway.shutdown().await;
}

#[tokio::test]
async fn tokenless_hello_cannot_advertise_geo() {
    let mut buf = Vec::new();
    wire::encode_hello(
        &wire::HelloFrame {
            version: wire::WIRE_VERSION,
            egress_ip: "192.0.2.2".into(),
            capabilities: (1 << 1) | (1 << 3),
            proto: "meow-edge/1".into(),
            token: String::new(),
        },
        &mut buf,
    )
    .unwrap();
    let frame = wire::read_hello(&mut buf.as_slice()).await.unwrap();
    assert_eq!(frame.capabilities, 1 << 3);
}

#[tokio::test]
async fn geo_opt_in_adds_only_bit_one_to_the_v1_token_hello() {
    use meow_iroh::edge::{connect_and_serve_geo, connect_and_serve_with_token, StrictAcl};

    let server = endpoint(83).await;
    for geo in [false, true] {
        let client = endpoint(if geo { 84 } else { 85 }).await;
        let address = server.addr();
        let task = tokio::spawn(async move {
            if geo {
                connect_and_serve_geo(
                    &client,
                    address,
                    Arc::new(StrictAcl),
                    "secret",
                    "2001:db8::1".parse().unwrap(),
                )
                .await
            } else {
                connect_and_serve_with_token(&client, address, Arc::new(StrictAcl), "secret").await
            }
        });
        timeout(Duration::from_secs(5), async {
            let conn = server.accept().await.unwrap().await.unwrap();
            let mut recv = conn.accept_uni().await.unwrap();
            let frame = wire::read_hello(&mut recv).await.unwrap();
            assert_eq!(frame.version, 1);
            assert_eq!(frame.proto, "meow-edge/1");
            assert_eq!(frame.token, "secret");
            assert_eq!(frame.capabilities, if geo { 3 } else { 1 });
            assert_eq!(frame.egress_ip, if geo { "2001:db8::1" } else { "" });
            conn.close(0u32.into(), b"done");
            task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }
    server.close().await;
}
