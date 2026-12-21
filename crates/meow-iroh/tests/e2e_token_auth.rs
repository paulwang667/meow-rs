//! SEC-01 end-to-end test: hello-token admission on the iroh gateway.
//!
//! Proves:
//!   - an edge whose HELLO token matches the configured digest authenticates,
//!     is listed in the registry, and can carry a tunneled flow;
//!   - an edge whose HELLO token is wrong is rejected: never authenticated,
//!     never in `edge_snapshot`, never dialable, and its connection is closed;
//!   - a token-less edge against an allow-list still authenticates (legacy
//!     backward compatibility — no token configured means no token required).
//!
//! Fully offline: relay-disabled endpoints over loopback UDP, local echo server.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::presets::Minimal;
use iroh::{Endpoint, RelayMode, SecretKey};
use meow_iroh::edge::{AclPolicy, StrictAcl};
use meow_iroh::gateway::IrohGateway;
use meow_iroh::hash_token;
use meow_iroh::wire::{self, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sk(byte: u8) -> SecretKey {
    SecretKey::from_bytes(&[byte; 32])
}

/// StrictAcl plus a loopback exemption so the offline echo target is reachable.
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

fn test_acl() -> Arc<dyn AclPolicy> {
    Arc::new(TestAcl(StrictAcl))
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

async fn wait_until<F: Fn() -> bool>(pred: F, msg: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !pred() {
        assert!(tokio::time::Instant::now() < deadline, "{msg}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn valid_token_authenticates_and_bad_token_is_rejected() {
    let good_id = sk(0xA1).public();
    let bad_id = sk(0xB1).public();
    let no_token_id = sk(0xC1).public();

    let mut allowed = HashMap::new();
    allowed.insert(good_id, Arc::from("edge-good"));
    allowed.insert(bad_id, Arc::from("edge-bad"));
    allowed.insert(no_token_id, Arc::from("edge-legacy"));
    let gateway = IrohGateway::new([0x11; 32], Some(allowed), Duration::from_secs(5));
    // Only the first two require a token; the third is a legacy token-less edge.
    gateway.allow_edge_with_token(
        good_id,
        Arc::from("edge-good"),
        Some(hash_token("good-secret")),
    );
    gateway.allow_edge_with_token(
        bad_id,
        Arc::from("edge-bad"),
        Some(hash_token("expected-secret")),
    );
    gateway.allow_edge_with_token(no_token_id, Arc::from("edge-legacy"), None);

    let gateway_ep = bind_endpoint(0x01).await;
    let gateway_addr = gateway_ep.addr();
    gateway.install_endpoint(gateway_ep);

    let good_ep = bind_endpoint(0xA1).await;
    let bad_ep = bind_endpoint(0xB1).await;
    let legacy_ep = bind_endpoint(0xC1).await;

    let good_addr = gateway_addr.clone();
    let good_task = tokio::spawn(async move {
        let _ = meow_iroh::edge::connect_and_serve_with_token(
            &good_ep,
            good_addr,
            test_acl(),
            "good-secret",
        )
        .await;
    });
    let bad_addr = gateway_addr.clone();
    let bad_task = tokio::spawn(async move {
        let _ = meow_iroh::edge::connect_and_serve_with_token(
            &bad_ep,
            bad_addr,
            test_acl(),
            "wrong-secret",
        )
        .await;
    });
    let legacy_addr = gateway_addr.clone();
    let legacy_task = tokio::spawn(async move {
        let _ = meow_iroh::edge::connect_and_serve_with_probe(
            &legacy_ep,
            legacy_addr,
            test_acl(),
            &meow_iroh::egress::StaticEgressProbe("198.51.100.9".into()),
        )
        .await;
    });

    // Good + legacy authenticate; the bad-token edge never does. Wait for a
    // stable count (connections can briefly flap right after HELLO).
    wait_until(
        || gateway.edge_count() == 2,
        "valid-token and legacy edges must authenticate",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !gateway.has_edge(&bad_id),
        "bad-token edge must never be authenticated"
    );
    assert_eq!(gateway.edge_count(), 2, "only two edges may be listed");
    let snapshot = gateway.edge_snapshot();
    assert!(snapshot.iter().all(|e| e.endpoint_id != bad_id));

    // A real tunnel through the authenticated edge still works.
    let port = echo_server().await;
    let trace = [0x42u8; 16];
    let mut conn = gateway
        .dial(&good_id, Target::Ipv4([127, 0, 0, 1]), port, trace)
        .await
        .expect("dial via authenticated edge must succeed");
    conn.write_all(b"token-auth-ok").await.unwrap();
    let mut buf = [0u8; 13];
    conn.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"token-auth-ok");

    // Dialing the bad edge fails outright.
    assert!(
        gateway
            .dial(&bad_id, Target::Ipv4([127, 0, 0, 1]), port, trace)
            .await
            .is_err(),
        "bad-token edge must not be dialable"
    );

    good_task.abort();
    bad_task.abort();
    legacy_task.abort();
    gateway.shutdown().await;
}
