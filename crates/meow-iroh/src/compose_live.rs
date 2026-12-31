//! Test-only endpoints for the closed Compose networks. No discovery, relay,
//! generic destination, public listener or production configuration.
use super::AclPolicy;
use crate::{wire, EdgeControl, IrohGateway};
use iroh::{endpoint::presets::Minimal, Endpoint, EndpointAddr, RelayMode, SecretKey};
use std::{collections::HashMap, fs, net::IpAddr, path::Path, sync::Arc, time::Duration};
use tokio::io::AsyncWriteExt;

const ORIGIN: [u8; 4] = [192, 0, 2, 67];
struct OriginOnly;
impl AclPolicy for OriginOnly {
    fn allow_target(&self, target: &wire::Target, port: u16) -> bool {
        matches!(target, wire::Target::Ipv4(ip) if *ip == ORIGIN) && port == 8443
    }
    fn allow_ip(&self, ip: IpAddr, port: u16) -> bool {
        ip == IpAddr::from(ORIGIN) && port == 8443
    }
}

fn read(name: &str) -> String {
    fs::read_to_string(name).unwrap()
}

async fn wait_file(name: &str) {
    while !Path::new(name).exists() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn server(key: [u8; 32], ep: Endpoint, peer: iroh::EndpointId) {
    let gateway = IrohGateway::new(key, Some(HashMap::new()), Duration::from_secs(4));
    gateway.allow_edge_with_token(
        peer,
        Arc::from("lab"),
        Some(crate::hash_token(&read("admission"))),
    );
    gateway.install_endpoint(ep);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:18080")
        .await
        .unwrap();
    fs::write("listening", "").unwrap();
    loop {
        tokio::select! {
            _ = wait_file("done") => break,
            accepted = listener.accept() => {
                let (mut local, _) = accepted.unwrap();
                let gw = Arc::clone(&gateway);
                tokio::spawn(async move {
                    match gw.dial(&peer, wire::Target::Ipv4(ORIGIN), 8443, rand::random()).await {
                        Ok(mut stream) => {
                            if local.write_all(b"OK\n").await.is_ok() {
                                let _ = tokio::io::copy_bidirectional(&mut local, &mut stream).await;
                            }
                        }
                        Err(meow_common::MeowError::EdgeBusy(reason)) if reason.contains("edge paused") => {
                            let _ = local.write_all(b"PAUSED\n").await;
                        }
                        Err(_) => { let _ = local.write_all(b"FAILED\n").await; }
                    }
                });
            }
        }
    }
    assert!(gateway.has_edge(&peer));
    gateway.shutdown().await;
}

async fn client(ep: Endpoint, peer: iroh::EndpointId) {
    let file: crate::EdgeConfigFile = serde_json::from_str(&read("device.json")).unwrap();
    assert_eq!(file.edge_id, ep.id().to_string());
    assert_eq!(file.gateway_id, peer.to_string());
    assert_eq!(file.controller_url, "http://127.0.0.1:18888");
    let state = EdgeControl::new(&file.edge_id, &file.owner_id, Some("/tmp/live".into())).unwrap();
    let addr = EndpointAddr::new(peer).with_ip_addr("192.0.2.50:18443".parse().unwrap());
    let token = read("admission");
    tokio::select! {
        biased;
        r=super::resident::serve(&file,&ep,addr,&token,Arc::clone(&state),Arc::new(OriginOnly))=>panic!("resident exited {r:?}"),
        _=async {
            while !Path::new("done").exists(){
                state.resource_pressure(false,Path::new("pressure").is_file());
                state.write_status(true);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }=>{}
    }
    state.stop();
}

#[tokio::test]
#[ignore = "only via isolated Docker Compose live harness"]
async fn transport() {
    assert_eq!(std::env::current_dir().unwrap(), Path::new("/tmp/live"));
    assert!(!read("/proc/net/route")
        .lines()
        .skip(1)
        .any(|line| line.split_whitespace().nth(1) == Some("00000000")));
    let gateway = match read("role").as_str() {
        "gateway" => true,
        "edge" => false,
        _ => panic!("invalid role"),
    };
    let secret = crate::parse_secret_hex(&read("key")).unwrap();
    let key = SecretKey::from_bytes(&secret);
    let addr = if gateway {
        "192.0.2.50:18443"
    } else {
        "192.0.2.51:0"
    };
    let ep = Endpoint::builder(Minimal)
        .secret_key(key)
        .relay_mode(RelayMode::Disabled)
        .transport_config(if gateway {
            crate::transport::transport_config(256)
        } else {
            crate::transport::resident_transport()
        })
        .clear_ip_transports()
        .bind_addr(addr)
        .unwrap()
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    assert!(ep
        .bound_sockets()
        .iter()
        .any(|s| s.ip().to_string() == addr.split(':').next().unwrap()));
    fs::write("id", ep.id().to_string()).unwrap();
    wait_file("peer").await;
    let peer = crate::parse_endpoint_id(&read("peer")).unwrap();
    if gateway {
        server(secret, ep, peer).await;
    } else {
        client(ep, peer).await;
    }
}
