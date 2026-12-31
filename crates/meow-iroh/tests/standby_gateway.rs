//! Fixed test origin, no general CONNECT or administrative API.
use iroh::{endpoint::presets::Minimal, Endpoint, RelayMode, SecretKey};
use meow_iroh::{hash_token, parse_endpoint_id, wire, IrohGateway};
use std::{collections::HashMap, fs, path::Path, sync::Arc, time::Duration};
use tokio::io::AsyncWriteExt;

#[tokio::test]
#[ignore = "disposable local integration fixture only"]
async fn standby_gateway() {
    let physical = Path::new("physical").is_file();
    let android = physical || Path::new("emulator").is_file();
    let (addr, target, port) = if physical {
        ("127.0.0.1:18443", [127, 0, 0, 1], 19466)
    } else if android {
        ("127.0.0.1:18443", [10, 0, 2, 2], 18444)
    } else {
        assert_eq!(std::env::consts::OS, "linux");
        assert!(!fs::read_to_string("/proc/net/route")
            .unwrap()
            .lines()
            .skip(1)
            .any(|line| line.split_whitespace().nth(1) == Some("00000000")));
        ("192.31.196.242:18443", [192, 31, 196, 242], 8443)
    };
    let key = SecretKey::from_bytes(&rand::random());
    let ep = Endpoint::builder(Minimal)
        .secret_key(key.clone())
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr(addr)
        .unwrap()
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let gw = IrohGateway::new(key.to_bytes(), Some(HashMap::new()), Duration::from_secs(4));
    let token = fs::read_to_string("admission").unwrap();
    assert!(token.len() >= 32);
    fs::write("gateway", ep.id().to_string()).unwrap();
    gw.install_endpoint(ep);
    let seconds = if android {
        420
    } else {
        std::env::var("STANDBY_LAB_SECONDS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(240)
            .clamp(240, 7 * 86400 + 600)
    };
    let timeout = tokio::time::sleep(Duration::from_secs(seconds));
    tokio::pin!(timeout);
    while !Path::new("peer").is_file() {
        tokio::select! {
            _=&mut timeout => panic!("missing test peer"),
            _=tokio::time::sleep(Duration::from_millis(100))=>{}
        }
    }
    let peer = parse_endpoint_id(&fs::read_to_string("peer").unwrap()).unwrap();
    gw.allow_edge_with_token(peer, Arc::from("lab"), Some(hash_token(&token)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:18080")
        .await
        .unwrap();
    loop {
        tokio::select! {
            _=&mut timeout=>panic!("fixture expired"),
            _=tokio::time::sleep(Duration::from_millis(100))=>{
                if Path::new("done").exists(){break;}
            },
            incoming=listener.accept()=>{
                let (mut local,_)=incoming.unwrap();
                let gateway=Arc::clone(&gw);
                tokio::spawn(async move {
                    if android && !gateway.has_edge(&peer) {
                        let _=local.write_all(b"OFF").await;
                    } else if let Ok(mut stream)=gateway.dial(&peer,wire::Target::Ipv4(target),port,rand::random()).await {
                        if local.write_all(b"OK\n").await.is_ok(){
                            let _=tokio::io::copy_bidirectional(&mut local,&mut stream).await;
                        }
                    } else if android {
                        let _=local.write_all(b"ERR").await;
                    }
                });
            }
        }
    }
    gw.shutdown().await;
}
