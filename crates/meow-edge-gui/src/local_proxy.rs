//! Loopback HTTP proxy forwarder for desktop consumer mode.
//!
//! OS proxy settings on Windows cannot carry proxy credentials, and writing
//! them into macOS network services would expose the plaintext password in
//! system configuration. Instead the GUI binds an ephemeral port on
//! `127.0.0.1`, injects `Proxy-Authorization: Basic ...` into every outbound
//! proxy request, and points the OS HTTP/HTTPS proxy at that loopback port.
//!
//! The plaintext password lives only in `ConsumerState` (0600) and in memory
//! here; nothing is logged.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use base64::Engine as _;

/// Upstream HTTP proxy target and the one-time credentials to inject.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ProxyCredentials {
    pub endpoint: String,
    pub port: u16,
    pub proxy_user: String,
    pub proxy_pass: String,
}

impl std::fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyCredentials")
            .field("endpoint", &self.endpoint)
            .field("port", &self.port)
            .field("proxy_user", &self.proxy_user)
            .field("proxy_pass", &"<redacted>")
            .finish()
    }
}

impl ProxyCredentials {
    pub fn is_valid(&self) -> bool {
        !self.endpoint.is_empty()
            && self.port != 0
            && !self.proxy_user.is_empty()
            && !self.proxy_pass.is_empty()
    }

    fn basic_header(&self) -> String {
        let raw = format!("{}:{}", self.proxy_user, self.proxy_pass);
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
        format!("Proxy-Authorization: Basic {encoded}\r\n")
    }
}

/// A loopback-only HTTP proxy that transparently authenticates against the
/// platform's consumption entry. Dropping it stops the accept loop.
pub struct LocalProxyForwarder {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    credentials: Arc<RwLock<ProxyCredentials>>,
    handle: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for LocalProxyForwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalProxyForwarder")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl LocalProxyForwarder {
    /// Bind an ephemeral loopback port and start serving.
    pub fn start(creds: ProxyCredentials) -> Result<Self, String> {
        if !creds.is_valid() {
            return Err("本机代理缺少入口或凭证信息".into());
        }
        let listener =
            TcpListener::bind("127.0.0.1:0").map_err(|e| format!("无法启动本机代理端口：{e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("无法设置本机代理端口：{e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("无法读取本机代理端口：{e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let credentials = Arc::new(RwLock::new(creds));
        let accept_stop = Arc::clone(&stop);
        let accept_creds = Arc::clone(&credentials);
        let handle = thread::Builder::new()
            .name("meow-local-proxy".into())
            .spawn(move || accept_loop(listener, accept_stop, accept_creds))
            .map_err(|e| format!("无法启动本机代理线程：{e}"))?;
        Ok(Self {
            addr,
            stop,
            credentials,
            handle: Some(handle),
        })
    }

    /// Address the OS proxy setting should point to.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Swap credentials in memory (for example after a password rotation)
    /// without tearing down the OS proxy setting.
    pub fn update_credentials(&self, creds: ProxyCredentials) -> Result<(), String> {
        if !creds.is_valid() {
            return Err("新凭证信息不完整".into());
        }
        *self
            .credentials
            .write()
            .map_err(|_| "本机代理凭证状态异常".to_owned())? = creds;
        Ok(())
    }

    /// Stop accepting connections and release the loopback port.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for LocalProxyForwarder {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept_loop(
    listener: TcpListener,
    stop: Arc<AtomicBool>,
    credentials: Arc<RwLock<ProxyCredentials>>,
) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let creds = match credentials.read() {
                    Ok(guard) => guard.clone(),
                    Err(_) => continue,
                };
                thread::spawn(move || {
                    let _ = forward_one(stream, &creds);
                });
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
}

/// Rewrite the request headers for the upstream HTTP proxy: strip any
/// caller-supplied `Proxy-Authorization` and inject our own credentials.
/// Both CONNECT tunnels and absolute-form HTTP requests are forwarded.
pub fn rewrite_request_headers(head: &[u8], creds: &ProxyCredentials) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(head).ok()?;
    let (request_line, rest) = text.split_once("\r\n")?;
    if request_line.is_empty() || !request_line.contains(' ') {
        return None;
    }
    let mut out = Vec::with_capacity(head.len() + 128);
    out.extend_from_slice(request_line.as_bytes());
    out.extend_from_slice(b"\r\n");
    for line in rest.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        if line
            .split_once(':')
            .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("proxy-authorization"))
        {
            continue;
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(creds.basic_header().as_bytes());
    out.extend_from_slice(b"\r\n");
    Some(out)
}

fn read_head(client: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        if head.len() > 16 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "headers too large",
            ));
        }
        if client.read(&mut byte)? == 0 {
            return Ok(head);
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
    }
}

fn forward_one(mut client: TcpStream, creds: &ProxyCredentials) -> io::Result<()> {
    let _ = client.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(60)));
    let head = read_head(&mut client)?;
    if head.is_empty() {
        return Ok(());
    }
    let rewritten = rewrite_request_headers(&head, creds)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid proxy request"))?;

    let mut upstream = TcpStream::connect((creds.endpoint.as_str(), creds.port))?;
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = upstream.set_write_timeout(Some(Duration::from_secs(60)));
    upstream.write_all(&rewritten)?;

    let mut c_read = client.try_clone()?;
    let mut u_write = upstream.try_clone()?;
    let u_write_shutdown = u_write.try_clone()?;
    let mut u_read = upstream;
    let mut c_write = client;
    let c_write_shutdown = c_write.try_clone()?;
    let to_upstream = thread::spawn(move || io::copy(&mut c_read, &mut u_write));
    let to_client = thread::spawn(move || io::copy(&mut u_read, &mut c_write));
    let _ = to_upstream.join();
    let _ = u_write_shutdown.shutdown(Shutdown::Write);
    let _ = to_client.join();
    let _ = c_write_shutdown.shutdown(Shutdown::Write);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrite_injects_basic_auth_and_strips_client_supplied_auth() {
        let creds = ProxyCredentials {
            endpoint: "proxy.example.com".into(),
            port: 443,
            proxy_user: "cred_abc".into(),
            proxy_pass: "ps_secret".into(),
        };
        let head = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic Zm9yZ2Vk\r\n\r\n";
        let out = rewrite_request_headers(head, &creds).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
        assert!(text.contains("Host: example.com:443\r\n"));
        assert!(!text.contains("Zm9yZ2Vk"));
        let expected = base64::engine::general_purpose::STANDARD.encode("cred_abc:ps_secret");
        assert!(text.contains(&format!("Proxy-Authorization: Basic {expected}\r\n")));
        assert!(text.ends_with("\r\n\r\n"));
    }

    #[test]
    fn rewrite_rejects_malformed_head() {
        let creds = ProxyCredentials {
            endpoint: "proxy.example.com".into(),
            port: 443,
            proxy_user: "cred".into(),
            proxy_pass: "ps".into(),
        };
        assert!(rewrite_request_headers(b"garbage", &creds).is_none());
    }

    #[test]
    fn credentials_debug_redacts_password() {
        let creds = ProxyCredentials {
            endpoint: "proxy.example.com".into(),
            port: 443,
            proxy_user: "cred".into(),
            proxy_pass: "ps_top_secret".into(),
        };
        let text = format!("{creds:?}");
        assert!(!text.contains("ps_top_secret"));
        assert!(text.contains("<redacted>"));
    }

    #[test]
    fn forwarder_injects_auth_to_upstream_proxy() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let observed = Arc::new(std::sync::Mutex::new(String::new()));
        let seen = Arc::clone(&observed);
        let server = thread::spawn(move || {
            let (mut stream, _) = upstream.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            *seen.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
            stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .unwrap();
        });

        let forwarder = LocalProxyForwarder::start(ProxyCredentials {
            endpoint: "127.0.0.1".into(),
            port: upstream_addr.port(),
            proxy_user: "cred_local".into(),
            proxy_pass: "ps_local".into(),
        })
        .unwrap();

        let mut client = TcpStream::connect(forwarder.addr()).unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .unwrap();
        let mut reply = [0u8; 256];
        let n = client.read(&mut reply).unwrap();
        assert!(String::from_utf8_lossy(&reply[..n]).contains("200 Connection established"));
        server.join().unwrap();
        drop(forwarder);

        let expected = base64::engine::general_purpose::STANDARD.encode("cred_local:ps_local");
        assert!(observed.lock().unwrap().contains(&expected));
    }
}
