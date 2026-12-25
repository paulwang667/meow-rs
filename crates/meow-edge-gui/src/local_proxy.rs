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
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use base64::Engine as _;

use crate::types::RoutingConfig;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CONCURRENT_CONNECTIONS: usize = 64;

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
    routing: Arc<RwLock<RoutingConfig>>,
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
    /// Bind an ephemeral loopback port and start serving with the default
    /// bypass-only routing scope.
    pub fn start(creds: ProxyCredentials) -> Result<Self, String> {
        Self::start_with_routing(creds, RoutingConfig::default())
    }

    /// Bind an ephemeral loopback port with an initial local routing scope.
    pub fn start_with_routing(
        creds: ProxyCredentials,
        routing: RoutingConfig,
    ) -> Result<Self, String> {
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
        let routing = Arc::new(RwLock::new(routing));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let accept_stop = Arc::clone(&stop);
        let accept_creds = Arc::clone(&credentials);
        let accept_routing = Arc::clone(&routing);
        let accept_in_flight = Arc::clone(&in_flight);
        let handle = thread::Builder::new()
            .name("meow-local-proxy".into())
            .spawn(move || {
                accept_loop(
                    listener,
                    accept_stop,
                    accept_creds,
                    accept_routing,
                    accept_in_flight,
                )
            })
            .map_err(|e| format!("无法启动本机代理线程：{e}"))?;
        Ok(Self {
            addr,
            stop,
            credentials,
            routing,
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

    /// Swap local routing scope in memory without tearing down the loopback
    /// listener or the OS proxy setting.
    pub fn update_routing(&self, routing: RoutingConfig) -> Result<(), String> {
        *self
            .routing
            .write()
            .map_err(|_| "本机代理路由状态异常".to_owned())? = routing;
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

struct ConnectionPermit(Arc<AtomicUsize>);

impl ConnectionPermit {
    fn try_acquire(counter: &Arc<AtomicUsize>) -> Option<Self> {
        let mut current = counter.load(Ordering::Relaxed);
        loop {
            if current >= MAX_CONCURRENT_CONNECTIONS {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Self(Arc::clone(counter))),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn accept_loop(
    listener: TcpListener,
    stop: Arc<AtomicBool>,
    credentials: Arc<RwLock<ProxyCredentials>>,
    routing: Arc<RwLock<RoutingConfig>>,
    in_flight: Arc<AtomicUsize>,
) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let Some(permit) = ConnectionPermit::try_acquire(&in_flight) else {
                    drop(stream);
                    continue;
                };
                let creds = match credentials.read() {
                    Ok(guard) => guard.clone(),
                    Err(_) => continue,
                };
                let routing = match routing.read() {
                    Ok(guard) => guard.clone(),
                    Err(_) => continue,
                };
                thread::spawn(move || {
                    let _permit = permit;
                    let _ = forward_one(stream, &creds, &routing);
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedRequest {
    method: String,
    host: String,
    port: u16,
    is_connect: bool,
    /// Origin-form request line for absolute-form HTTP requests.
    origin_line: Option<String>,
}

fn split_host_port(authority: &str) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (inner, tail) = rest.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(80);
        (inner.to_owned(), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (host.to_owned(), port.parse::<u16>().unwrap_or(80))
    } else {
        (authority.to_owned(), 80)
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some((host, port))
}

fn parse_request(head: &[u8]) -> Option<ParsedRequest> {
    let text = std::str::from_utf8(head).ok()?;
    let (line, _) = text.split_once("\r\n")?;
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() != 3 || !parts[2].starts_with("HTTP/") {
        return None;
    }
    let method = parts[0].to_ascii_uppercase();
    let target = parts[1];
    if method == "CONNECT" {
        let (host, port) = split_host_port(target)?;
        return Some(ParsedRequest {
            method,
            host,
            port,
            is_connect: true,
            origin_line: None,
        });
    }
    let (scheme, rest) = target.split_once("://")?;
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
        return None;
    }
    let default_port = if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, mut port) = split_host_port(authority)?;
    if !authority.contains(':') {
        port = default_port;
    }
    let path = if path.is_empty() { "/" } else { path };
    let origin_line = format!("{method} {path} {}\r\n", parts[2]);
    Some(ParsedRequest {
        method,
        host,
        port,
        is_connect: false,
        origin_line: Some(origin_line),
    })
}

/// Rewrite an absolute-form HTTP request for a direct connection: origin-form
/// request line and no `Proxy-Authorization` / `Proxy-Connection` headers.
pub fn strip_proxy_headers(head: &[u8], origin_line: &str) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(head).ok()?;
    let (_, rest) = text.split_once("\r\n")?;
    let mut out = Vec::with_capacity(head.len());
    out.extend_from_slice(origin_line.as_bytes());
    for line in rest.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        if line.split_once(':').is_some_and(|(name, _)| {
            let name = name.trim();
            name.eq_ignore_ascii_case("proxy-authorization")
                || name.eq_ignore_ascii_case("proxy-connection")
        }) {
            continue;
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    Some(out)
}

/// Conservative public-IP check for direct connections. Rejects loopback,
/// RFC1918 / ULA private space, CGNAT, link-local, multicast, unspecified,
/// reserved and documentation ranges (including IPv4-mapped IPv6).
fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if o[0] >= 224 {
                return false; // multicast, 240/4 reserved, broadcast
            }
            if o[0] == 0 || o[0] == 10 || o[0] == 127 {
                return false;
            }
            if o[0] == 100 && (64..=127).contains(&o[1]) {
                return false; // CGNAT shared space
            }
            if o[0] == 169 && o[1] == 254 {
                return false; // link-local
            }
            if o[0] == 172 && (16..=31).contains(&o[1]) {
                return false;
            }
            if o[0] == 192 && o[1] == 168 {
                return false;
            }
            if o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2) {
                return false;
            }
            if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
                return false; // benchmarking
            }
            if o[0] == 198 && o[1] == 51 && o[2] == 100 {
                return false;
            }
            if o[0] == 203 && o[1] == 0 && o[2] == 113 {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            if !(0x2000..=0x3fff).contains(&s[0]) {
                return false; // only global unicast 2000::/3
            }
            if s[0] == 0x2001 && matches!(s[1], 0x0002 | 0x0010 | 0x0020 | 0x0db8) {
                return false; // benchmarking, protocol assignments, documentation
            }
            if s[0] == 0x2002 {
                return false; // 6to4 may embed private IPv4
            }
            true
        }
    }
}

/// Resolve and validate *every* resolved address before dialing so a mixed
/// DNS answer cannot redirect a direct connection into a private network.
fn resolve_public_addr(host: &str, port: u16) -> io::Result<SocketAddr> {
    let mut selected: Option<SocketAddr> = None;
    for addr in (host, port).to_socket_addrs()? {
        if !is_public_ip(addr.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "blocked private or non-global destination",
            ));
        }
        if selected.is_none() {
            selected = Some(addr);
        }
    }
    selected.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "destination has no address",
        )
    })
}

fn connect_direct(host: &str, port: u16) -> io::Result<TcpStream> {
    let addr = resolve_public_addr(host, port)?;
    let stream = TcpStream::connect_timeout(&addr, HANDSHAKE_TIMEOUT)?;
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    Ok(stream)
}

fn connect_upstream_proxy(creds: &ProxyCredentials) -> io::Result<TcpStream> {
    let addr = (creds.endpoint.as_str(), creds.port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "upstream has no address")
        })?;
    let upstream = TcpStream::connect_timeout(&addr, HANDSHAKE_TIMEOUT)?;
    let _ = upstream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = upstream.set_write_timeout(Some(IO_TIMEOUT));
    Ok(upstream)
}

fn forward_one(
    mut client: TcpStream,
    creds: &ProxyCredentials,
    routing: &RoutingConfig,
) -> io::Result<()> {
    let _ = client.set_read_timeout(Some(IO_TIMEOUT));
    let _ = client.set_write_timeout(Some(IO_TIMEOUT));
    let head = read_head(&mut client)?;
    if head.is_empty() {
        return Ok(());
    }
    let parsed = parse_request(&head);
    if let Some(req) = parsed
        .as_ref()
        .filter(|req| routing.matches_direct(&req.host))
    {
        return forward_direct(&mut client, &head, req);
    }
    let rewritten = rewrite_request_headers(&head, creds)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid proxy request"))?;
    let mut upstream = connect_upstream_proxy(creds)?;
    upstream.write_all(&rewritten)?;
    tunnel(client, upstream)
}

fn forward_direct(client: &mut TcpStream, head: &[u8], req: &ParsedRequest) -> io::Result<()> {
    let mut upstream = connect_direct(&req.host, req.port)?;
    if req.is_connect {
        client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;
    } else {
        let origin = strip_proxy_headers(head, req.origin_line.as_deref().unwrap_or("/"))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid direct request"))?;
        upstream.write_all(&origin)?;
    }
    tunnel(client.try_clone()?, upstream)
}

fn tunnel(client: TcpStream, upstream: TcpStream) -> io::Result<()> {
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
    use crate::types::MAX_DIRECT_SUFFIXES;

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

    #[test]
    fn routing_config_validates_and_normalizes_suffixes() {
        let mut routing = RoutingConfig::default();
        routing.insert_suffix("  EXAMPLE.COM ").unwrap();
        assert_eq!(routing.direct_suffixes, vec!["example.com"]);
        assert!(routing.insert_suffix("example.com").is_err());
        for bad in [
            "*.example.com",
            "example.com:443",
            "10.0.0.1",
            "127.0.0.1",
            "localhost",
            "exa_mple.com",
            "-bad.com",
            "bad-.com",
            "192.168.0.0/16",
            "",
        ] {
            assert!(routing.insert_suffix(bad).is_err(), "should reject {bad}");
        }
        for i in 0..MAX_DIRECT_SUFFIXES - 1 {
            routing.insert_suffix(&format!("d{i}.example")).unwrap();
        }
        assert_eq!(routing.direct_suffixes.len(), MAX_DIRECT_SUFFIXES);
        assert!(routing.insert_suffix("overflow.example").is_err());
        routing.remove_suffix("EXAMPLE.COM");
        assert!(!routing.direct_suffixes.contains(&"example.com".to_owned()));
    }

    #[test]
    fn routing_matches_suffix_boundaries_only() {
        let mut routing = RoutingConfig::default();
        routing.insert_suffix("example.com").unwrap();
        assert!(!routing.matches_direct("example.com")); // bypass_only by default
        routing.mode = crate::types::RoutingMode::CustomDirect;
        assert!(routing.matches_direct("example.com"));
        assert!(routing.matches_direct("A.Example.COM."));
        assert!(routing.matches_direct("a.b.example.com"));
        assert!(!routing.matches_direct("notexample.com"));
        assert!(!routing.matches_direct("example.com.evil.test"));
        assert!(!routing.matches_direct("127.0.0.1"));
        assert!(!routing.matches_direct("::1"));
        assert!(routing.is_direct_enabled());
        routing.remove_suffix("example.com");
        assert!(!routing.is_direct_enabled()); // custom_direct with empty list
        routing.insert_suffix("corp.internal").unwrap();
        assert!(routing.is_direct_enabled());
    }

    #[test]
    fn is_public_ip_rejects_private_and_reserved_ranges() {
        for ip in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "192.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "2001:2::1",
            "2002::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!is_public_ip(ip.parse().unwrap()), "should reject {ip}");
        }
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ] {
            assert!(is_public_ip(ip.parse().unwrap()), "should allow {ip}");
        }
    }

    #[test]
    fn resolve_public_addr_blocks_localhost_and_private_literals() {
        assert_eq!(
            resolve_public_addr("localhost", 80).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            resolve_public_addr("127.0.0.1", 443).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            resolve_public_addr("10.0.0.5", 443).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn parse_request_handles_connect_and_absolute_uri() {
        let connect =
            parse_request(b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com:443\r\n\r\n")
                .unwrap();
        assert_eq!(connect.host, "a.example.com");
        assert_eq!(connect.port, 443);
        assert!(connect.is_connect);
        assert_eq!(connect.origin_line, None);

        let http = parse_request(
            b"GET http://Example.COM./path?q=1 HTTP/1.1\r\nHost: Example.COM\r\n\r\n",
        )
        .unwrap();
        assert_eq!(http.host, "example.com");
        assert_eq!(http.port, 80);
        assert!(!http.is_connect);
        assert_eq!(
            http.origin_line.as_deref(),
            Some("GET /path?q=1 HTTP/1.1\r\n")
        );

        let https = parse_request(b"GET https://example.com/ HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(https.port, 443);
        assert_eq!(https.origin_line.as_deref(), Some("GET / HTTP/1.1\r\n"));
    }

    #[test]
    fn strip_proxy_headers_never_injects_auth() {
        let head = b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic Zm9yZ2Vk\r\nProxy-Connection: keep-alive\r\nAccept: */*\r\n\r\n";
        let out = strip_proxy_headers(head, "GET / HTTP/1.1\r\n").unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("GET / HTTP/1.1\r\n"));
        assert!(text.contains("Host: example.com\r\n"));
        assert!(text.contains("Accept: */*\r\n"));
        assert!(!text.contains("Zm9yZ2Vk"));
        assert!(!text.contains("Proxy-Authorization"));
        assert!(!text.contains("Proxy-Connection"));
        assert!(text.ends_with("\r\n\r\n"));
    }

    #[test]
    fn connection_permit_enforces_concurrency_limit() {
        let counter = Arc::new(AtomicUsize::new(0));
        let mut permits = Vec::new();
        for _ in 0..MAX_CONCURRENT_CONNECTIONS {
            permits.push(ConnectionPermit::try_acquire(&counter).unwrap());
        }
        assert_eq!(counter.load(Ordering::Relaxed), MAX_CONCURRENT_CONNECTIONS);
        assert!(ConnectionPermit::try_acquire(&counter).is_none());
        permits.pop();
        assert!(ConnectionPermit::try_acquire(&counter).is_some());
        drop(permits);
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn routing_updates_in_place_without_rebinding_loopback() {
        let forwarder = LocalProxyForwarder::start(ProxyCredentials {
            endpoint: "127.0.0.1".into(),
            port: 443,
            proxy_user: "cred_test".into(),
            proxy_pass: "ps_test".into(),
        })
        .unwrap();
        let addr = forwarder.addr();
        let mut routing = RoutingConfig::default();
        routing.insert_suffix("example.com").unwrap();
        routing.mode = crate::types::RoutingMode::CustomDirect;
        forwarder.update_routing(routing.clone()).unwrap();
        assert_eq!(forwarder.addr(), addr);
        assert_eq!(*forwarder.routing.read().unwrap(), routing);
    }
}
