//! Edge-side egress IP probe.
//!
//! The gateway must record the edge's REAL public IP (spec §6.3), not the
//! tunnel peer address. Each edge probes its own egress and reports it in the
//! HELLO control frame. The probe is deliberately dependency-light: a plain
//! HTTP/1.1 GET over a raw `TcpStream` to a text echo service, no TLS client
//! and no new dependency in this crate. Operators can point it at any internal
//! echo endpoint that returns the caller's IP as plain text.
//!
//! The [`EgressProbe`] trait is injectable so offline tests can return a fixed
//! address without touching the network.

use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::debug;

/// Default echo service: plain HTTP, returns the caller's IP as text.
pub const DEFAULT_EGRESS_URL: &str = "http://api.ipify.org";

/// Injectable egress probe.
#[async_trait]
pub trait EgressProbe: Send + Sync {
    /// Return this host's observed public IP as text, or `None` if the probe
    /// failed (offline, blocked, malformed reply). Must not block forever.
    async fn probe(&self) -> Option<String>;
}

/// A probe that performs a raw HTTP/1.1 GET to a text echo service.
#[derive(Debug, Clone)]
pub struct HttpEgressProbe {
    url: String,
    timeout: Duration,
}

impl HttpEgressProbe {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            timeout: Duration::from_secs(5),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Minimal `http://host[:port][/path]` parser. HTTPS is intentionally not
    /// supported here (no TLS client in this crate); operators wanting TLS can
    /// front the echo service locally.
    fn parse(&self) -> Option<(String, u16, String)> {
        let rest = self.url.strip_prefix("http://")?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().ok()?),
            None => (authority, 80),
        };
        if host.is_empty() {
            return None;
        }
        Some((host.to_owned(), port, path.to_owned()))
    }
}

#[async_trait]
impl EgressProbe for HttpEgressProbe {
    async fn probe(&self) -> Option<String> {
        let (host, port, path) = self.parse()?;
        let fut = async {
            let mut stream = TcpStream::connect((host.as_str(), port)).await.ok()?;
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: meow-iroh-edge/1\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.ok()?;
            let mut buf = Vec::with_capacity(256);
            stream.read_to_end(&mut buf).await.ok()?;
            let text = String::from_utf8_lossy(&buf);
            // Body is after the first blank line; fall back to whole text for
            // services that return a bare IP with no headers.
            let body = text
                .split_once("\r\n\r\n")
                .map_or(text.as_ref(), |(_, b)| b)
                .trim();
            let ip = body.lines().next().unwrap_or("").trim();
            if ip.parse::<IpAddr>().is_ok() {
                Some(ip.to_owned())
            } else {
                debug!(reply = %body.chars().take(80).collect::<String>(), "iroh egress probe: non-IP reply");
                None
            }
        };
        match timeout(self.timeout, fut).await {
            Ok(result) => result,
            Err(_) => {
                debug!("iroh egress probe timed out");
                None
            }
        }
    }
}

/// A probe that always returns a fixed IP — used by offline tests.
#[derive(Debug, Clone)]
pub struct StaticEgressProbe(pub String);

#[async_trait]
impl EgressProbe for StaticEgressProbe {
    async fn probe(&self) -> Option<String> {
        Some(self.0.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_url() {
        let p = HttpEgressProbe::new("http://api.ipify.org");
        assert_eq!(p.parse(), Some(("api.ipify.org".into(), 80, "/".into())));
        let p = HttpEgressProbe::new("http://127.0.0.1:18080/ip");
        assert_eq!(p.parse(), Some(("127.0.0.1".into(), 18080, "/ip".into())));
    }

    #[test]
    fn rejects_https_and_garbage() {
        assert!(HttpEgressProbe::new("https://api.ipify.org")
            .parse()
            .is_none());
        assert!(HttpEgressProbe::new("not a url").parse().is_none());
    }

    #[tokio::test]
    async fn static_probe_returns_fixed_ip() {
        let p = StaticEgressProbe("198.51.100.9".into());
        assert_eq!(p.probe().await.as_deref(), Some("198.51.100.9"));
    }
}
