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

use std::net::{IpAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
        Self::parse_url(&self.url)
    }

    fn parse_url(url: &str) -> Option<(String, u16, String)> {
        let rest = url.strip_prefix("http://")?;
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

    /// Blocking variant for the dedicated egress-report OS thread (P3).
    pub fn probe_blocking(&self) -> Option<String> {
        use std::io::{Read as _, Write as _};
        let (host, port, path) = self.parse()?;
        let mut stream = TcpStream::connect((host.as_str(), port)).ok()?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: meow-iroh-edge/1\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).ok()?;
        let mut buf = Vec::with_capacity(256);
        stream.read_to_end(&mut buf).ok()?;
        let text = String::from_utf8_lossy(&buf);
        let body = text
            .split_once("\r\n\r\n")
            .map_or(text.as_ref(), |(_, b)| b)
            .trim();
        let ip = body.lines().next().unwrap_or("").trim();
        ip.parse::<IpAddr>().ok().map(|_| ip.to_owned())
    }
}

#[async_trait]
impl EgressProbe for HttpEgressProbe {
    async fn probe(&self) -> Option<String> {
        let (host, port, path) = self.parse()?;
        let fut = async {
            let mut stream = tokio::net::TcpStream::connect((host.as_str(), port))
                .await
                .ok()?;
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

/// P3: automatic edge egress reporting to the controller's compliance API
/// (`POST /api/v1/billing/ingest/edges/{edge_id}/egress`), using a per-edge
/// token issued at join. Runs on a dedicated OS thread with `reqwest::blocking`
/// so it never touches a Tokio worker.
#[derive(Debug, Clone)]
pub struct EgressReportConfig {
    pub controller_url: String,
    pub edge_id: String,
    pub token: String,
    pub probe_url: String,
    pub interval: Duration,
    pub ca_cert_pem: Option<String>,
}

impl EgressReportConfig {
    pub fn validate(&self) -> Result<(), String> {
        let valid_url = self
            .controller_url
            .strip_prefix("https://")
            .or_else(|| self.controller_url.strip_prefix("http://"))
            .is_some_and(|rest| !rest.is_empty() && !rest.chars().any(char::is_whitespace));
        if !valid_url {
            return Err("egress report controller_url must be http(s)://...".into());
        }
        if self.edge_id.len() != 64
            || !self
                .edge_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("egress report edge_id must be 64 lowercase hex".into());
        }
        if self.token.trim().is_empty() || self.token.chars().any(char::is_whitespace) {
            return Err("egress report token is invalid".into());
        }
        if HttpEgressProbe::parse_url(&self.probe_url).is_none() {
            return Err("egress report probe_url must be plain http://...".into());
        }
        if self.interval.is_zero() {
            return Err("egress report interval must be positive".into());
        }
        Ok(())
    }
}

/// Stop handle for the egress reporter thread.
pub struct EgressReporterGuard(Arc<AtomicBool>);

impl Drop for EgressReporterGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Spawn the P3 egress reporter. Errors are logged and never stop the edge;
/// the token is never logged and the reported IP is only logged at debug level.
pub fn spawn_egress_reporter(config: EgressReportConfig) -> Result<EgressReporterGuard, String> {
    config.validate()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let url = format!(
        "{}/api/v1/billing/ingest/edges/{}/egress",
        config.controller_url.trim_end_matches('/'),
        config.edge_id
    );
    let probe = HttpEgressProbe::new(config.probe_url);
    std::thread::Builder::new()
        .name("meow-egress-report".into())
        .spawn(move || {
            let mut builder = reqwest::blocking::Client::builder().timeout(Duration::from_secs(5));
            if let Some(pem) = &config.ca_cert_pem {
                match reqwest::Certificate::from_pem(pem.as_bytes()) {
                    Ok(cert) => builder = builder.add_root_certificate(cert),
                    Err(e) => {
                        tracing::warn!(error = %e, "iroh egress reporter: invalid CA certificate");
                        return;
                    }
                }
            }
            let Ok(client) = builder.build() else {
                tracing::warn!("iroh egress reporter: client build failed");
                return;
            };
            let mut last: Option<String> = None;
            while !stop_thread.load(Ordering::Relaxed) {
                if let Some(ip) = probe.probe_blocking() {
                    if last.as_deref() != Some(ip.as_str()) {
                        match client
                            .post(&url)
                            .bearer_auth(&config.token)
                            .json(&serde_json::json!({ "egress_ip": ip }))
                            .send()
                        {
                            Ok(resp) if resp.status().is_success() => {
                                tracing::debug!("iroh egress reporter: report accepted");
                                last = Some(ip);
                            }
                            Ok(resp) => {
                                tracing::warn!(
                                    status = %resp.status(),
                                    "iroh egress reporter: report rejected"
                                );
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "iroh egress reporter: request failed");
                            }
                        }
                    }
                }
                let step = config.interval.min(Duration::from_secs(1));
                let mut waited = Duration::ZERO;
                while waited < config.interval && !stop_thread.load(Ordering::Relaxed) {
                    std::thread::sleep(step);
                    waited += step;
                }
            }
        })
        .map_err(|e| format!("egress reporter thread spawn failed: {e}"))?;
    Ok(EgressReporterGuard(stop))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};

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

    #[test]
    fn blocking_probe_reads_plain_ip_body() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n198.51.100.9");
        });
        let probe = HttpEgressProbe::new(format!("http://{addr}/ip"));
        assert_eq!(probe.probe_blocking().as_deref(), Some("198.51.100.9"));
        server.join().unwrap();
    }

    #[test]
    fn egress_report_config_validation() {
        let valid = EgressReportConfig {
            controller_url: "https://cp.example.com:9091".into(),
            edge_id: "a".repeat(64),
            token: "rpt-1234".into(),
            probe_url: DEFAULT_EGRESS_URL.into(),
            interval: Duration::from_secs(300),
            ca_cert_pem: None,
        };
        assert!(valid.validate().is_ok());
        let mut bad = valid.clone();
        bad.controller_url = "ftp://cp.example.com".into();
        assert!(bad.validate().is_err());
        let mut bad = valid.clone();
        bad.edge_id = "short".into();
        assert!(bad.validate().is_err());
        let mut bad = valid.clone();
        bad.probe_url = "https://api.ipify.org".into();
        assert!(bad.validate().is_err());
        let mut bad = valid;
        bad.interval = Duration::ZERO;
        assert!(bad.validate().is_err());
    }
}
