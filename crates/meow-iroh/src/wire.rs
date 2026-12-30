//! Wire protocol for the `meow-edge/1` ALPN.
//!
//! Two frame kinds ride on one bidirectional QUIC stream. The gateway always
//! opens the stream and writes first (QUIC streams are lazy — the peer only
//! learns the stream exists on the first byte).
//!
//! OPEN header (gateway → edge), fixed 22-byte prefix + variable addr:
//! ```text
//! ver(1) | addr_type(1) | addr_len(2, BE) | addr(addr_len) | port(2, BE) | trace_id(16) | flags(1)
//! ```
//! `addr_type`: 0 = domain (UTF-8, no trailing dot), 1 = IPv4 (4 bytes),
//! 2 = IPv6 (16 bytes). `addr_len` is the byte length of `addr`.
//!
//! REPLY header (edge → gateway), fixed 3 bytes + variable message:
//! ```text
//! code(1) | msg_len(2, BE) | msg(msg_len)
//! ```
//! `code` 0 = ok, 1 = ACL denied, 2 = dial failed, 3 = bad request, 4 = edge
//! busy (stream admission saturated); anything else = refused, and raw payload
//! bytes must not follow. After an ok reply the stream carries raw TCP bytes
//! both ways.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const ALPN: &[u8] = b"meow-edge/1";
pub const WIRE_VERSION: u8 = 1;

pub const ADDR_DOMAIN: u8 = 0;
pub const ADDR_IPV4: u8 = 1;
pub const ADDR_IPV6: u8 = 2;

pub const REPLY_OK: u8 = 0;
pub const REPLY_ACL_DENIED: u8 = 1;
pub const REPLY_DIAL_FAILED: u8 = 2;
pub const REPLY_BAD_REQUEST: u8 = 3;
/// Edge stream admission is saturated. The gateway may retry on another edge
/// instead of treating this as a permanent refusal or a broken edge.
pub const REPLY_BUSY: u8 = 4;

/// First byte of a control (unidirectional) stream, opened by the edge. Distinct
/// from every data-stream OPEN frame, whose first byte is `WIRE_VERSION` (1), so
/// a gateway `accept_uni` loop can classify streams unambiguously.
pub const CTRL_MAGIC: u8 = 0xCB;
/// HELLO control-frame subtype.
pub const CTRL_HELLO: u8 = 1;
/// OBS-03: periodic egress-update control-frame subtype. Layout after the
/// 2-byte `CTRL_MAGIC|CTRL_EGRESS_UPDATE` header: `ip_len(1) | ip(ip_len)`.
pub const CTRL_EGRESS_UPDATE: u8 = 2;
/// Max length of an egress-IP string carried in HELLO.
const MAX_EGRESS_LEN: usize = 64;
/// Max length of the edge admission token carried in HELLO. Long enough for a
/// high-entropy token; bounded so a hostile edge cannot allocate at will.
const MAX_TOKEN_LEN: usize = 128;

const OPEN_PREFIX_LEN: usize = 4; // ver + type + addr_len(2)
const OPEN_SUFFIX_LEN: usize = 19; // port(2) + trace(16) + flags(1)
const MAX_ADDR_LEN: usize = 255; // generous: DNS names cap at 253 bytes
const MAX_REPLY_MSG: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Domain(String),
    Ipv4([u8; 4]),
    Ipv6([u8; 16]),
}

impl Target {
    pub fn addr_type(&self) -> u8 {
        match self {
            Target::Domain(_) => ADDR_DOMAIN,
            Target::Ipv4(_) => ADDR_IPV4,
            Target::Ipv6(_) => ADDR_IPV6,
        }
    }

    /// Human-readable form for logs and the ACL check.
    pub fn host(&self) -> String {
        match self {
            Target::Domain(d) => d.clone(),
            Target::Ipv4(b) => std::net::Ipv4Addr::from(*b).to_string(),
            Target::Ipv6(b) => std::net::Ipv6Addr::from(*b).to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRequest {
    pub target: Target,
    pub port: u16,
    pub trace_id: [u8; 16],
    pub flags: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenReply {
    pub code: u8,
    pub msg: String,
}

impl OpenReply {
    pub fn ok() -> Self {
        Self {
            code: REPLY_OK,
            msg: String::new(),
        }
    }
    pub fn refused(code: u8, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
        }
    }
    pub fn is_ok(&self) -> bool {
        self.code == REPLY_OK
    }
}

/// Admission + identity frame the edge sends once on a fresh unidirectional
/// stream right after connecting. Carries the edge's own observed egress IP so
/// the gateway's registry records the real exit address (spec §6.3), never the
/// tunnel peer address. `egress_ip` may be empty when the probe failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloFrame {
    pub version: u8,
    /// Edge's publicly observed egress address (IPv4/IPv6 text), or empty.
    pub egress_ip: String,
    /// Capability bitmask, including CAP_TOKEN and CAP_GEO_PILOT.
    pub capabilities: u32,
    /// Protocol version the edge expects, e.g. "meow-edge/1".
    pub proto: String,
    /// Per-edge admission token (SEC-01). The gateway never logs or stores it
    /// in cleartext: only a SHA-256 digest is kept for constant-time compare.
    /// Empty when the edge has no token configured (legacy/test mode).
    pub token: String,
}

#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsupported wire version {0}")]
    Version(u8),
    #[error("unknown address type {0}")]
    AddrType(u8),
    #[error("address too long ({0} bytes)")]
    AddrTooLong(usize),
    #[error("invalid UTF-8 in domain")]
    BadDomain,
    #[error("reply message too long ({0} bytes)")]
    ReplyTooLong(usize),
    #[error("edge refused: code={code} msg={msg}")]
    Refused { code: u8, msg: String },
    #[error("unknown control subtype {0}")]
    ControlSubtype(u8),
    #[error("bad control magic {0:#x}")]
    ControlMagic(u8),
    #[error("egress string too long ({0} bytes)")]
    EgressTooLong(usize),
    #[error("token too long ({0} bytes)")]
    TokenTooLong(usize),
}

fn addr_bytes(target: &Target) -> &[u8] {
    match target {
        Target::Domain(d) => d.as_bytes(),
        Target::Ipv4(b) => b,
        Target::Ipv6(b) => b,
    }
}

/// Serialize an OPEN frame into `out` (appended).
pub fn encode_open(req: &OpenRequest, out: &mut Vec<u8>) -> Result<(), WireError> {
    let addr = addr_bytes(&req.target);
    if addr.len() > MAX_ADDR_LEN {
        return Err(WireError::AddrTooLong(addr.len()));
    }
    out.reserve(OPEN_PREFIX_LEN + addr.len() + OPEN_SUFFIX_LEN);
    out.push(WIRE_VERSION);
    out.push(req.target.addr_type());
    out.extend_from_slice(&(addr.len() as u16).to_be_bytes());
    out.extend_from_slice(addr);
    out.extend_from_slice(&req.port.to_be_bytes());
    out.extend_from_slice(&req.trace_id);
    out.push(req.flags);
    Ok(())
}

/// Write an OPEN frame onto a stream, then flush so the peer's `accept_bi`
/// wakes up (QUIC lazy-stream requirement).
pub async fn write_open<S: AsyncWrite + Unpin>(
    stream: &mut S,
    req: &OpenRequest,
) -> Result<(), WireError> {
    let mut buf = Vec::with_capacity(64);
    encode_open(req, &mut buf)?;
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

/// Read and decode an OPEN frame from a stream.
pub async fn read_open<S: AsyncRead + Unpin>(stream: &mut S) -> Result<OpenRequest, WireError> {
    let mut prefix = [0u8; OPEN_PREFIX_LEN];
    stream.read_exact(&mut prefix).await?;
    let ver = prefix[0];
    if ver != WIRE_VERSION {
        return Err(WireError::Version(ver));
    }
    let addr_type = prefix[1];
    let addr_len = u16::from_be_bytes([prefix[2], prefix[3]]) as usize;
    if addr_len > MAX_ADDR_LEN {
        return Err(WireError::AddrTooLong(addr_len));
    }

    let mut rest = vec![0u8; addr_len + OPEN_SUFFIX_LEN];
    stream.read_exact(&mut rest).await?;
    let addr = &rest[..addr_len];
    let target = match addr_type {
        ADDR_DOMAIN => {
            let domain = std::str::from_utf8(addr).map_err(|_| WireError::BadDomain)?;
            Target::Domain(domain.to_owned())
        }
        ADDR_IPV4 => {
            let b: [u8; 4] = addr
                .try_into()
                .map_err(|_| WireError::AddrType(addr_type))?;
            Target::Ipv4(b)
        }
        ADDR_IPV6 => {
            let b: [u8; 16] = addr
                .try_into()
                .map_err(|_| WireError::AddrType(addr_type))?;
            Target::Ipv6(b)
        }
        other => return Err(WireError::AddrType(other)),
    };

    let port = u16::from_be_bytes([rest[addr_len], rest[addr_len + 1]]);
    let mut trace_id = [0u8; 16];
    trace_id.copy_from_slice(&rest[addr_len + 2..addr_len + 18]);
    let flags = rest[addr_len + 18];

    Ok(OpenRequest {
        target,
        port,
        trace_id,
        flags,
    })
}

pub fn encode_reply(reply: &OpenReply) -> Result<Vec<u8>, WireError> {
    let msg = reply.msg.as_bytes();
    if msg.len() > MAX_REPLY_MSG {
        return Err(WireError::ReplyTooLong(msg.len()));
    }
    let mut out = Vec::with_capacity(3 + msg.len());
    out.push(reply.code);
    out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    out.extend_from_slice(msg);
    Ok(out)
}

pub async fn write_reply<S: AsyncWrite + Unpin>(
    stream: &mut S,
    reply: &OpenReply,
) -> Result<(), WireError> {
    let buf = encode_reply(reply)?;
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn read_reply<S: AsyncRead + Unpin>(stream: &mut S) -> Result<OpenReply, WireError> {
    let mut head = [0u8; 3];
    stream.read_exact(&mut head).await?;
    let code = head[0];
    let msg_len = u16::from_be_bytes([head[1], head[2]]) as usize;
    if msg_len > MAX_REPLY_MSG {
        return Err(WireError::ReplyTooLong(msg_len));
    }
    let mut msg = vec![0u8; msg_len];
    stream.read_exact(&mut msg).await?;
    Ok(OpenReply {
        code,
        msg: String::from_utf8_lossy(&msg).into_owned(),
    })
}

/// Map a decoded reply into a result, used by the gateway after OPEN.
pub fn ensure_ok(reply: &OpenReply) -> Result<(), WireError> {
    if reply.is_ok() {
        Ok(())
    } else {
        Err(WireError::Refused {
            code: reply.code,
            msg: reply.msg.clone(),
        })
    }
}

/// Capability bit: the HELLO carries a non-empty admission token.
pub const CAP_TOKEN: u32 = 1 << 0;
/// Opt-in to the geo pilot. Valid only on a token-authenticated connection.
pub const CAP_GEO_PILOT: u32 = 1 << 1;

impl HelloFrame {
    /// Protocol declaration only. The gateway must also verify the token
    /// against the admission record for this exact peer.
    pub(crate) fn advertises_geo(&self) -> bool {
        let required = CAP_TOKEN | CAP_GEO_PILOT;
        self.version == WIRE_VERSION
            && self.proto.as_bytes() == ALPN
            && self.capabilities & required == required
            && !self.token.trim().is_empty()
    }
}

/// Control-frame wire layout (edge → gateway, unidirectional stream):
/// ```text
/// magic(1)=CTRL_MAGIC | subtype(1)=CTRL_HELLO | ver(1) | caps(4, BE) |
/// egress_len(1) | egress(egress_len) | proto_len(1) | proto(proto_len) |
/// token_len(1) | token(token_len)
/// ```
/// Bounded lengths keep a hostile edge from allocating unbounded memory. The
/// token is appended after `proto` (old readers stop at `proto`, so a token-
/// less field is backwards-compatible with a peer that ignores trailing bytes).
pub fn encode_hello(hello: &HelloFrame, out: &mut Vec<u8>) -> Result<(), WireError> {
    let egress = hello.egress_ip.as_bytes();
    let proto = hello.proto.as_bytes();
    let token = hello.token.as_bytes();
    if egress.len() > MAX_EGRESS_LEN {
        return Err(WireError::EgressTooLong(egress.len()));
    }
    if proto.len() > MAX_ADDR_LEN {
        return Err(WireError::AddrTooLong(proto.len()));
    }
    if token.len() > MAX_TOKEN_LEN {
        return Err(WireError::TokenTooLong(token.len()));
    }
    let capabilities = if token.is_empty() {
        hello.capabilities & !CAP_GEO_PILOT
    } else {
        hello.capabilities | CAP_TOKEN
    };
    out.push(CTRL_MAGIC);
    out.push(CTRL_HELLO);
    out.push(hello.version);
    out.extend_from_slice(&capabilities.to_be_bytes());
    out.push(egress.len() as u8);
    out.extend_from_slice(egress);
    out.push(proto.len() as u8);
    out.extend_from_slice(proto);
    out.push(token.len() as u8);
    out.extend_from_slice(token);
    Ok(())
}

/// Write a HELLO control frame onto a stream. The caller owns the stream type
/// and finishes it (a unidirectional `SendStream` needs `finish()` to signal
/// the frame is complete; a `tokio::io::duplex` in tests needs no FIN because
/// `read_hello` reads exact lengths).
pub async fn write_hello<S: AsyncWrite + Unpin>(
    stream: &mut S,
    hello: &HelloFrame,
) -> Result<(), WireError> {
    let mut buf = Vec::with_capacity(80);
    encode_hello(hello, &mut buf)?;
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

/// Read + classify a control stream opened by the edge. Checks the magic and
/// subtype before decoding the HELLO body.
pub async fn read_hello<S: AsyncRead + Unpin>(stream: &mut S) -> Result<HelloFrame, WireError> {
    let mut head = [0u8; 3];
    stream.read_exact(&mut head).await?;
    if head[0] != CTRL_MAGIC {
        return Err(WireError::ControlMagic(head[0]));
    }
    if head[1] != CTRL_HELLO {
        return Err(WireError::ControlSubtype(head[1]));
    }
    let version = head[2];
    read_hello_body(stream, version).await
}

/// Read the HELLO body after the magic + subtype + version header has been
/// consumed. Used by the gateway's control-stream dispatcher, which reads
/// the 2-byte header first to route HELLO vs egress-update frames.
pub async fn read_hello_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    version: u8,
) -> Result<HelloFrame, WireError> {
    let mut caps = [0u8; 4];
    stream.read_exact(&mut caps).await?;
    let capabilities = u32::from_be_bytes(caps);

    let mut len = [0u8; 1];
    stream.read_exact(&mut len).await?;
    let egress_len = len[0] as usize;
    if egress_len > MAX_EGRESS_LEN {
        return Err(WireError::EgressTooLong(egress_len));
    }
    let mut egress = vec![0u8; egress_len];
    stream.read_exact(&mut egress).await?;

    stream.read_exact(&mut len).await?;
    let proto_len = len[0] as usize;
    if proto_len > MAX_ADDR_LEN {
        return Err(WireError::AddrTooLong(proto_len));
    }
    let mut proto = vec![0u8; proto_len];
    stream.read_exact(&mut proto).await?;

    // Token is a trailing, optional field. A legacy frame ends right after
    // `proto`: `read` returns 0 on EOF and we treat that as "no token". Using
    // `read` (not `read_exact`) is what keeps old edges interpretable.
    let mut token_len = [0u8; 1];
    let token = if stream.read(&mut token_len).await? == 0 {
        Vec::new()
    } else {
        let token_len = token_len[0] as usize;
        if token_len > MAX_TOKEN_LEN {
            return Err(WireError::TokenTooLong(token_len));
        }
        let mut token = vec![0u8; token_len];
        stream.read_exact(&mut token).await?;
        token
    };

    Ok(HelloFrame {
        version,
        egress_ip: String::from_utf8_lossy(&egress).into_owned(),
        capabilities,
        proto: String::from_utf8_lossy(&proto).into_owned(),
        token: String::from_utf8_lossy(&token).into_owned(),
    })
}

/// OBS-03: write a periodic egress-update control frame. Same magic as HELLO
/// but a distinct subtype, so the gateway's control-stream dispatcher can
/// tell the two apart from the first two bytes.
pub async fn write_egress_update<S: AsyncWrite + Unpin>(
    stream: &mut S,
    ip: &str,
) -> Result<(), WireError> {
    let bytes = ip.as_bytes();
    if bytes.len() > MAX_EGRESS_LEN {
        return Err(WireError::EgressTooLong(bytes.len()));
    }
    let mut buf = Vec::with_capacity(3 + bytes.len());
    buf.push(CTRL_MAGIC);
    buf.push(CTRL_EGRESS_UPDATE);
    buf.push(bytes.len() as u8);
    buf.extend_from_slice(bytes);
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

/// OBS-03: classify + read a control stream's first two bytes. Returns the
/// subtype so callers can dispatch HELLO vs egress-update without consuming
/// the body of a frame they do not want to parse here.
pub async fn read_control_subtype<S: AsyncRead + Unpin>(stream: &mut S) -> Result<u8, WireError> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != CTRL_MAGIC {
        return Err(WireError::ControlMagic(head[0]));
    }
    Ok(head[1])
}

/// OBS-03: read the body of an egress-update frame (caller has already read
/// the 2-byte header via [`read_control_subtype`]).
pub async fn read_egress_update_body<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<String, WireError> {
    let mut len = [0u8; 1];
    stream.read_exact(&mut len).await?;
    let ip_len = len[0] as usize;
    if ip_len > MAX_EGRESS_LEN {
        return Err(WireError::EgressTooLong(ip_len));
    }
    let mut ip = vec![0u8; ip_len];
    stream.read_exact(&mut ip).await?;
    Ok(String::from_utf8_lossy(&ip).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn sample_req(target: Target) -> OpenRequest {
        OpenRequest {
            target,
            port: 443,
            trace_id: [
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef,
            ],
            flags: 0,
        }
    }

    #[tokio::test]
    async fn open_domain_round_trip_through_duplex() {
        let req = sample_req(Target::Domain("www.gstatic.com".into()));
        let (mut a, mut b) = tokio::io::duplex(256);
        write_open(&mut a, &req).await.unwrap();
        let got = read_open(&mut b).await.unwrap();
        assert_eq!(got, req);
    }

    #[tokio::test]
    async fn open_ipv4_ipv6_round_trip() {
        for target in [
            Target::Ipv4([203, 0, 113, 7]),
            Target::Ipv6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        ] {
            let req = sample_req(target);
            let (mut a, mut b) = tokio::io::duplex(256);
            write_open(&mut a, &req).await.unwrap();
            assert_eq!(read_open(&mut b).await.unwrap(), req);
        }
    }

    #[tokio::test]
    async fn reply_ok_and_refused_round_trip() {
        let (mut a, mut b) = tokio::io::duplex(128);
        write_reply(&mut a, &OpenReply::ok()).await.unwrap();
        assert!(read_reply(&mut b).await.unwrap().is_ok());

        write_reply(
            &mut a,
            &OpenReply::refused(REPLY_ACL_DENIED, "private address blocked"),
        )
        .await
        .unwrap();
        let r = read_reply(&mut b).await.unwrap();
        assert_eq!(r.code, REPLY_ACL_DENIED);
        assert_eq!(r.msg, "private address blocked");
        assert!(ensure_ok(&r).is_err());
    }

    #[test]
    fn open_frame_rejects_oversize_addr() {
        let req = sample_req(Target::Domain("a".repeat(MAX_ADDR_LEN + 1)));
        let mut out = Vec::new();
        assert!(matches!(
            encode_open(&req, &mut out),
            Err(WireError::AddrTooLong(_))
        ));
    }

    #[tokio::test]
    async fn hello_round_trip() {
        let hello = HelloFrame {
            version: WIRE_VERSION,
            egress_ip: "203.0.113.42".into(),
            capabilities: 0x0102 | CAP_TOKEN,
            proto: "meow-edge/1".into(),
            token: "edge-secret-token-001".into(),
        };
        let (mut a, mut b) = tokio::io::duplex(256);
        write_hello(&mut a, &hello).await.unwrap();
        assert_eq!(read_hello(&mut b).await.unwrap(), hello);
    }

    #[tokio::test]
    async fn hello_legacy_frame_without_token_reads_as_empty() {
        // A legacy edge writes a HELLO ending at `proto` and finishes the
        // stream. The reader must treat EOF-as-no-token, not as an error.
        let legacy = HelloFrame {
            version: WIRE_VERSION,
            egress_ip: "198.51.100.7".into(),
            capabilities: 0,
            proto: "meow-edge/1".into(),
            token: String::new(),
        };
        let mut legacy_bytes = Vec::new();
        let egress = legacy.egress_ip.as_bytes();
        let proto = legacy.proto.as_bytes();
        legacy_bytes.push(CTRL_MAGIC);
        legacy_bytes.push(CTRL_HELLO);
        legacy_bytes.push(legacy.version);
        legacy_bytes.extend_from_slice(&legacy.capabilities.to_be_bytes());
        legacy_bytes.push(egress.len() as u8);
        legacy_bytes.extend_from_slice(egress);
        legacy_bytes.push(proto.len() as u8);
        legacy_bytes.extend_from_slice(proto);

        let (mut a, mut b) = tokio::io::duplex(256);
        a.write_all(&legacy_bytes).await.unwrap();
        a.shutdown().await.unwrap();
        assert_eq!(read_hello(&mut b).await.unwrap(), legacy);
    }

    #[tokio::test]
    async fn hello_with_empty_egress_round_trips() {
        let hello = HelloFrame {
            version: WIRE_VERSION,
            egress_ip: String::new(),
            capabilities: 0,
            proto: "meow-edge/1".into(),
            token: String::new(),
        };
        let (mut a, mut b) = tokio::io::duplex(256);
        write_hello(&mut a, &hello).await.unwrap();
        assert_eq!(read_hello(&mut b).await.unwrap(), hello);
    }

    #[tokio::test]
    async fn hello_rejects_bad_magic_and_oversize_egress() {
        let hello = HelloFrame {
            version: 1,
            egress_ip: "a".repeat(MAX_EGRESS_LEN + 1),
            capabilities: 0,
            proto: "meow-edge/1".into(),
            token: String::new(),
        };
        let mut out = Vec::new();
        assert!(matches!(
            encode_hello(&hello, &mut out),
            Err(WireError::EgressTooLong(_))
        ));

        let (mut a, mut b) = tokio::io::duplex(64);
        tokio::spawn(async move {
            let _ = a.write_all(&[0x00, CTRL_HELLO, WIRE_VERSION]).await;
        });
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), read_hello(&mut b)).await,
            Ok(Err(WireError::ControlMagic(_)))
        ));
    }

    #[tokio::test]
    async fn egress_update_round_trip() {
        let (mut a, mut b) = tokio::io::duplex(128);
        let writer = tokio::spawn(async move {
            write_egress_update(&mut a, "203.0.113.42").await.unwrap();
        });
        let subtype = read_control_subtype(&mut b).await.unwrap();
        assert_eq!(subtype, CTRL_EGRESS_UPDATE);
        let ip = read_egress_update_body(&mut b).await.unwrap();
        assert_eq!(ip, "203.0.113.42");
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn control_subtype_distinguishes_hello_and_update() {
        let (mut a, mut b) = tokio::io::duplex(8);
        tokio::spawn(async move {
            a.write_all(&[CTRL_MAGIC, CTRL_HELLO]).await.unwrap();
        });
        assert_eq!(read_control_subtype(&mut b).await.unwrap(), CTRL_HELLO);
    }
}
