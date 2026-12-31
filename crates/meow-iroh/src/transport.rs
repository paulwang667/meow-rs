//! Shared QUIC transport tuning for the gateway ↔ edge link.
//!
//! iroh's default transport config caps one connection at 100 concurrent
//! bidirectional streams and tunes windows for a single 100 Mbps / 100 ms
//! flow. A residential gateway multiplexes every proxied connection of one
//! edge onto that single connection, so the default silently caps an edge at
//! 100 simultaneous tunnels. Both sides build their endpoint with
//! [`transport_config`] so the limit is raised consistently, the aggregate
//! receive window is explicitly bounded (protecting the residential host's
//! memory), and unidirectional control streams stay tight.

use iroh::endpoint::{QuicTransportConfig, VarInt};

const _: () = assert!(
    DEFAULT_MAX_BIDI_STREAMS > 100,
    "default must exceed iroh's 100-stream cap"
);
const _: () = assert!(
    MAX_UNI_STREAMS >= 2,
    "HELLO plus egress updates need uni streams"
);
const _: () = assert!(RECEIVE_WINDOW_BYTES >= 8 * 1024 * 1024);

/// Default concurrent bidirectional streams per gateway ↔ edge connection.
/// Also the default per-edge admission cap (`EdgeConfig::max_streams`).
pub const DEFAULT_MAX_BIDI_STREAMS: usize = 256;

/// Hard upper bound accepted from configuration. Keeps a typo from asking the
/// residential host for an unbounded number of concurrent streams.
pub const MAX_BIDI_STREAMS_LIMIT: usize = 8_192;

/// Concurrent unidirectional streams allowed on one connection. Only the
/// edge's HELLO / egress-update control streams use them.
pub const MAX_UNI_STREAMS: usize = 32;

/// Aggregate QUIC receive window per connection (32 MiB). Bounds how much
/// unread data the residential host buffers across all concurrent streams.
pub const RECEIVE_WINDOW_BYTES: u64 = 32 * 1024 * 1024;

/// Extra QUIC stream credit above the edge's admission cap. Without headroom
/// the gateway's `open_bi()` would stall waiting for credit at the cap instead
/// of reaching the edge and receiving `REPLY_BUSY`.
pub const EDGE_STREAM_HEADROOM: usize = 16;

/// Gateway env override for the connection's bidirectional stream limit.
pub const GATEWAY_MAX_STREAMS_ENV: &str = "MEOW_IROH_MAX_STREAMS";

/// Edge env override for the per-edge stream admission cap and transport.
pub const EDGE_MAX_STREAMS_ENV: &str = "MEOW_EDGE_MAX_STREAMS";

/// Validate a configured maximum stream count.
pub fn validate_max_streams(value: usize) -> Result<usize, String> {
    if value == 0 || value > MAX_BIDI_STREAMS_LIMIT {
        return Err(format!(
            "max streams must be between 1 and {MAX_BIDI_STREAMS_LIMIT}, got {value}"
        ));
    }
    Ok(value)
}

/// Parse a configured maximum stream count from text (CLI/env/JSON string).
pub fn parse_max_streams(raw: &str) -> Result<usize, String> {
    let trimmed = raw.trim();
    let value: usize = trimmed.parse().map_err(|_| {
        format!("invalid max streams '{raw}': expected an integer between 1 and {MAX_BIDI_STREAMS_LIMIT}")
    })?;
    validate_max_streams(value)
}

/// Read an optional stream cap from `var`. Empty or unset means "use default".
pub fn max_streams_from_env(var: &str) -> Result<Option<usize>, String> {
    match std::env::var(var) {
        Ok(raw) if !raw.trim().is_empty() => parse_max_streams(&raw).map(Some),
        _ => Ok(None),
    }
}

/// Build the shared QUIC transport config for the gateway and edge endpoints.
pub fn transport_config(max_bidi_streams: usize) -> QuicTransportConfig {
    with_window(max_bidi_streams, RECEIVE_WINDOW_BYTES)
}

pub(crate) fn resident_transport() -> QuicTransportConfig {
    with_window(8 + EDGE_STREAM_HEADROOM, 2 * 1024 * 1024)
}

fn with_window(max_bidi_streams: usize, window: u64) -> QuicTransportConfig {
    let max_bidi = max_bidi_streams.clamp(1, MAX_BIDI_STREAMS_LIMIT) as u32;
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(max_bidi))
        .max_concurrent_uni_streams(VarInt::from_u32(MAX_UNI_STREAMS as u32))
        .receive_window(VarInt::from_u64(window).expect("receive window fits in a QUIC VarInt"))
        .build()
}

/// Edge endpoint transport config: admits up to `max_admitted_streams` active
/// data streams with [`EDGE_STREAM_HEADROOM`] extra credit so overflow streams
/// still reach the admission gate and get a fast `REPLY_BUSY` refusal.
pub fn edge_transport_config(max_admitted_streams: usize) -> QuicTransportConfig {
    let limit = MAX_BIDI_STREAMS_LIMIT.saturating_sub(EDGE_STREAM_HEADROOM);
    let admitted = max_admitted_streams.clamp(1, limit);
    transport_config(admitted.saturating_add(EDGE_STREAM_HEADROOM))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_validate_max_streams() {
        assert_eq!(parse_max_streams("256").unwrap(), 256);
        assert_eq!(parse_max_streams(" 1 ").unwrap(), 1);
        assert_eq!(
            parse_max_streams(&MAX_BIDI_STREAMS_LIMIT.to_string()).unwrap(),
            MAX_BIDI_STREAMS_LIMIT
        );
        assert!(parse_max_streams("0").is_err());
        assert!(parse_max_streams("-4").is_err());
        assert!(parse_max_streams("abc").is_err());
        assert!(parse_max_streams(&(MAX_BIDI_STREAMS_LIMIT + 1).to_string()).is_err());
    }

    #[test]
    fn transport_config_builds_for_valid_values() {
        let _ = transport_config(DEFAULT_MAX_BIDI_STREAMS);
        let _ = transport_config(1);
        let _ = transport_config(MAX_BIDI_STREAMS_LIMIT);
        // Defensive clamp keeps a zero value from locking the endpoint out.
        let _ = transport_config(0);
    }
}
