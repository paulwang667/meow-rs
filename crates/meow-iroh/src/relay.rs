//! UP-02/UP-03: deployment-time relay configuration.
//!
//! iroh uses relays only to *establish* connectivity; application bytes flow
//! over the resulting QUIC connection (direct when possible, relayed when a
//! NAT/CGNAT blocks hole punching). Two deployment knobs matter here:
//!
//! - **Self-hosted relay**: a gateway/edge can be pointed at a private relay
//!   instead of the public n0 fleet, so edge discovery and handshake never
//!   leave the operator's infrastructure.
//! - **wss fallback**: a relay URL may use the `wss://` scheme, which iroh
//!   accepts and canonicalizes to `https://` for handshake signatures. This
//!   lets a relay sit behind a TLS-terminating WebSocket/CDN front that only
//!   exposes 443.
//!
//! Both are configured as a list of URLs. An empty list keeps the iroh `N0`
//! default preset; a non-empty list builds `RelayMode::custom`. Invalid URLs
//! are a hard config error (never silently fall back to a public relay).

use iroh::{RelayMode, RelayUrl};
use meow_common::{MeowError, Result};

/// Environment variable with a comma-separated list of relay URLs. Used by
/// the gateway process and as the edge agent's default when `--relay-url` is
/// not given.
pub const RELAY_URLS_ENV: &str = "MEOW_IROH_RELAY_URLS";

/// Parse and validate relay URLs. The returned mode is `Default` for an
/// empty list so callers can keep the N0 preset without a branch.
pub fn relay_mode(urls: &[String]) -> Result<RelayMode> {
    if urls.is_empty() {
        return Ok(RelayMode::Default);
    }
    let parsed = parse_relay_urls(urls)?;
    Ok(RelayMode::custom(parsed))
}

/// Validate a list of relay URLs. Both `https://` and `wss://` are allowed;
/// `http://`/`ws://` are allowed but should only be used on a trusted LAN.
pub fn parse_relay_urls(urls: &[String]) -> Result<Vec<RelayUrl>> {
    let mut out = Vec::with_capacity(urls.len());
    for raw in urls {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let url: RelayUrl = trimmed
            .parse()
            .map_err(|e| MeowError::Config(format!("invalid iroh relay URL '{trimmed}': {e}")))?;
        match url.scheme() {
            "https" | "wss" | "http" | "ws" => {}
            other => {
                return Err(MeowError::Config(format!(
                    "invalid iroh relay URL '{trimmed}': unsupported scheme '{other}'"
                )));
            }
        }
        if url.host_str().is_none() {
            return Err(MeowError::Config(format!(
                "invalid iroh relay URL '{trimmed}': missing host"
            )));
        }
        out.push(url);
    }
    Ok(out)
}

/// Read `MEOW_IROH_RELAY_URLS` (comma-separated) into a URL list.
pub fn relay_urls_from_env() -> Vec<String> {
    std::env::var(RELAY_URLS_ENV)
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_list_keeps_default_mode() {
        assert!(matches!(relay_mode(&[]).unwrap(), RelayMode::Default));
    }

    #[test]
    fn https_and_wss_relay_urls_are_accepted() {
        let urls = vec![
            "https://relay.example.com".to_owned(),
            "wss://relay-backup.example.com/bridge".to_owned(),
        ];
        let parsed = parse_relay_urls(&urls).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].as_str(), "https://relay.example.com/");
        assert_eq!(parsed[1].scheme(), "wss");
        assert!(matches!(relay_mode(&urls).unwrap(), RelayMode::Custom(_)));
    }

    #[test]
    fn invalid_scheme_and_missing_host_are_rejected() {
        assert!(parse_relay_urls(&["ftp://relay.example.com".into()]).is_err());
        assert!(parse_relay_urls(&["not a url".into()]).is_err());
    }

    #[test]
    fn blank_entries_are_ignored() {
        let urls = vec![
            String::new(),
            "  ".into(),
            "https://relay.example.com".into(),
        ];
        assert_eq!(parse_relay_urls(&urls).unwrap().len(), 1);
    }
}
