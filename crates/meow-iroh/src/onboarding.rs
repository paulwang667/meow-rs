//! P3 one-step edge onboarding client (spec
//! `docs/specs/edge-onboarding-plan.md`).
//!
//! Turns a single invite code / QR URL into a durable local `edge.json` that
//! `meow iroh-edge --config <path>` can run with zero other flags: generates
//! the identity key, calls the controller's public join endpoint, stores the
//! per-edge egress report token (0600) and configures automatic egress
//! reporting.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::edge::{endpoint_id_from_key, load_or_create_secret, EdgeConfig};
use crate::egress::{EgressReportConfig, DEFAULT_EGRESS_URL};
use crate::gateway::parse_endpoint_id;

pub const EDGE_CONFIG_VERSION: u32 = 1;
pub const DEFAULT_JOIN_EGRESS_INTERVAL: Duration = Duration::from_secs(300);

/// Durable local configuration produced by `meow iroh-join`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeConfigFile {
    pub version: u32,
    pub gateway_id: String,
    pub key_path: PathBuf,
    pub relay_urls: Vec<String>,
    pub controller_url: String,
    pub edge_id: String,
    pub report_token: String,
    /// Legacy read-only wallet token for the desktop GUI (rotated on rejoin).
    #[serde(default)]
    pub wallet_token: String,
    /// Per-device credential issued on join; preferred over `wallet_token`.
    #[serde(default)]
    pub device_token: String,
    pub owner_id: String,
    pub subject_id: String,
    pub agreement_version: String,
    pub terms_version: String,
    #[serde(default)]
    pub egress_probe_url: Option<String>,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
    #[serde(default)]
    pub tos_url: Option<String>,
    #[serde(default)]
    pub consent_text: Option<String>,
    /// Optional per-edge stream admission cap (1..=8192). Omitted keeps the
    /// default (256), matching the QUIC transport stream limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_streams: Option<usize>,
}

/// Parse either a full QR URL (`https://cp.example.com/join/inv-...`) or a
/// bare `inv-...` code with an explicit `--controller` base URL.
pub fn parse_invite_arg(
    invite: &str,
    controller_override: Option<&str>,
) -> Result<(String, String), String> {
    let invite = invite.trim();
    if invite.starts_with("https://") || invite.starts_with("http://") {
        let (base, tail) = invite
            .rsplit_once("/join/")
            .ok_or("invite URL must contain /join/<invite_code>")?;
        let code = tail.trim_end_matches('/');
        if !code.starts_with("inv-") || code.len() != 40 {
            return Err("invite URL contains an invalid invite code".into());
        }
        if controller_override.is_some_and(|c| c.trim_end_matches('/') != base) {
            return Err("controller URL does not match invite URL".into());
        }
        return Ok((base.to_owned(), code.to_owned()));
    }
    if !invite.starts_with("inv-") || invite.len() != 40 {
        return Err("invite code must be inv-<36 hex characters>".into());
    }
    let base = controller_override
        .map_or("", str::trim)
        .trim_end_matches('/');
    if !base.starts_with("https://") && !base.starts_with("http://") {
        return Err("--controller <https://...> is required for a bare invite code".into());
    }
    Ok((base.to_owned(), invite.to_owned()))
}

/// Call `POST /api/v1/billing/join` on the controller with the locally derived
/// EndpointId and an optional observed egress IP. Never logs secrets.
pub fn join_invite(
    controller_url: &str,
    invite_code: &str,
    endpoint_id: &str,
    egress_ip: Option<&str>,
    owner_consent: &str,
    ca_cert_pem: Option<&str>,
) -> Result<Value, String> {
    let mut builder = reqwest::blocking::Client::builder().timeout(Duration::from_secs(10));
    if let Some(pem) = ca_cert_pem {
        let cert = reqwest::Certificate::from_pem(pem.as_bytes())
            .map_err(|e| format!("invalid CA certificate: {e}"))?;
        builder = builder.add_root_certificate(cert);
    }
    let client = builder
        .build()
        .map_err(|e| format!("http client build failed: {e}"))?;
    let mut body = serde_json::json!({
        "invite_code": invite_code,
        "endpoint_id": endpoint_id,
        "owner_consent": owner_consent,
        "accepts_tos": true,
    });
    if let Some(ip) = egress_ip {
        body["egress_ip"] = Value::String(ip.to_owned());
    }
    let url = format!(
        "{}/api/v1/billing/join",
        controller_url.trim_end_matches('/')
    );
    let response = client
        .post(&url)
        .json(&body)
        .send()
        .map_err(|e| format!("join request failed: {e}"))?;
    let status = response.status();
    let text = response
        .text()
        .map_err(|e| format!("join response read failed: {e}"))?;
    if !status.is_success() {
        let code = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_owned))
            .unwrap_or_else(|| status.as_u16().to_string());
        return Err(format!("join rejected: {code}"));
    }
    serde_json::from_str(&text).map_err(|e| format!("invalid join response: {e}"))
}

pub fn save_edge_config_file(path: &Path, cfg: &EdgeConfigFile) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("cannot create edge config dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let body = serde_json::to_vec_pretty(cfg)
        .map_err(|e| format!("edge config serialization failed: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    let mut options = fs::OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp)
        .map_err(|e| format!("edge config open failed: {e}"))?;
    file.write_all(&body)
        .map_err(|e| format!("edge config write failed: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("edge config fsync failed: {e}"))?;
    drop(file);
    fs::rename(&tmp, path).map_err(|e| format!("edge config rename failed: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn load_edge_config_file(path: &Path) -> Result<EdgeConfigFile, String> {
    let bytes = fs::read(path).map_err(|e| format!("cannot read edge config: {e}"))?;
    let cfg: EdgeConfigFile =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid edge config: {e}"))?;
    if cfg.version != EDGE_CONFIG_VERSION {
        return Err(format!("unsupported edge config version {}", cfg.version));
    }
    Ok(cfg)
}

/// Build a runtime `EdgeConfig` from the durable join result.
pub fn edge_config_from_file(
    cfg: &EdgeConfigFile,
    owner_consent: &str,
) -> Result<EdgeConfig, String> {
    let gateway = parse_endpoint_id(&cfg.gateway_id)
        .map_err(|e| format!("invalid gateway_id in edge config: {e}"))?;
    let mut edge = EdgeConfig::new(cfg.key_path.clone(), gateway);
    edge.relay_urls = cfg.relay_urls.clone();
    edge.owner_consent = Some(owner_consent.to_owned());
    edge.accepts_tos = true;
    edge.compliance_required = true;
    edge.egress_probe_url = Some(
        cfg.egress_probe_url
            .clone()
            .unwrap_or_else(|| DEFAULT_EGRESS_URL.to_owned()),
    );
    edge.egress_report = Some(EgressReportConfig {
        controller_url: cfg.controller_url.clone(),
        edge_id: cfg.edge_id.clone(),
        token: cfg.report_token.clone(),
        probe_url: edge
            .egress_probe_url
            .clone()
            .unwrap_or_else(|| DEFAULT_EGRESS_URL.to_owned()),
        interval: DEFAULT_JOIN_EGRESS_INTERVAL,
        ca_cert_pem: cfg.ca_cert_pem.clone(),
    });
    if let Some(max_streams) = cfg.max_streams {
        edge.max_streams = crate::transport::validate_max_streams(max_streams)
            .map_err(|e| format!("invalid max_streams in edge config: {e}"))?;
    }
    Ok(edge)
}

/// Ensure the local key exists and return its full EndpointId.
pub fn ensure_edge_identity(key_path: &Path) -> Result<String, String> {
    load_or_create_secret(key_path).map_err(|e| format!("edge key load failed: {e}"))?;
    endpoint_id_from_key(key_path)
        .map(|id| id.to_string())
        .map_err(|e| format!("endpoint id resolve failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_invite_url_and_bare_code() {
        let (base, code) = parse_invite_arg(
            "https://cp.example.com:9091/join/inv-0123456789abcdef0123456789abcdef0123",
            None,
        )
        .unwrap();
        assert_eq!(base, "https://cp.example.com:9091");
        assert_eq!(code, "inv-0123456789abcdef0123456789abcdef0123");
        let (base, code) = parse_invite_arg(
            "inv-0123456789abcdef0123456789abcdef0123",
            Some("https://cp.example.com:9091/"),
        )
        .unwrap();
        assert_eq!(base, "https://cp.example.com:9091");
        assert_eq!(code, "inv-0123456789abcdef0123456789abcdef0123");
        assert!(parse_invite_arg("inv-bad", None).is_err());
        assert!(parse_invite_arg(
            "https://other.example.com/join/inv-0123456789abcdef0123456789abcdef0123",
            Some("https://cp.example.com")
        )
        .is_err());
    }

    #[test]
    fn saves_and_loads_edge_config_with_0600() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = EdgeConfigFile {
            version: EDGE_CONFIG_VERSION,
            gateway_id: "a".repeat(64),
            key_path: dir.path().join("edge.key"),
            relay_urls: vec!["https://relay.example.com".into()],
            controller_url: "https://cp.example.com".into(),
            edge_id: "b".repeat(64),
            report_token: "rpt-1234".into(),
            wallet_token: "wlt-1234".into(),
            device_token: "dev-1234".into(),
            owner_id: "owner-a".into(),
            subject_id: "subject-a".into(),
            agreement_version: "residential-edge-v1".into(),
            terms_version: "residential-use-v1".into(),
            egress_probe_url: None,
            ca_cert_pem: None,
            tos_url: None,
            consent_text: None,
            max_streams: None,
        };
        let path = dir.path().join("edge.json");
        save_edge_config_file(&path, &cfg).unwrap();
        let loaded = load_edge_config_file(&path).unwrap();
        assert_eq!(loaded.edge_id, "b".repeat(64));
        assert_eq!(loaded.report_token, "rpt-1234");
        assert_eq!(loaded.wallet_token, "wlt-1234");
        assert_eq!(loaded.device_token, "dev-1234");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let runtime = edge_config_from_file(&loaded, "self-owned").unwrap();
        assert!(runtime.compliance_required);
        assert!(runtime.egress_report.is_some());
        assert_eq!(
            runtime.max_streams,
            crate::transport::DEFAULT_MAX_BIDI_STREAMS
        );
    }

    #[test]
    fn edge_config_file_applies_and_validates_max_streams() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = EdgeConfigFile {
            version: EDGE_CONFIG_VERSION,
            gateway_id: "a".repeat(64),
            key_path: dir.path().join("edge.key"),
            relay_urls: Vec::new(),
            controller_url: "https://cp.example.com".into(),
            edge_id: "b".repeat(64),
            report_token: "rpt-1234".into(),
            wallet_token: String::new(),
            device_token: String::new(),
            owner_id: "owner-a".into(),
            subject_id: "subject-a".into(),
            agreement_version: "residential-edge-v1".into(),
            terms_version: "residential-use-v1".into(),
            egress_probe_url: None,
            ca_cert_pem: None,
            tos_url: None,
            consent_text: None,
            max_streams: Some(48),
        };
        let runtime = edge_config_from_file(&cfg, "self-owned").unwrap();
        assert_eq!(runtime.max_streams, 48);

        // Older edge.json files without the field still load (serde default).
        let path = dir.path().join("legacy.json");
        let mut raw = serde_json::to_value(&cfg).unwrap();
        raw.as_object_mut().unwrap().remove("max_streams");
        raw.as_object_mut().unwrap().remove("device_token");
        fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
        let loaded = load_edge_config_file(&path).unwrap();
        assert_eq!(loaded.max_streams, None);
        assert_eq!(loaded.device_token, "");

        cfg.max_streams = Some(0);
        assert!(edge_config_from_file(&cfg, "self-owned").is_err());
        cfg.max_streams = Some(crate::transport::MAX_BIDI_STREAMS_LIMIT + 1);
        assert!(edge_config_from_file(&cfg, "self-owned").is_err());
    }

    #[test]
    fn ensure_edge_identity_is_stable() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("edge.key");
        let a = ensure_edge_identity(&key).unwrap();
        let b = ensure_edge_identity(&key).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }
}
