#![cfg(feature = "iroh")]

use std::{fs, process::Command};

#[test]
fn launch_agent_preserves_join_consent_only_for_enrolled_devices() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("edge.json");
    let key = dir.path().join("edge.key");
    let gateway = meow_iroh::ensure_edge_identity(&key).unwrap();
    // Deliberately mismatch the key so this test always stops before networking.
    let file = serde_json::json!({
        "version": 1, "key_path": key, "gateway_id": gateway, "edge_id": "0".repeat(64),
        "relay_urls": [], "controller_url": "https://example.invalid",
        "owner_id":"test", "subject_id":"subject", "report_token":"test",
        "device_token":"dev-test", "agreement_version":"residential-edge-v1",
        "terms_version":"residential-use-v1"
    });
    for (field, error) in [
        (None, "edge identity differs from enrollment"),
        (Some("terms_version"), "owner consent is required"),
        (Some("device_token"), "owner consent is required"),
    ] {
        let mut case = file.clone();
        if let Some(field) = field {
            case[field] = "".into();
        }
        fs::write(&cfg, case.to_string()).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_meow"))
            .args(["iroh-edge", "--config"])
            .arg(&cfg)
            .env("MEOW_IROH_CONTROL_DIR", dir.path())
            .env_remove("MEOW_IROH_ACCEPTS_TOS")
            .env_remove("MEOW_IROH_OWNER_CONSENT")
            .output()
            .unwrap();
        assert!(!result.status.success());
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(stderr.contains(error), "{stderr}");
    }
}
