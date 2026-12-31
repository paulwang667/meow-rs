#![cfg(unix)]
use std::{fs, os::unix::fs::PermissionsExt, process::Command};
#[test]
fn preflight_never_connects_and_rejects_insecure_config() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("edge.json");
    let input = |url: &str| {
        serde_json::json!({"version":1,"device_token":"dev-private-value",
        "edge_id":"a".repeat(64),"controller_url":url,"agreement_version":"v1","terms_version":"v2"}).to_string()
    };
    let check = || {
        let out = Command::new(env!("CARGO_BIN_EXE_meow-resident"))
            .arg("check")
            .arg(&path)
            .output()
            .unwrap();
        for bytes in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(bytes).contains("private-value"));
        }
        out
    };
    fs::write(&path, input("https://test.invalid")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!check().status.success());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let out = check();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("standby"));
    for url in [
        "http://test.invalid",
        "https://user@test.invalid",
        "https://test.invalid?token=a",
    ] {
        fs::write(&path, input(url)).unwrap();
        assert!(!check().status.success());
    }
    fs::remove_file(&path).unwrap();
    assert!(!check().status.success());
}

#[cfg(feature = "forward")]
#[test]
fn forwarding_requires_separate_explicit_authorization() {
    let root = tempfile::tempdir().unwrap();
    let cfg = root.path().join("edge.json");
    fs::write(&cfg,serde_json::json!({"version":1,"device_token":"dev-test","controller_url":"https://test.invalid",
        "terms_version":"1","agreement_version":"1","edge_id":"a".repeat(64)}).to_string()).unwrap();
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o600)).unwrap();
    let res = Command::new(env!("CARGO_BIN_EXE_meow-resident"))
        .arg("check-forward")
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(!res.status.success());
    assert!(String::from_utf8_lossy(&res.stderr).contains("forwarding disabled"));
}

#[cfg(feature = "forward")]
#[test]
fn approval_is_pinned_to_key_gateway_and_public_target() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let key = dir.join("edge.key");
    let edge_id = meow_iroh::ensure_edge_identity(&key).unwrap();
    let gateway_id = meow_iroh::ensure_edge_identity(&dir.join("other.key")).unwrap();
    for name in ["enabled", "forward.enabled"] {
        fs::write(dir.join(name), "").unwrap();
    }
    let cfg = dir.join("edge.json");
    let approval = dir.join("forward.json");
    let write = |path: &std::path::Path, v: &serde_json::Value| {
        fs::write(path, v.to_string()).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    };
    write(
        &cfg,
        &serde_json::json!({"version":1,"device_token":"dev-enrolled","controller_url":"https://test.invalid",
        "terms_version":"v1","agreement_version":"v2","edge_id":edge_id,"gateway_id":gateway_id,"key_path":key,
        "owner_id":"one","subject_id":"two","relay_urls":[],"report_token":""}),
    );
    let grant = serde_json::json!({"gateway":"1.1.1.1:443","target":"1.0.0.1:443","admission":"local-test-only",
        "edge_id":edge_id,"gateway_id":gateway_id,"owner_approved":true});
    let check = |v: &serde_json::Value| {
        write(&approval, v);
        Command::new(env!("CARGO_BIN_EXE_meow-resident"))
            .arg("check-forward")
            .arg(&cfg)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(check(&grant));
    for (field, value) in [
        ("owner_approved", serde_json::json!(false)),
        ("target", serde_json::json!("192.168.1.2:443")),
        ("target", serde_json::json!("1.0.0.1:22")),
        ("gateway_id", serde_json::json!("x")),
        ("edge_id", serde_json::json!("x")),
    ] {
        let mut bad = grant.clone();
        bad[field] = value;
        assert!(!check(&bad));
    }
    fs::remove_file(&key).unwrap();
    assert!(!check(&grant));
    assert!(!key.exists());
}
