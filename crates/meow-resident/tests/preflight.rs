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
