//! End-to-end check that `scripts/release/sign-release.sh` output is accepted by
//! both `verify-release.sh` and the pinned Rust verifier used by clients.

#![cfg(unix)]

use base64::Engine;
use std::path::PathBuf;
use std::process::Command;

fn run(cmd: &mut Command) -> std::process::Output {
    let out = cmd.output().expect("failed to spawn command");
    assert!(
        out.status.success(),
        "{} failed: {}",
        cmd.get_program().to_string_lossy(),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

#[test]
fn shell_sign_and_verify_interoperate_with_rust_verifier() {
    if Command::new("openssl").arg("version").output().is_err() {
        return;
    }
    let root = repo_root();
    let tmp = tempfile::tempdir().unwrap();
    let dist = tmp.path().join("dist");
    std::fs::create_dir(&dist).unwrap();
    std::fs::write(dist.join("meow-v0.30.0-macos-arm64.tar.gz"), b"macos-pkg").unwrap();
    std::fs::write(dist.join("meow-v0.30.0-windows-x86_64.zip"), b"windows-pkg").unwrap();
    std::fs::write(dist.join("meow-v0.30.0-linux-x86_64.tar.gz"), b"linux-pkg").unwrap();

    let key = tmp.path().join("release.key");
    let pubkey = tmp.path().join("release.pub.pem");
    run(Command::new("openssl")
        .args(["genpkey", "-algorithm", "ED25519", "-out"])
        .arg(&key));
    let key_pem = std::fs::read_to_string(&key).unwrap();
    run(Command::new("bash")
        .arg(root.join("scripts/release/sign-release.sh"))
        .env("MEOW_RELEASE_SIGNING_KEY", key_pem.trim())
        .arg("--dir")
        .arg(&dist)
        .arg("--pubkey-out")
        .arg(&pubkey)
        .arg("--tag")
        .arg("v0.30.0"));

    run(Command::new("bash")
        .arg(root.join("scripts/release/verify-release.sh"))
        .arg("--dir")
        .arg(&dist)
        .arg("--pubkey")
        .arg(&pubkey)
        .arg("--tag")
        .arg("v0.30.0"));

    let manifest_bytes = std::fs::read(dist.join("release-manifest.json")).unwrap();
    let signature = std::fs::read_to_string(dist.join("release-manifest.sig")).unwrap();
    let pub_pem = std::fs::read_to_string(&pubkey).unwrap();
    let der = base64::engine::general_purpose::STANDARD
        .decode(
            pub_pem
                .lines()
                .filter(|l| !l.starts_with("-----"))
                .collect::<String>(),
        )
        .unwrap();
    let pub_hex = hex::encode(&der[der.len() - 32..]);

    let manifest = meow_common::release_manifest::verify_manifest(
        &manifest_bytes,
        &signature,
        &pub_hex,
        Some("v0.30.0"),
    )
    .unwrap();
    assert_eq!(manifest.files.len(), 3);
    meow_common::release_manifest::verify_release_dir(&dist, &manifest).unwrap();

    // Tamper with one artifact and confirm every verifier rejects it.
    std::fs::write(dist.join("meow-v0.30.0-linux-x86_64.tar.gz"), b"evil-pkg").unwrap();
    assert!(meow_common::release_manifest::verify_release_dir(&dist, &manifest).is_err());
    let verify = Command::new("bash")
        .arg(root.join("scripts/release/verify-release.sh"))
        .arg("--dir")
        .arg(&dist)
        .arg("--pubkey")
        .arg(&pubkey)
        .output()
        .unwrap();
    assert!(!verify.status.success());
}
