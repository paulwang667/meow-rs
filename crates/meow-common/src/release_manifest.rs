//! Signed release manifest verification for desktop client packages and updates.
//!
//! `scripts/release/sign-release.sh` produces a canonical `release-manifest.json`
//! (schema 1) and a detached base64 Ed25519 signature `release-manifest.sig`
//! over the exact manifest bytes. Clients must pin the verifying key in code
//! (never trust a public key shipped alongside the manifest) and fail closed on
//! any canonicality, signature, digest, size or path-traversal mismatch.

use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Pinned Ed25519 verifying key for MewEdge platform releases (32 raw bytes hex).
/// Rotate together with `MEOW_RELEASE_SIGNING_KEY` in CI using a signed release.
pub const PINNED_RELEASE_PUBLIC_KEY_HEX: &str =
    "f14119d33a3d454b2bf7714c8749fd1779fb0aa58bf132c414e60bfccf555573";

const MANIFEST_SCHEMA: u32 = 1;
const RELEASE_EXTENSIONS: &[&str] = &[".tar.gz", ".zip", ".ipk", ".apk"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseFile {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    pub schema: u32,
    pub tag: Option<String>,
    pub generated_at: String,
    pub files: Vec<ReleaseFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseVerifyError {
    InvalidManifest,
    NonCanonicalManifest,
    InvalidSignature,
    WrongPublicKey,
    TagMismatch,
    InvalidArtifactEntry,
    UnsignedArtifact(String),
    MissingArtifact(String),
    DigestMismatch(String),
    SizeMismatch(String),
}

impl std::fmt::Display for ReleaseVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidManifest => write!(f, "invalid release manifest"),
            Self::NonCanonicalManifest => write!(f, "manifest is not canonical JSON"),
            Self::InvalidSignature => write!(f, "release signature verification failed"),
            Self::WrongPublicKey => write!(f, "invalid release public key"),
            Self::TagMismatch => write!(f, "release tag mismatch"),
            Self::InvalidArtifactEntry => write!(f, "invalid artifact entry"),
            Self::UnsignedArtifact(name) => write!(f, "unsigned artifact: {name}"),
            Self::MissingArtifact(name) => write!(f, "missing artifact: {name}"),
            Self::DigestMismatch(name) => write!(f, "artifact sha256 mismatch: {name}"),
            Self::SizeMismatch(name) => write!(f, "artifact size mismatch: {name}"),
        }
    }
}

impl std::error::Error for ReleaseVerifyError {}

fn canonical_json(manifest_bytes: &[u8]) -> Option<Vec<u8>> {
    let value: serde_json::Value = serde_json::from_slice(manifest_bytes).ok()?;
    let mut out = serde_json::to_vec(&value).ok()?;
    out.push(b'\n');
    Some(out)
}

fn parse_verifying_key(public_key_hex: &str) -> Option<VerifyingKey> {
    let raw: [u8; 32] = hex::decode(public_key_hex).ok()?.try_into().ok()?;
    VerifyingKey::from_bytes(&raw).ok()
}

fn validate_manifest(
    manifest: &ReleaseManifest,
    expected_tag: Option<&str>,
) -> Result<(), ReleaseVerifyError> {
    if manifest.schema != MANIFEST_SCHEMA || manifest.files.is_empty() {
        return Err(ReleaseVerifyError::InvalidManifest);
    }
    if let Some(tag) = expected_tag {
        if manifest.tag.as_deref() != Some(tag) {
            return Err(ReleaseVerifyError::TagMismatch);
        }
    }
    let names: Vec<&str> = manifest.files.iter().map(|f| f.name.as_str()).collect();
    if names.windows(2).any(|w| w[0] >= w[1]) {
        return Err(ReleaseVerifyError::InvalidArtifactEntry);
    }
    for file in &manifest.files {
        if file.name.is_empty()
            || file.name.starts_with('/')
            || file
                .name
                .split('/')
                .any(|seg| seg == ".." || seg.is_empty())
            || file.sha256.len() != 64
            || !file
                .sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(ReleaseVerifyError::InvalidArtifactEntry);
        }
    }
    Ok(())
}

/// Verify the canonical manifest, Ed25519 signature and structural invariants.
pub fn verify_manifest(
    manifest_bytes: &[u8],
    signature_base64: &str,
    public_key_hex: &str,
    expected_tag: Option<&str>,
) -> Result<ReleaseManifest, ReleaseVerifyError> {
    if canonical_json(manifest_bytes).as_deref() != Some(manifest_bytes) {
        return Err(ReleaseVerifyError::NonCanonicalManifest);
    }
    let key = parse_verifying_key(public_key_hex).ok_or(ReleaseVerifyError::WrongPublicKey)?;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(signature_base64.trim())
        .map_err(|_| ReleaseVerifyError::InvalidSignature)?;
    let signature =
        Signature::from_slice(&sig_bytes).map_err(|_| ReleaseVerifyError::InvalidSignature)?;
    key.verify_strict(manifest_bytes, &signature)
        .map_err(|_| ReleaseVerifyError::InvalidSignature)?;
    let manifest: ReleaseManifest =
        serde_json::from_slice(manifest_bytes).map_err(|_| ReleaseVerifyError::InvalidManifest)?;
    validate_manifest(&manifest, expected_tag)?;
    Ok(manifest)
}

/// Verify using the pinned platform release key (fail closed in clients).
pub fn verify_pinned_manifest(
    manifest_bytes: &[u8],
    signature_base64: &str,
    expected_tag: Option<&str>,
) -> Result<ReleaseManifest, ReleaseVerifyError> {
    verify_manifest(
        manifest_bytes,
        signature_base64,
        PINNED_RELEASE_PUBLIC_KEY_HEX,
        expected_tag,
    )
}

/// Verify one artifact payload against its manifest entry.
pub fn verify_artifact(file: &ReleaseFile, payload: &[u8]) -> Result<(), ReleaseVerifyError> {
    if payload.len() as u64 != file.size {
        return Err(ReleaseVerifyError::SizeMismatch(file.name.clone()));
    }
    let digest = hex::encode(Sha256::digest(payload));
    if digest != file.sha256 {
        return Err(ReleaseVerifyError::DigestMismatch(file.name.clone()));
    }
    Ok(())
}

/// Return true when a filename is a release artifact covered by the manifest.
pub fn is_release_artifact(name: &str) -> bool {
    RELEASE_EXTENSIONS.iter().any(|ext| name.ends_with(ext))
}

/// Verify a complete directory against a verified manifest.
pub fn verify_release_dir(
    root: &std::path::Path,
    manifest: &ReleaseManifest,
) -> Result<(), ReleaseVerifyError> {
    for file in &manifest.files {
        let path = root.join(&file.name);
        let payload = std::fs::read(&path)
            .map_err(|_| ReleaseVerifyError::MissingArtifact(file.name.clone()))?;
        verify_artifact(file, &payload)?;
    }
    for entry in std::fs::read_dir(root).map_err(|_| ReleaseVerifyError::InvalidManifest)? {
        let entry = entry.map_err(|_| ReleaseVerifyError::InvalidManifest)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_release_artifact(&name) && !manifest.files.iter().any(|f| f.name == name) {
            return Err(ReleaseVerifyError::UnsignedArtifact(name));
        }
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            for sub in
                std::fs::read_dir(entry.path()).map_err(|_| ReleaseVerifyError::InvalidManifest)?
            {
                let sub = sub.map_err(|_| ReleaseVerifyError::InvalidManifest)?;
                let sub_name = sub.file_name().to_string_lossy().into_owned();
                let rel = format!("{name}/{sub_name}");
                if is_release_artifact(&sub_name) && !manifest.files.iter().any(|f| f.name == rel) {
                    return Err(ReleaseVerifyError::UnsignedArtifact(rel));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn sample_manifest() -> ReleaseManifest {
        ReleaseManifest {
            schema: 1,
            tag: Some("v0.30.0".into()),
            generated_at: "2026-12-24T00:00:00+00:00".into(),
            files: vec![
                ReleaseFile {
                    name: "meow-v0.30.0-macos.tar.gz".into(),
                    sha256: hex::encode(Sha256::digest(b"macos")),
                    size: 5,
                },
                ReleaseFile {
                    name: "meow-v0.30.0-windows.zip".into(),
                    sha256: hex::encode(Sha256::digest(b"windows")),
                    size: 7,
                },
            ],
        }
    }

    fn sign(manifest: &ReleaseManifest, key: &SigningKey) -> (Vec<u8>, String) {
        let bytes = canonical_json(&serde_json::to_vec(manifest).unwrap()).unwrap();
        let sig = key.sign(&bytes);
        (
            bytes,
            base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
        )
    }

    #[test]
    fn canonical_manifest_signature_verifies_and_artifacts_match() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let pub_hex = hex::encode(key.verifying_key().to_bytes());
        let manifest = sample_manifest();
        let (bytes, sig) = sign(&manifest, &key);

        let verified = verify_manifest(&bytes, &sig, &pub_hex, Some("v0.30.0")).unwrap();
        assert_eq!(verified, manifest);
        for (file, payload) in manifest
            .files
            .iter()
            .zip([b"macos".as_slice(), b"windows".as_slice()])
        {
            verify_artifact(file, payload).unwrap();
        }
        assert!(is_release_artifact("a/b.ipk"));
        assert!(!is_release_artifact("release-manifest.json"));
    }

    #[test]
    fn rejects_tampered_manifest_wrong_key_and_wrong_tag() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let other = SigningKey::from_bytes(&[8u8; 32]);
        let pub_hex = hex::encode(key.verifying_key().to_bytes());
        let other_hex = hex::encode(other.verifying_key().to_bytes());
        let (bytes, sig) = sign(&sample_manifest(), &key);

        assert_eq!(
            verify_manifest(&bytes, &sig, &other_hex, None),
            Err(ReleaseVerifyError::InvalidSignature)
        );
        assert_eq!(
            verify_manifest(&bytes, &sig, &pub_hex, Some("v0.31.0")),
            Err(ReleaseVerifyError::TagMismatch)
        );
        let mut tampered = bytes.clone();
        let pos = tampered.windows(7).position(|w| w == b"v0.30.0").unwrap();
        tampered[pos + 2] = b'9';
        assert_eq!(
            verify_manifest(&tampered, &sig, &pub_hex, None),
            Err(ReleaseVerifyError::InvalidSignature)
        );
        let mut pretty = bytes;
        pretty.insert(1, b' ');
        assert_eq!(
            verify_manifest(&pretty, &sig, &pub_hex, None),
            Err(ReleaseVerifyError::NonCanonicalManifest)
        );
    }

    #[test]
    fn rejects_unsigned_or_tampered_artifacts_in_directory() {
        let dir = tempfile::tempdir().unwrap();
        let mut manifest = sample_manifest();
        std::fs::write(dir.path().join(&manifest.files[0].name), b"macos").unwrap();
        std::fs::write(dir.path().join(&manifest.files[1].name), b"windows").unwrap();
        assert_eq!(verify_release_dir(dir.path(), &manifest), Ok(()));

        std::fs::write(dir.path().join(&manifest.files[1].name), b"wind0ws").unwrap();
        assert_eq!(
            verify_release_dir(dir.path(), &manifest),
            Err(ReleaseVerifyError::DigestMismatch(
                manifest.files[1].name.clone()
            ))
        );
        std::fs::write(dir.path().join(&manifest.files[1].name), b"windows").unwrap();
        std::fs::write(dir.path().join("extra.tar.gz"), b"evil").unwrap();
        assert_eq!(
            verify_release_dir(dir.path(), &manifest),
            Err(ReleaseVerifyError::UnsignedArtifact("extra.tar.gz".into()))
        );
        std::fs::remove_file(dir.path().join("extra.tar.gz")).unwrap();
        manifest.files[0].name = "../escape.tar.gz".into();
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let (bytes, sig) = sign(&manifest, &key);
        assert_eq!(
            verify_manifest(
                &bytes,
                &sig,
                &hex::encode(key.verifying_key().to_bytes()),
                None
            ),
            Err(ReleaseVerifyError::InvalidArtifactEntry)
        );
    }
}
