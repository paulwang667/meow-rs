//! Proof of possession for a single personal Android invitation.
//! No Debug implementation: signed requests contain the invitation secret.
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

/// Heartbeat-only credential. The complete token, including this prefix, is hashed.
pub const HEARTBEAT_PREFIX: &str = "and-";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub endpoint_id: String,
    pub invite_code: String,
    pub agreement_version: String,
    pub terms_version: String,
    pub accepts_tos: bool,
    pub signature: String,
    /// v2 clients store this random credential encrypted before submitting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}
impl Binding {
    fn message(&self) -> Vec<u8> {
        if let Some(token) = &self.credential {
            return serde_json::to_vec(&(
                "meow/android/bind/v2",
                &self.endpoint_id,
                &self.invite_code,
                &self.agreement_version,
                &self.terms_version,
                self.accepts_tos,
                token,
            ))
            .expect("string tuple");
        }
        serde_json::to_vec(&(
            "meow/android/bind/v1",
            &self.endpoint_id,
            &self.invite_code,
            &self.agreement_version,
            &self.terms_version,
            self.accepts_tos,
        ))
        .expect("string tuple")
    }
    /// Called only after the device owner confirms both versions.
    pub fn signed(
        key: &[u8; 32],
        invite_code: &str,
        agreement_version: &str,
        terms_version: &str,
    ) -> Self {
        let signer = SigningKey::from_bytes(key);
        let mut proof = Self {
            endpoint_id: hex::encode(signer.verifying_key().to_bytes()),
            invite_code: invite_code.to_owned(),
            agreement_version: agreement_version.to_owned(),
            terms_version: terms_version.to_owned(),
            accepts_tos: true,
            signature: String::new(),
            credential: None,
        };
        proof.signature = hex::encode(signer.sign(&proof.message()).to_bytes());
        proof
    }
    #[must_use]
    pub fn with_credential(mut self, key: &[u8; 32], token: &str) -> Self {
        self.credential = Some(token.to_owned());
        self.signature = hex::encode(SigningKey::from_bytes(key).sign(&self.message()).to_bytes());
        self
    }
    pub fn verified(&self) -> bool {
        self.accepts_tos
            && self.invite_code.len() == 40
            && self.credential.as_ref().is_none_or(|v| {
                v.strip_prefix(HEARTBEAT_PREFIX)
                    .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            })
            && verify(&self.endpoint_id, &self.signature, &self.message())
    }
}

/// A stolen heartbeat credential alone cannot authorize lifecycle operations.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub endpoint_id: String,
    pub action: String,
    pub signature: String,
}

impl Command {
    fn message(&self, token: &str) -> Vec<u8> {
        serde_json::to_vec(&(
            "meow/android/device/v1",
            &self.endpoint_id,
            &self.action,
            token,
        ))
        .expect("string tuple")
    }
    pub fn signed(key: &[u8; 32], token: &str, action: &str) -> Self {
        let signer = SigningKey::from_bytes(key);
        let mut command = Self {
            endpoint_id: hex::encode(signer.verifying_key().to_bytes()),
            action: action.to_owned(),
            signature: String::new(),
        };
        command.signature = hex::encode(signer.sign(&command.message(token)).to_bytes());
        command
    }
    pub fn verified(&self, token: &str) -> bool {
        matches!(self.action.as_str(), "recover" | "unregister")
            && token.starts_with(HEARTBEAT_PREFIX)
            && verify(&self.endpoint_id, &self.signature, &self.message(token))
    }
}

fn verify(id: &str, sig: &str, message: &[u8]) -> bool {
    let mut pk = [0u8; 32];
    let mut signature = [0u8; 64];
    if hex::decode_to_slice(id, &mut pk).is_err()
        || hex::decode_to_slice(sig, &mut signature).is_err()
    {
        return false;
    }
    VerifyingKey::from_bytes(&pk).is_ok_and(|key| {
        key.verify_strict(message, &Signature::from_bytes(&signature))
            .is_ok()
    })
}
