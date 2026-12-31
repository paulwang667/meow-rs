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
}
impl Binding {
    fn message(&self) -> Vec<u8> {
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
        };
        proof.signature = hex::encode(signer.sign(&proof.message()).to_bytes());
        proof
    }
    pub fn verified(&self) -> bool {
        let mut pk = [0u8; 32];
        let mut signature = [0u8; 64];
        if !self.accepts_tos
            || self.invite_code.len() != 40
            || hex::decode_to_slice(&self.endpoint_id, &mut pk).is_err()
            || hex::decode_to_slice(&self.signature, &mut signature).is_err()
        {
            return false;
        }
        VerifyingKey::from_bytes(&pk).is_ok_and(|key| {
            key.verify_strict(&self.message(), &Signature::from_bytes(&signature))
                .is_ok()
        })
    }
}
