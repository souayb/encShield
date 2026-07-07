use ed25519_dalek::{Signer, SigningKey};
use security_engine::Ruleset;
use serde::Serialize;

use crate::error::{AppError, AppResult};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedRuleset {
    #[serde(flatten)]
    pub ruleset: Ruleset,
    pub signature: String,
}

pub fn current_ruleset(signing_key: &SigningKey) -> AppResult<SignedRuleset> {
    let ruleset = Ruleset::default_ruleset();

    let canonical_bytes = serde_json::to_vec(&ruleset)
        .map_err(|e| AppError::Validation(format!("failed to serialize ruleset: {e}")))?;
    let signature = signing_key.sign(&canonical_bytes);

    Ok(SignedRuleset {
        ruleset,
        signature: hex::encode(signature.to_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signature, Verifier};

    use super::*;

    #[test]
    fn signature_verifies_against_the_signing_keys_public_counterpart() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = signing_key.verifying_key();

        let signed = current_ruleset(&signing_key).unwrap();

        let canonical_bytes = serde_json::to_vec(&signed.ruleset).unwrap();
        let signature_bytes: [u8; 64] = hex::decode(&signed.signature)
            .unwrap()
            .try_into()
            .unwrap();
        let signature = Signature::from_bytes(&signature_bytes);

        assert!(verifying_key.verify(&canonical_bytes, &signature).is_ok());
    }

    #[test]
    fn signature_does_not_verify_against_a_different_key() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let other_key = SigningKey::from_bytes(&[9u8; 32]);

        let signed = current_ruleset(&signing_key).unwrap();

        let canonical_bytes = serde_json::to_vec(&signed.ruleset).unwrap();
        let signature_bytes: [u8; 64] = hex::decode(&signed.signature)
            .unwrap()
            .try_into()
            .unwrap();
        let signature = Signature::from_bytes(&signature_bytes);

        assert!(other_key
            .verifying_key()
            .verify(&canonical_bytes, &signature)
            .is_err());
    }
}
