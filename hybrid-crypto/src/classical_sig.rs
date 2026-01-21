use crate::error::{CryptoError, Result};
use ed25519_dalek::{Signer, Verifier, SigningKey, VerifyingKey, Signature as Ed25519Signature};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Serialize, Deserialize};

/// Classical-only signature using Ed25519
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ClassicalSigPublicKey {
    pub ed25519_pk: [u8; 32],
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ClassicalSigSecretKey {
    pub ed25519_sk: [u8; 32],
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ClassicalSignature {
    pub ed25519_sig: Vec<u8>,
}

pub struct ClassicalSig;

impl ClassicalSig {
    pub fn keygen() -> Result<(ClassicalSigPublicKey, ClassicalSigSecretKey)> {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        let ed25519_sk = SigningKey::from_bytes(&bytes);
        let ed25519_pk = VerifyingKey::from(&ed25519_sk);

        Ok((
            ClassicalSigPublicKey {
                ed25519_pk: *ed25519_pk.as_bytes(),
            },
            ClassicalSigSecretKey {
                ed25519_sk: ed25519_sk.to_bytes(),
            },
        ))
    }

    pub fn sign_detached(message: &[u8], sk: &ClassicalSigSecretKey) -> Result<ClassicalSignature> {
        let ed25519_sk = SigningKey::from_bytes(&sk.ed25519_sk);
        let ed25519_sig = ed25519_sk.sign(message);
        
        Ok(ClassicalSignature {
            ed25519_sig: ed25519_sig.to_bytes().to_vec(),
        })
    }

    pub fn verify(message: &[u8], sig: &ClassicalSignature, pk: &ClassicalSigPublicKey) -> Result<bool> {
        let ed25519_pk = VerifyingKey::from_bytes(&pk.ed25519_pk)
             .map_err(|_| CryptoError::InvalidKeySize)?;
        
        if sig.ed25519_sig.len() != 64 {
            return Ok(false);
        }
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&sig.ed25519_sig);
        let ed25519_sig_obj = Ed25519Signature::from_bytes(&sig_bytes);
        
        let valid = ed25519_pk.verify(message, &ed25519_sig_obj).is_ok();

        Ok(valid)
    }
}
