// Compact key serialization - encodes raw bytes as Base64 strings
// This avoids the inefficient JSON array representation

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Serialize, Deserialize};
use crate::kem::{HybridPublicKey, ClassicalPublicKey};
use crate::sig::{HybridSigPublicKey, ClassicalSigPublicKey};

/// Compact public key for KEM - Base64 encoded
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CompactKemPublicKey {
    pub kyber_pk: String,  // Base64 encoded Kyber public key (1184 bytes → ~1580 chars)
    pub x25519_pk: String, // Base64 encoded X25519 public key (32 bytes → 44 chars)
}



/// Compact verifying key for signatures - Base64 encoded
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CompactSigPublicKey {
    pub dilithium_pk: String, // Base64 encoded Dilithium public key
    pub ed25519_pk: String,   // Base64 encoded Ed25519 public key
}



/// Classical compact public key - Base64 encoded
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CompactClassicalKemPublicKey {
    pub x25519_pk: String,
}



/// Classical compact verifying key - Base64 encoded
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CompactClassicalSigPublicKey {
    pub ed25519_pk: String,
}



// Conversion implementations for Hybrid keys
impl From<&HybridPublicKey> for CompactKemPublicKey {
    fn from(key: &HybridPublicKey) -> Self {
        Self {
            kyber_pk: BASE64.encode(&key.kyber_pk),
            x25519_pk: BASE64.encode(&key.x25519_pk),
        }
    }
}



impl From<&HybridSigPublicKey> for CompactSigPublicKey {
    fn from(key: &HybridSigPublicKey) -> Self {
        Self {
            dilithium_pk: BASE64.encode(&key.dilithium_pk),
            ed25519_pk: BASE64.encode(&key.ed25519_pk),
        }
    }
}



// Conversion implementations for Classical keys
impl From<&ClassicalPublicKey> for CompactClassicalKemPublicKey {
    fn from(key: &ClassicalPublicKey) -> Self {
        Self {
            x25519_pk: BASE64.encode(&key.x25519_pk),
        }
    }
}



impl From<&ClassicalSigPublicKey> for CompactClassicalSigPublicKey {
    fn from(key: &ClassicalSigPublicKey) -> Self {
        Self {
            ed25519_pk: BASE64.encode(&key.ed25519_pk),
        }
    }
}



// Decoding functions - convert Base64 back to raw keys
impl CompactKemPublicKey {
    pub fn decode(&self) -> Result<HybridPublicKey, base64::DecodeError> {
        Ok(HybridPublicKey {
            kyber_pk: BASE64.decode(&self.kyber_pk)?,
            x25519_pk: BASE64.decode(&self.x25519_pk)?
                .try_into()
                .map_err(|_| base64::DecodeError::InvalidLength(32))?,
        })
    }
}



impl CompactClassicalKemPublicKey {
    pub fn decode(&self) -> Result<ClassicalPublicKey, base64::DecodeError> {
        Ok(ClassicalPublicKey {
            x25519_pk: BASE64.decode(&self.x25519_pk)?
                .try_into()
                .map_err(|_| base64::DecodeError::InvalidLength(32))?,
        })
    }
}



impl CompactSigPublicKey {
    pub fn decode(&self) -> Result<HybridSigPublicKey, base64::DecodeError> {
        Ok(HybridSigPublicKey {
            dilithium_pk: BASE64.decode(&self.dilithium_pk)?,
            ed25519_pk: BASE64.decode(&self.ed25519_pk)?
                .try_into()
                .map_err(|_| base64::DecodeError::InvalidLength(32))?,
        })
    }
}



impl CompactClassicalSigPublicKey {
    pub fn decode(&self) -> Result<ClassicalSigPublicKey, base64::DecodeError> {
        Ok(ClassicalSigPublicKey {
            ed25519_pk: BASE64.decode(&self.ed25519_pk)?
                .try_into()
                .map_err(|_| base64::DecodeError::InvalidLength(32))?,
        })
    }
}


