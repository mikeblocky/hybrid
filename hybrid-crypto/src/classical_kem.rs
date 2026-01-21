use crate::error::Result;
use rand::rngs::OsRng;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use sha3::{Shake256, digest::{Update, ExtendableOutput, XofReader}};
use serde::{Serialize, Deserialize};

/// Classical-only KEM using X25519
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ClassicalPublicKey {
    pub x25519_pk: [u8; 32],
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ClassicalSecretKey {
    pub x25519_sk: [u8; 32],
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ClassicalCiphertext {
    pub x25519_ephemeral_pk: [u8; 32],
}

pub struct ClassicalKem;

impl ClassicalKem {
    pub fn keygen() -> Result<(ClassicalPublicKey, ClassicalSecretKey)> {
        let x25519_sk = StaticSecret::random_from_rng(OsRng);
        let x25519_pk = X25519PublicKey::from(&x25519_sk);

        Ok((
            ClassicalPublicKey {
                x25519_pk: *x25519_pk.as_bytes(),
            },
            ClassicalSecretKey {
                x25519_sk: x25519_sk.to_bytes(),
            },
        ))
    }

    pub fn encapsulate(pk: &ClassicalPublicKey) -> Result<(ClassicalCiphertext, Vec<u8>)> {
        let x25519_ephemeral_sk = EphemeralSecret::random_from_rng(OsRng);
        let x25519_ephemeral_pk = X25519PublicKey::from(&x25519_ephemeral_sk);
        
        let x25519_static_pk = X25519PublicKey::from(pk.x25519_pk);
        let x25519_ss = x25519_ephemeral_sk.diffie_hellman(&x25519_static_pk);

        // KDF
        let shared_secret = Self::kdf(x25519_ss.as_bytes());

        Ok((
            ClassicalCiphertext {
                x25519_ephemeral_pk: *x25519_ephemeral_pk.as_bytes(),
            },
            shared_secret,
        ))
    }

    pub fn decapsulate(ct: &ClassicalCiphertext, sk: &ClassicalSecretKey) -> Result<Vec<u8>> {
        let x25519_sk = StaticSecret::from(sk.x25519_sk);
        let x25519_ephemeral_pk = X25519PublicKey::from(ct.x25519_ephemeral_pk);
        
        let x25519_ss = x25519_sk.diffie_hellman(&x25519_ephemeral_pk);

        Ok(Self::kdf(x25519_ss.as_bytes()))
    }

    fn kdf(x25519_ss: &[u8]) -> Vec<u8> {
        let mut hasher = Shake256::default();
        hasher.update(x25519_ss);
        
        let mut reader = hasher.finalize_xof();
        let mut output = vec![0u8; 32];
        reader.read(&mut output);
        output
    }
}
