use crate::error::{CryptoError, Result};
use fips203::{ml_kem_768, traits::{KeyGen, Encaps, Decaps, SerDes}}; 
use rand::rngs::OsRng;
use rand::RngCore; // Needed for fill_bytes
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use sha3::{Shake256, digest::{Update, ExtendableOutput, XofReader}};
use serde::{Serialize, Deserialize};

// Hybrid Public Key: Kyber Public Key + X25519 Public Key
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HybridPublicKey {
    pub kyber_pk: Vec<u8>,
    pub x25519_pk: [u8; 32],
}

// Hybrid Secret Key: Kyber Secret Key + X25519 Secret Key
#[derive(Serialize, Deserialize, Debug)]
pub struct HybridSecretKey {
    pub kyber_sk: Vec<u8>,
    pub x25519_sk: [u8; 32],
}

// Hybrid Ciphertext: Kyber Ciphertext + X25519 Public Key (Ephemeral)
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HybridCiphertext {
    pub kyber_ct: Vec<u8>,
    pub x25519_ephemeral_pk: [u8; 32],
}

pub struct HybridKem;

impl HybridKem {
    // Generate a new Hybrid Key Pair
    pub fn keygen() -> Result<(HybridPublicKey, HybridSecretKey)> {
        // Use random seed
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self::keygen_from_seed(&seed)
    }

    // Deterministic KeyGen from Seed
    pub fn keygen_from_seed(seed: &[u8]) -> Result<(HybridPublicKey, HybridSecretKey)> {
        // Expand seed to 64 bytes (32 for Kyber, 32 for X25519)
        let mut hasher = Shake256::default();
        hasher.update(b"HybridKemSeed"); // Domain separation
        hasher.update(seed);
        let mut reader = hasher.finalize_xof();
        
        let mut kyber_seed = [0u8; 32];
        reader.read(&mut kyber_seed);
        
        let mut x25519_seed = [0u8; 32];
        reader.read(&mut x25519_seed);

        // 1. Generate Kyber (ML-KEM-768) Keypair
        // Use ChaCha20Rng to make it deterministic based on seed
        use rand_chacha::ChaCha20Rng;
        use rand_chacha::rand_core::SeedableRng;
        let mut rng = ChaCha20Rng::from_seed(kyber_seed);
        
        let (kyber_pk, kyber_sk) = ml_kem_768::KG::try_keygen_with_rng(&mut rng)
            .map_err(|_| CryptoError::KeyGenerationFailed)?;

        // 2. Generate X25519 Keypair
        let x25519_sk = StaticSecret::from(x25519_seed);
        let x25519_pk = X25519PublicKey::from(&x25519_sk);

        Ok((
            HybridPublicKey {
                kyber_pk: kyber_pk.into_bytes().to_vec(),
                x25519_pk: *x25519_pk.as_bytes(),
            },
            HybridSecretKey {
                kyber_sk: kyber_sk.into_bytes().to_vec(),
                x25519_sk: x25519_sk.to_bytes(),
            },
        ))
    }

    // Encapsulate: Generate a shared secret and ciphertext for a given public key
    pub fn encapsulate(pk: &HybridPublicKey) -> Result<(HybridCiphertext, Vec<u8>)> {
        // 1. Kyber Encapsulation
        // reconstruct Kyber PK structure
        let kyber_pk = ml_kem_768::EncapsKey::try_from_bytes(pk.kyber_pk.as_slice().try_into().map_err(|_| CryptoError::InvalidKeySize)?)
            .map_err(|_| CryptoError::InvalidKeySize)?;
        
        let (kyber_ss, kyber_ct) = kyber_pk.try_encaps()
            .map_err(|_| CryptoError::EncryptionFailed)?;

        // 2. X25519 Ephemeral Key 
        let x25519_ephemeral_sk = EphemeralSecret::random_from_rng(OsRng);
        let x25519_ephemeral_pk = X25519PublicKey::from(&x25519_ephemeral_sk);
        
        let x25519_static_pk = X25519PublicKey::from(pk.x25519_pk);
        let x25519_ss = x25519_ephemeral_sk.diffie_hellman(&x25519_static_pk);

        // 3. Combine Shared Secrets (KDF)
        // kyber_ss is a SharedSecretKey struct. Use into_bytes() from SerDes trait.
        // into_bytes returns ByteArray which is [u8; 32].
        let kyber_ss_bytes = kyber_ss.into_bytes();
        let shared_secret = Self::kdf(&kyber_ss_bytes, x25519_ss.as_bytes());

        Ok((
            HybridCiphertext {
                kyber_ct: kyber_ct.into_bytes().to_vec(),
                x25519_ephemeral_pk: *x25519_ephemeral_pk.as_bytes(),
            },
            shared_secret,
        ))
    }

    // Decapsulate: Recover the shared secret using the secret key
    pub fn decapsulate(ct: &HybridCiphertext, sk: &HybridSecretKey) -> Result<Vec<u8>> {
        // 1. Kyber Decapsulation
        let kyber_sk = ml_kem_768::DecapsKey::try_from_bytes(sk.kyber_sk.as_slice().try_into().map_err(|_| CryptoError::InvalidKeySize)?)
             .map_err(|_| CryptoError::InvalidKeySize)?;
        // Capital T in CipherText
        let kyber_ct = ml_kem_768::CipherText::try_from_bytes(ct.kyber_ct.as_slice().try_into().map_err(|_| CryptoError::InvalidKeySize)?)
             .map_err(|_| CryptoError::InvalidKeySize)?;
        
        let kyber_ss = kyber_sk.try_decaps(&kyber_ct)
            .map_err(|_| CryptoError::DecryptionFailed)?;

        // 2. X25519 Key Exchange
        let x25519_sk = StaticSecret::from(sk.x25519_sk);
        let x25519_ephemeral_pk = X25519PublicKey::from(ct.x25519_ephemeral_pk);
        
        let x25519_ss = x25519_sk.diffie_hellman(&x25519_ephemeral_pk);

        // 3. Combine Shared Secrets (KDF)
        let kyber_ss_bytes = kyber_ss.into_bytes();
        Ok(Self::kdf(&kyber_ss_bytes, x25519_ss.as_bytes()))
    }

    // Key Derivation Function: HKDF-SHA256(KyberSS || X25519SS)
    fn kdf(kyber_ss: &[u8], x25519_ss: &[u8]) -> Vec<u8> {
        use hkdf::Hkdf;
        use sha2::Sha256;

        let mut combined_ss = Vec::new();
        combined_ss.extend_from_slice(kyber_ss);
        combined_ss.extend_from_slice(x25519_ss);

        // HKDF-Extract & Expand
        let hkdf = Hkdf::<Sha256>::new(None, &combined_ss);
        let mut output = [0u8; 32]; // AES-256 key size
        hkdf.expand(b"HybridKeyExchange", &mut output)
            .expect("HKDF expand failed"); // Should not fail for valid output length
        
        output.to_vec()
    }
}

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
    pub fn encapsulate(pk: &ClassicalPublicKey) -> Result<(ClassicalCiphertext, Vec<u8>)> {
        let x25519_ephemeral_sk = EphemeralSecret::random_from_rng(OsRng);
        let x25519_ephemeral_pk = X25519PublicKey::from(&x25519_ephemeral_sk);
        
        // x25519_dalek::PublicKey implements From<[u8; 32]>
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
