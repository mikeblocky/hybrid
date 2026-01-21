use serde::{Serialize, Deserialize};
use crate::compact::{CompactKemPublicKey, CompactSigPublicKey};
use crate::kem::{HybridSecretKey, HybridKem};
use crate::sig::{HybridSigSecretKey, HybridSig};
use crate::error::{CryptoError, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use argon2::{
    password_hash::{
        rand_core::OsRng,
        SaltString
    },
    Argon2
};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce 
};
use rand::RngCore;

/// Public Identity Profile - Share this with others
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Profile {
    pub name: String,
    // Hybrid Keys (Unified System)
    pub kem_pk: Option<CompactKemPublicKey>,
    pub sig_pk: Option<CompactSigPublicKey>,
}

/// Private Keystore - KEEP SECRET
#[derive(Debug)]
pub struct PrivateKeystore {
    pub seed: [u8; 32], // Master Seed
    pub profile: Profile,
    pub kem_sk: Option<HybridSecretKey>,
    pub sig_sk: Option<HybridSigSecretKey>,
}

/// Raw Keystore - The actual structure serialized/encrypted to disk.
/// Contains only the seed and metadata needed to reconstruct keys.
#[derive(Serialize, Deserialize)]
struct RawPrivateKeystore {
    seed: [u8; 32],
    name: String,
}

/// Encrypted Keystore - Safe to store on disk
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct EncryptedKeystore {
    pub version: u8,
    pub salt: String, // Base64 encoded salt
    pub nonce: String, // Base64 encoded nonce (UV)
    pub ciphertext: String, // Base64 encoded binary blob (RawPrivateKeystore)
}

impl PrivateKeystore {
    pub fn encrypt(&self, password: &str) -> Result<EncryptedKeystore> {
        // 1. Generate Salt
        let salt = SaltString::generate(&mut OsRng);
        
        // 2. Derive Key using Argon2id
        let argon2 = Argon2::default();
        let mut key_buffer = [0u8; 32];
        argon2.hash_password_into(
            password.as_bytes(),
            salt.as_str().as_bytes(),
            &mut key_buffer
        ).map_err(|_| CryptoError::KeyGenerationFailed)?;

        // 3. Create RAW/SEED-only struct for storage
        let raw = RawPrivateKeystore {
            seed: self.seed,
            name: self.profile.name.clone(),
        };

        // 4. Serialize RAW data
        let plaintext_bytes = bincode::serialize(&raw)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        // 5. Encrypt data
        let cipher = Aes256Gcm::new(&key_buffer.into());
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        
        let ciphertext = cipher.encrypt(nonce, plaintext_bytes.as_ref())
             .map_err(|_| CryptoError::EncryptionFailed)?;

        Ok(EncryptedKeystore {
            version: 2, // Version 2: Seed-based
            salt: salt.as_str().to_string(),
            nonce: BASE64.encode(nonce_bytes),
            ciphertext: BASE64.encode(ciphertext),
        })
    }
}

impl EncryptedKeystore {
    pub fn decrypt(&self, password: &str) -> Result<PrivateKeystore> {
        // 1. Reconstruct Salt
        let salt = SaltString::from_b64(&self.salt)
             .map_err(|_| CryptoError::DecryptionFailed)?;

        // 2. Derive Key
        let argon2 = Argon2::default();
        let mut key_buffer = [0u8; 32];
        argon2.hash_password_into(
            password.as_bytes(),
            salt.as_str().as_bytes(),
            &mut key_buffer
        ).map_err(|_| CryptoError::DecryptionFailed)?;
        
        // 3. Decrypt
        let cipher = Aes256Gcm::new(&key_buffer.into());
        let nonce_bytes = BASE64.decode(&self.nonce)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        
        let ciphertext_bytes = BASE64.decode(&self.ciphertext)
            .map_err(|_| CryptoError::DecryptionFailed)?;
            
        let plaintext_bytes = cipher.decrypt(nonce, ciphertext_bytes.as_ref())
            .map_err(|_| CryptoError::DecryptionFailed)?;
            
        // 4. Deserialize to RAW/SEED struct
        let raw: RawPrivateKeystore = bincode::deserialize(&plaintext_bytes)
            .map_err(|_| CryptoError::DecryptionFailed)?;
            
        // 5. REGENERATE Keys from Seed
        use sha3::{Shake256, digest::{Update, ExtendableOutput, XofReader}};
        let mut hasher = Shake256::default();
        hasher.update(b"MasterKeyDerivation");
        hasher.update(&raw.seed);
        let mut reader = hasher.finalize_xof();
        
        let mut kem_seed = [0u8; 32];
        reader.read(&mut kem_seed);
        
        let mut sig_seed = [0u8; 32];
        reader.read(&mut sig_seed);

        let (kem_pk_full, kem_sk) = HybridKem::keygen_from_seed(&kem_seed)?;
        let (sig_pk_full, sig_sk) = HybridSig::keygen_from_seed(&sig_seed)?;

        let profile = Profile {
            name: raw.name,
            kem_pk: Some(CompactKemPublicKey::from(&kem_pk_full)),
            sig_pk: Some(CompactSigPublicKey::from(&sig_pk_full)),
        };

        Ok(PrivateKeystore {
            seed: raw.seed,
            profile,
            kem_sk: Some(kem_sk),
            sig_sk: Some(sig_sk),
        })
    }
}
