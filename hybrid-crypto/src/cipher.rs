use crate::error::{CryptoError, Result};
use crate::kem::{
    HybridKem, HybridPublicKey, HybridSecretKey, HybridCiphertext,
    ClassicalKem, ClassicalPublicKey, ClassicalSecretKey, ClassicalCiphertext
};
use crate::sig::{
    HybridSig, HybridSigSecretKey, HybridSigPublicKey, HybridSignature,
    ClassicalSig, ClassicalSigSecretKey, ClassicalSigPublicKey, ClassicalSignature
};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce
};
use rand::{rngs::OsRng, RngCore};
use sha3::{Digest, Sha3_256};
use serde::{Serialize, Deserialize};

// --- Hybrid Mode ---

#[derive(Serialize, Deserialize, Clone)]
pub struct EncryptedFilePackage {
    pub kem_ciphertext: HybridCiphertext,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub signature: HybridSignature,
}

pub fn encrypt_data(
    data: &[u8], 
    receiver_pk: &HybridPublicKey, 
    sender_sk: &HybridSigSecretKey
) -> Result<EncryptedFilePackage> {
    // 1. Encapsulate a shared secret
    let (kem_ciphertext, shared_secret) = HybridKem::encapsulate(receiver_pk)?;

    // 2. Encrypt data using Shared Secret (AES-256-GCM)
    let cipher = Aes256Gcm::new_from_slice(&shared_secret)
        .map_err(|_| CryptoError::InvalidKeySize)?;
    
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let encrypted_data = cipher.encrypt(nonce, data)
        .map_err(|_| CryptoError::EncryptionError)?;

    // 3. Sign the HASH of the encrypted data
    let mut hasher = Sha3_256::new();
    hasher.update(&encrypted_data);
    let hash = hasher.finalize();

    // Sign the hash
    let signature = HybridSig::sign_detached(&hash, sender_sk)?;

    Ok(EncryptedFilePackage {
        kem_ciphertext,
        nonce: nonce_bytes.to_vec(),
        ciphertext: encrypted_data,
        signature,
    })
}

pub fn decrypt_data(
    package: &EncryptedFilePackage,
    receiver_sk: &HybridSecretKey,
    sender_pk: &HybridSigPublicKey
) -> Result<Vec<u8>> {
    // 1. Verify Signature
    let mut hasher = Sha3_256::new();
    hasher.update(&package.ciphertext);
    let hash = hasher.finalize();

    let valid_sig = HybridSig::verify(&hash, &package.signature, sender_pk)?;
    if !valid_sig {
        return Err(CryptoError::SignatureVerificationFailed);
    }

    // 2. Decapsulate shared secret
    let shared_secret = HybridKem::decapsulate(&package.kem_ciphertext, receiver_sk)?;

    // 3. Decrypt data
    let cipher = Aes256Gcm::new_from_slice(&shared_secret)
        .map_err(|_| CryptoError::InvalidKeySize)?;
    
    if package.nonce.len() != 12 {
         return Err(CryptoError::EncryptionError);
    }
    let nonce = Nonce::from_slice(&package.nonce);

    let plaintext = cipher.decrypt(nonce, package.ciphertext.as_ref())
        .map_err(|_| CryptoError::DecryptionError)?;

    Ok(plaintext)
}

// --- Classical Mode ---

#[derive(Serialize, Deserialize, Clone)]
pub struct ClassicalEncryptedFilePackage {
    pub kem_ciphertext: ClassicalCiphertext,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub signature: ClassicalSignature,
}

pub fn encrypt_data_classical(
    data: &[u8], 
    receiver_pk: &ClassicalPublicKey, 
    sender_sk: &ClassicalSigSecretKey
) -> Result<ClassicalEncryptedFilePackage> {
    let (kem_ciphertext, shared_secret) = ClassicalKem::encapsulate(receiver_pk)?;

    let cipher = Aes256Gcm::new_from_slice(&shared_secret)
        .map_err(|_| CryptoError::InvalidKeySize)?;
    
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let encrypted_data = cipher.encrypt(nonce, data)
        .map_err(|_| CryptoError::EncryptionError)?;

    let mut hasher = Sha3_256::new();
    hasher.update(&encrypted_data);
    let hash = hasher.finalize();

    let signature = ClassicalSig::sign_detached(&hash, sender_sk)?;

    Ok(ClassicalEncryptedFilePackage {
        kem_ciphertext,
        nonce: nonce_bytes.to_vec(),
        ciphertext: encrypted_data,
        signature,
    })
}

pub fn decrypt_data_classical(
    package: &ClassicalEncryptedFilePackage,
    receiver_sk: &ClassicalSecretKey,
    sender_pk: &ClassicalSigPublicKey
) -> Result<Vec<u8>> {
    let mut hasher = Sha3_256::new();
    hasher.update(&package.ciphertext);
    let hash = hasher.finalize();

    let valid_sig = ClassicalSig::verify(&hash, &package.signature, sender_pk)?;
    if !valid_sig {
        return Err(CryptoError::SignatureVerificationFailed);
    }

    let shared_secret = ClassicalKem::decapsulate(&package.kem_ciphertext, receiver_sk)?;

    let cipher = Aes256Gcm::new_from_slice(&shared_secret)
        .map_err(|_| CryptoError::InvalidKeySize)?;
    
    if package.nonce.len() != 12 {
        return Err(CryptoError::EncryptionError);
    }
    let nonce = Nonce::from_slice(&package.nonce);

    let plaintext = cipher.decrypt(nonce, package.ciphertext.as_ref())
        .map_err(|_| CryptoError::DecryptionError)?;

    Ok(plaintext)
}
