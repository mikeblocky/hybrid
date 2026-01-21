pub mod compact;
pub mod error;
pub mod kem;
pub mod sig;
pub mod cipher;
pub mod key_store; 

pub use compact::*;
pub use key_store::*;

pub use error::{CryptoError, Result};
// Hybrid & Classical Types now in respective modules
pub use kem::{
    HybridKem, HybridPublicKey, HybridSecretKey, HybridCiphertext,
    ClassicalKem, ClassicalPublicKey, ClassicalSecretKey, ClassicalCiphertext
};
pub use sig::{
    HybridSig, HybridSigPublicKey, HybridSigSecretKey, HybridSignature,
    ClassicalSig, ClassicalSigPublicKey, ClassicalSigSecretKey, ClassicalSignature
};
pub use cipher::{
    encrypt_data, decrypt_data, EncryptedFilePackage,
    encrypt_data_classical, decrypt_data_classical, ClassicalEncryptedFilePackage
};

/// Crypto mode selection
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoMode {
    /// Hybrid: Post-Quantum (Kyber/Dilithium) + Classical (X25519/Ed25519)
    Hybrid,
    /// Classical only: X25519 + Ed25519 (no post-quantum protection)
    Classical,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::HybridKem;
    use crate::sig::HybridSig;

    #[test]
    fn test_kem_determinism() {
        let seed = [1u8; 32];
        let (pk1, _sk1) = HybridKem::keygen_from_seed(&seed).unwrap();
        let (pk2, _sk2) = HybridKem::keygen_from_seed(&seed).unwrap();

        assert_eq!(pk1.kyber_pk, pk2.kyber_pk, "Kyber PK not deterministic");
        assert_eq!(pk1.x25519_pk, pk2.x25519_pk, "X25519 PK not deterministic");
    }

    #[test]
    fn test_sig_determinism() {
        let seed = [2u8; 32];
        let (pk1, _sk1) = HybridSig::keygen_from_seed(&seed).unwrap();
        let (pk2, _sk2) = HybridSig::keygen_from_seed(&seed).unwrap();

        assert_eq!(pk1.dilithium_pk, pk2.dilithium_pk, "Dilithium PK not deterministic");
        assert_eq!(pk1.ed25519_pk, pk2.ed25519_pk, "Ed25519 PK not deterministic");
    }
}
