#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::HybridKem;
    use crate::sig::HybridSig;

    #[test]
    fn test_kem_determinism() {
        let seed = [1u8; 32];
        let (pk1, sk1) = HybridKem::keygen_from_seed(&seed).unwrap();
        let (pk2, sk2) = HybridKem::keygen_from_seed(&seed).unwrap();

        assert_eq!(pk1.kyber_pk, pk2.kyber_pk, "Kyber PK not deterministic");
        assert_eq!(pk1.x25519_pk, pk2.x25519_pk, "X25519 PK not deterministic");
        // Secret keys should also match
        assert_eq!(sk1.kyber_sk, sk2.kyber_sk, "Kyber SK not deterministic");
    }

    #[test]
    fn test_sig_determinism() {
        let seed = [2u8; 32];
        let (pk1, sk1) = HybridSig::keygen_from_seed(&seed).unwrap();
        let (pk2, sk2) = HybridSig::keygen_from_seed(&seed).unwrap();

        assert_eq!(pk1.dilithium_pk, pk2.dilithium_pk, "Dilithium PK not deterministic");
        assert_eq!(pk1.ed25519_pk, pk2.ed25519_pk, "Ed25519 PK not deterministic");
    }
}
