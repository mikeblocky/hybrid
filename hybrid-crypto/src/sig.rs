use crate::error::{CryptoError, Result};
use fips204::{ml_dsa_65, traits::{KeyGen, Signer as PqSigner, Verifier as PqVerifier, SerDes}};
use ed25519_dalek::{Signer, Verifier, SigningKey, VerifyingKey, Signature as Ed25519Signature};
use rand::rngs::OsRng;
use serde::{Serialize, Deserialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HybridSigPublicKey {
    pub dilithium_pk: Vec<u8>,
    pub ed25519_pk: [u8; 32],
}

#[derive(Serialize, Deserialize, Debug)]
pub struct HybridSigSecretKey {
    pub dilithium_sk: Vec<u8>,
    pub ed25519_sk: [u8; 32],
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HybridSignature {
    pub dilithium_sig: Vec<u8>,
    pub ed25519_sig: Vec<u8>,
}

pub struct HybridSig;

impl HybridSig {
    pub fn keygen() -> Result<(HybridSigPublicKey, HybridSigSecretKey)> {
        use rand::RngCore; 
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self::keygen_from_seed(&seed)
    }

    pub fn keygen_from_seed(seed: &[u8]) -> Result<(HybridSigPublicKey, HybridSigSecretKey)> {
         // Expand seed to 64 bytes (32 for Dilithium, 32 for Ed25519)
         use sha3::{Shake256, digest::{Update, ExtendableOutput, XofReader}};
         let mut hasher = Shake256::default();
         hasher.update(b"HybridSigSeed");
         hasher.update(seed);
         let mut reader = hasher.finalize_xof();
         
         let mut dilithium_seed = [0u8; 32];
         reader.read(&mut dilithium_seed);
         
         let mut ed25519_seed = [0u8; 32];
         reader.read(&mut ed25519_seed);

         // 1. Generate Dilithium (ML-DSA-65) Keypair
         use rand_chacha::ChaCha20Rng;
         use rand_chacha::rand_core::SeedableRng;
         let mut rng = ChaCha20Rng::from_seed(dilithium_seed);
         
         let (dilithium_pk, dilithium_sk) = ml_dsa_65::KG::try_keygen_with_rng(&mut rng)
            .map_err(|_| CryptoError::KeyGenerationFailed)?;

         // 2. Generate Ed25519 Keypair
         let ed25519_sk = SigningKey::from_bytes(&ed25519_seed);
         let ed25519_pk = VerifyingKey::from(&ed25519_sk);
 
         Ok((
             HybridSigPublicKey {
                 dilithium_pk: dilithium_pk.into_bytes().to_vec(),
                 ed25519_pk: *ed25519_pk.as_bytes(),
             },
             HybridSigSecretKey {
                 dilithium_sk: dilithium_sk.into_bytes().to_vec(),
                 ed25519_sk: ed25519_sk.to_bytes(),
             },
         ))
    }

    pub fn sign_detached(message: &[u8], sk: &HybridSigSecretKey) -> Result<HybridSignature> {
         let dilithium_sk = ml_dsa_65::PrivateKey::try_from_bytes(sk.dilithium_sk.as_slice().try_into().map_err(|_| CryptoError::InvalidKeySize)?)
            .map_err(|_| CryptoError::InvalidKeySize)?;
         
         // try_sign returns [u8; 3309] (array)
         let dilithium_sig = dilithium_sk.try_sign(message, &[])
            .map_err(|_| CryptoError::SignatureGenerationFailed)?;

         let ed25519_sk = SigningKey::from_bytes(&sk.ed25519_sk);
         let ed25519_sig = ed25519_sk.sign(message);
         
         Ok(HybridSignature {
             dilithium_sig: dilithium_sig.to_vec(), 
             ed25519_sig: ed25519_sig.to_bytes().to_vec(),
         })
    }

    pub fn verify(message: &[u8], sig: &HybridSignature, pk: &HybridSigPublicKey) -> Result<bool> {
        // 1. Verify Dilithium
        let dilithium_pk = ml_dsa_65::PublicKey::try_from_bytes(pk.dilithium_pk.as_slice().try_into().map_err(|_| CryptoError::InvalidKeySize)?)
            .map_err(|_| CryptoError::InvalidKeySize)?;
        
        // Signature is [u8; 3309]
        let dilithium_sig_obj: [u8; 3309] = sig.dilithium_sig.as_slice().try_into()
             .map_err(|_| CryptoError::SignatureVerificationFailed)?;
        
        // verify returns boolean (impl PqVerifier)
        // FIPS 204 requires context. Use empty by default for compatibility.
        let pq_valid = dilithium_pk.verify(message, &dilithium_sig_obj, &[]);

        // 2. Verify Ed25519
        let ed25519_pk = VerifyingKey::from_bytes(&pk.ed25519_pk)
             .map_err(|_| CryptoError::InvalidKeySize)?;
        
        if sig.ed25519_sig.len() != 64 {
            return Ok(false);
        }
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&sig.ed25519_sig);
        let ed25519_sig_obj = Ed25519Signature::from_bytes(&sig_bytes);
        
        let classic_valid = ed25519_pk.verify(message, &ed25519_sig_obj).is_ok();

        Ok(pq_valid && classic_valid)
    }
}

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
