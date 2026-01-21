use wasm_bindgen::prelude::*;
use hybrid_crypto::{
    HybridKem, HybridSig, 
    CompactKemPublicKey, CompactSigPublicKey,
    encrypt_data, decrypt_data, encrypt_data_classical, decrypt_data_classical,
    EncryptedFilePackage, ClassicalEncryptedFilePackage,
    Profile, PrivateKeystore, EncryptedKeystore
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::Serialize;

#[derive(Serialize)]
pub struct KeygenResponse {
    pub keystore: EncryptedKeystore,
    pub profile: Profile,
}

#[wasm_bindgen]
pub fn generate_keys(name: &str, password: &str) -> Result<String, JsError> {
    use rand::rngs::OsRng;
    use rand::RngCore;
    use sha3::{Shake256, digest::{Update, ExtendableOutput, XofReader}};
    
    // 1. Generate Master Seed
    let mut master_seed = [0u8; 32];
    OsRng.fill_bytes(&mut master_seed);
    
    // 2. Derive Sub-Seeds
    let mut hasher = Shake256::default();
    hasher.update(b"MasterKeyDerivation");
    hasher.update(&master_seed);
    let mut reader = hasher.finalize_xof();
    
    let mut kem_seed = [0u8; 32];
    reader.read(&mut kem_seed);
    let mut sig_seed = [0u8; 32];
    reader.read(&mut sig_seed);

    // 3. Generate Keys from Seeds
    let (h_kem_pk, h_kem_sk) = HybridKem::keygen_from_seed(&kem_seed)
        .map_err(|e| JsError::new(&e.to_string()))?;
    let (h_sig_pk, h_sig_sk) = HybridSig::keygen_from_seed(&sig_seed)
        .map_err(|e| JsError::new(&e.to_string()))?;

    // 4. Create Profile
    let profile = Profile {
        name: name.to_string(),
        kem_pk: Some(CompactKemPublicKey::from(&h_kem_pk)),
        sig_pk: Some(CompactSigPublicKey::from(&h_sig_pk)),
    };

    // 5. Create Private Keystore
    let keystore = PrivateKeystore {
        seed: master_seed,
        profile: profile.clone(),
        kem_sk: Some(h_kem_sk),
        sig_sk: Some(h_sig_sk),
    };

    // Encrypt Keystore
    let encrypted_keystore = keystore.encrypt(password)
        .map_err(|e| JsError::new(&format!("Keystore encryption failed: {}", e)))?;

    let resp = KeygenResponse {
        keystore: encrypted_keystore,
        profile,
    };
    
    Ok(serde_json::to_string(&resp).unwrap())
}

#[wasm_bindgen]
pub fn encrypt_content(
    content: &str, 
    keystore_json: &str,
    password: &str,
    recipient_profile_json: &str,
    is_file: bool
) -> Result<String, JsError> {
    // 1. Decrypt Receiver Keystore
    let enc_keystore: EncryptedKeystore = serde_json::from_str(keystore_json)
        .map_err(|e| JsError::new(&format!("Invalid keystore JSON: {}", e)))?;
    let keystore = enc_keystore.decrypt(password)
        .map_err(|e| JsError::new(&format!("Wrong password or corrupted keystore: {}", e)))?;

    // 2. Parse Recipient Profile
    let recipient: Profile = serde_json::from_str(recipient_profile_json)
        .map_err(|e| JsError::new(&format!("Invalid recipient profile JSON: {}", e)))?;

    let data = if is_file {
        BASE64.decode(content).map_err(|e| JsError::new(&format!("Invalid base64: {}", e)))?
    } else {
        content.as_bytes().to_vec()
    };
    
    // Retrieve Hybrid Keys from Profile
    let r_hybrid_pk = recipient.kem_pk.as_ref()
        .ok_or_else(|| JsError::new("Recipient missing hybrid KEM key"))?
        .decode().map_err(|e| JsError::new(&e.to_string()))?;
        
    let s_hybrid_sk = keystore.sig_sk.as_ref()
        .ok_or_else(|| JsError::new("Keystore missing hybrid SIG key"))?;

    // Hybrid Mode Only
    let pkg = encrypt_data(&data, &r_hybrid_pk, &s_hybrid_sk)
        .map_err(|e| JsError::new(&format!("Encryption failed: {:?}", e)))?;
        
    Ok(serde_json::to_string(&pkg).unwrap())
}

#[wasm_bindgen]
pub fn decrypt_content(
    package_json: &str,
    keystore_json: &str,
    password: &str,
    sender_profile_json: &str
) -> Result<Vec<u8>, JsError> {
    // 1. Decrypt Receiver Keystore
    let enc_keystore: EncryptedKeystore = serde_json::from_str(keystore_json)
        .map_err(|e| JsError::new(&format!("Invalid keystore JSON: {}", e)))?;
    let keystore = enc_keystore.decrypt(password)
        .map_err(|e| JsError::new(&format!("Wrong password or corrupted keystore: {}", e)))?;

    // 2. Parse Sender Profile
    let sender: Profile = serde_json::from_str(sender_profile_json)
        .map_err(|e| JsError::new(&format!("Invalid sender profile JSON: {}", e)))?;

    // Retrieve Keys
    let r_hybrid_sk = keystore.kem_sk.as_ref()
            .ok_or_else(|| JsError::new("Keystore missing hybrid KEM key"))?;
            
    let s_hybrid_pk = sender.sig_pk.as_ref()
            .ok_or_else(|| JsError::new("Sender missing hybrid SIG key"))?
            .decode().map_err(|e| JsError::new(&e.to_string()))?;

    let pkg: EncryptedFilePackage = serde_json::from_str(package_json)
            .map_err(|e| JsError::new(&format!("Invalid package JSON: {}", e)))?;

    let plaintext = decrypt_data(&pkg, &r_hybrid_sk, &s_hybrid_pk)
        .map_err(|e| JsError::new(&format!("Decryption failed: {:?}", e)))?;
        
    Ok(plaintext)
}
