use axum::{
    extract::{Path, State},
    Json, http::StatusCode,
};
use hybrid_crypto::{
    HybridKem, HybridSig, HybridPublicKey, HybridSecretKey, HybridSigPublicKey, HybridSigSecretKey,
    encrypt_data, decrypt_data, EncryptedFilePackage,
    CompactKemPublicKey, CompactSigPublicKey,
};
use uuid::Uuid;
use serde::{Serialize, Deserialize};
use std::time::Instant;
use crate::state::{SharedState, StoredFile};
// use rand::RngCore; // Compiler says unused, likely covered by inherent impl or other traits

#[derive(Serialize)]
pub struct Stats {
    hybrid_count: usize,
}

#[derive(Deserialize)]
pub struct KeygenRequest {
    _name: String,
    _mode: String,
}

#[derive(Serialize)]
pub struct KeygenResponse {
    kem_pk: serde_json::Value,
    kem_sk: serde_json::Value,
    sig_pk: serde_json::Value,
    sig_sk: serde_json::Value,
}

#[derive(Deserialize)]
pub struct EncryptUploadRequest {
    content: String,
    recipient_pk: serde_json::Value,
    sender_sk: serde_json::Value,
    #[serde(default)]
    is_file: bool,
}

#[derive(Serialize)]
pub struct EncryptUploadResponse {
    id: Option<String>,
    encrypt_time_ms: f64,
    original_size: usize,
    encrypted_size: usize,
    error: Option<String>,
}

#[derive(Deserialize)]
pub struct UploadPayload {
    pub package: EncryptedFilePackage,
    pub filename: Option<String>,
}

#[derive(Serialize)]
pub struct DownloadPayload {
    pub package: EncryptedFilePackage,
    pub filename: Option<String>,
}

#[derive(Deserialize)]
pub struct DecryptDownloadRequest {
    id: String,
    receiver_sk: serde_json::Value,
    sender_pk: serde_json::Value,
}

#[derive(Serialize)]
pub struct DecryptDownloadResponse {
    plaintext: Option<String>,
    encrypt_time_ms: f64,
    decrypt_time_ms: f64,
    original_size: usize,
    error: Option<String>,
}

pub async fn get_stats(State(state): State<SharedState>) -> Json<Stats> {
    let hybrid_count = state.hybrid_files.read().unwrap().len();
    Json(Stats { hybrid_count })
}

pub async fn keygen(Json(_req): Json<KeygenRequest>) -> Json<KeygenResponse> {
    // Server-side keygen also uses seed-based approach now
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

    let (kem_pk, kem_sk) = HybridKem::keygen_from_seed(&kem_seed).unwrap();
    let (sig_pk, sig_sk) = HybridSig::keygen_from_seed(&sig_seed).unwrap();

    let compact_kem_pk = CompactKemPublicKey::from(&kem_pk);
    let compact_sig_pk = CompactSigPublicKey::from(&sig_pk);

    Json(KeygenResponse {
        kem_pk: serde_json::to_value(&compact_kem_pk).unwrap(),
        kem_sk: serde_json::to_value(&kem_sk).unwrap(),
        sig_pk: serde_json::to_value(&compact_sig_pk).unwrap(),
        sig_sk: serde_json::to_value(&sig_sk).unwrap(),
    })
}

pub async fn encrypt_upload(
    State(state): State<SharedState>,
    Json(req): Json<EncryptUploadRequest>,
) -> Json<EncryptUploadResponse> {
    let data = if req.is_file {
        match base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &req.content) {
            Ok(bytes) => bytes,
            Err(e) => return Json(EncryptUploadResponse { 
                id: None, encrypt_time_ms: 0.0, original_size: 0, encrypted_size: 0,
                error: Some(format!("Invalid base64: {}", e)) 
            }),
        }
    } else {
        req.content.as_bytes().to_vec()
    };
    
    let original_size = data.len();
    
    // Hybrid logic only
    let recipient_pk: HybridPublicKey = match serde_json::from_value::<CompactKemPublicKey>(req.recipient_pk.clone()) {
        Ok(compact) => match compact.decode() {
            Ok(pk) => pk,
            Err(e) => return Json(EncryptUploadResponse { 
                id: None, encrypt_time_ms: 0.0, original_size: 0, encrypted_size: 0, 
                error: Some(format!("Invalid compact key: {}", e)) 
            }),
        },
        Err(e) => return Json(EncryptUploadResponse { 
            id: None, encrypt_time_ms: 0.0, original_size: 0, encrypted_size: 0,
            error: Some(format!("Invalid recipient key: {}", e)) 
        }),
    };

    let sender_sk: HybridSigSecretKey = match serde_json::from_value(req.sender_sk) {
        Ok(sk) => sk,
        Err(e) => return Json(EncryptUploadResponse { 
            id: None, encrypt_time_ms: 0.0, original_size: 0, encrypted_size: 0,
            error: Some(format!("Invalid sender key: {}", e)) 
        }),
    };
    
    let start = Instant::now();
    match encrypt_data(&data, &recipient_pk, &sender_sk) {
        Ok(pkg) => {
            let encrypt_time_ms = start.elapsed().as_secs_f64() * 1000.0;
            let encrypted_size = pkg.ciphertext.len();
            let id = Uuid::new_v4().to_string();
            state.hybrid_files.write().unwrap().insert(id.clone(), StoredFile {
                package: pkg,
                encrypt_time_ms,
                original_size,
                filename: None,
            });
            Json(EncryptUploadResponse { id: Some(id), encrypt_time_ms, original_size, encrypted_size, error: None })
        }
        Err(e) => Json(EncryptUploadResponse { 
            id: None, encrypt_time_ms: 0.0, original_size: 0, encrypted_size: 0,
            error: Some(format!("Encryption failed: {:?}", e)) 
        }),
    }
}

pub async fn decrypt_download(
    State(state): State<SharedState>,
    Json(req): Json<DecryptDownloadRequest>,
) -> Json<DecryptDownloadResponse> {
    let files = state.hybrid_files.read().unwrap();
    let stored = match files.get(&req.id) {
        Some(f) => f.clone(),
        None => return Json(DecryptDownloadResponse { 
            plaintext: None, encrypt_time_ms: 0.0, decrypt_time_ms: 0.0, original_size: 0,
            error: Some("File not found".to_string()) 
        }),
    };
    drop(files);
    
    let receiver_sk: HybridSecretKey = match serde_json::from_value(req.receiver_sk) {
        Ok(sk) => sk,
        Err(e) => return Json(DecryptDownloadResponse { 
            plaintext: None, encrypt_time_ms: 0.0, decrypt_time_ms: 0.0, original_size: 0,
            error: Some(format!("Invalid receiver key: {}", e)) 
        }),
    };

    let sender_pk: HybridSigPublicKey = match serde_json::from_value::<CompactSigPublicKey>(req.sender_pk.clone()) {
        Ok(compact) => match compact.decode() {
            Ok(pk) => pk,
            Err(e) => return Json(DecryptDownloadResponse { 
                plaintext: None, encrypt_time_ms: 0.0, decrypt_time_ms: 0.0, original_size: 0, 
                error: Some(format!("Invalid compact key: {}", e)) 
            }),
        },
        Err(e) => return Json(DecryptDownloadResponse { 
            plaintext: None, encrypt_time_ms: 0.0, decrypt_time_ms: 0.0, original_size: 0,
            error: Some(format!("Invalid sender key: {}", e)) 
        }),
    };
    
    let start = Instant::now();
    match decrypt_data(&stored.package, &receiver_sk, &sender_pk) {
        Ok(plaintext) => {
            let decrypt_time_ms = start.elapsed().as_secs_f64() * 1000.0;
            let text = String::from_utf8_lossy(&plaintext).to_string();
            Json(DecryptDownloadResponse { 
                plaintext: Some(text), 
                encrypt_time_ms: stored.encrypt_time_ms, 
                decrypt_time_ms,
                original_size: stored.original_size,
                error: None 
            })
        }
        Err(e) => Json(DecryptDownloadResponse { 
            plaintext: None, encrypt_time_ms: 0.0, decrypt_time_ms: 0.0, original_size: 0,
            error: Some(format!("Decryption failed: {:?}", e)) 
        }),
    }
}
pub async fn upload_hybrid(
    State(state): State<SharedState>,
    Json(payload): Json<UploadPayload>,
) -> Json<String> {
    let id = Uuid::new_v4().to_string();
    
    // LOGGING: Print the structure so the user can see it
    println!("Received Upload [{}]:", id);
    println!("  -> Filename: {:?}", payload.filename);
    println!("  -> Ciphertext Length: {} bytes", payload.package.ciphertext.len());
    println!("  -> FULL JSON: {}", serde_json::to_string_pretty(&payload.package).unwrap_or_default().chars().take(200).collect::<String>());
    println!("  ... (truncated)");

    state.hybrid_files.write().unwrap().insert(id.clone(), StoredFile {
        package: payload.package,
        encrypt_time_ms: 0.0, 
        original_size: 0,
        filename: payload.filename,
    });
    Json(id)
}

pub async fn download_hybrid(
    Path(id): Path<String>,
    State(state): State<SharedState>,
) -> Result<Json<DownloadPayload>, StatusCode> {
    println!("Received Download Request [{}]:", id);
    
    let files = state.hybrid_files.read().unwrap();
    if let Some(file) = files.get(&id) {
        println!("  -> Found File!");
        println!("  -> Filename: {:?}", file.filename);
        println!("  -> Size: {} bytes", file.package.ciphertext.len());
        
        Ok(Json(DownloadPayload {
            package: file.package.clone(),
            filename: file.filename.clone(),
        }))
    } else {
        println!("  -> Error: File not found");
        Err(StatusCode::NOT_FOUND)
    }
}


