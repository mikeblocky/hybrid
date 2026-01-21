use std::{collections::HashMap, sync::{Arc, RwLock}};
use hybrid_crypto::EncryptedFilePackage;

#[derive(Default)]
pub struct AppState {
    pub hybrid_files: RwLock<HashMap<String, StoredFile>>,
}

#[derive(Clone)]
pub struct StoredFile {
    pub package: EncryptedFilePackage,
    pub encrypt_time_ms: f64,
    pub original_size: usize,
    pub filename: Option<String>,
}

pub type SharedState = Arc<AppState>;
