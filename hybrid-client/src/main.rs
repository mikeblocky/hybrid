use clap::{Parser, Subcommand, ValueEnum};
use hybrid_crypto::{
    HybridKem, HybridSig, HybridPublicKey, HybridSecretKey, HybridSigPublicKey, HybridSigSecretKey,
    ClassicalKem, ClassicalSig, ClassicalPublicKey, ClassicalSecretKey, ClassicalSigPublicKey, ClassicalSigSecretKey,
    encrypt_data, decrypt_data, EncryptedFilePackage,
    encrypt_data_classical, decrypt_data_classical, ClassicalEncryptedFilePackage,
    CryptoMode,
};
use std::path::PathBuf;
use std::fs::File;
use std::io::{Read, Write};
use anyhow::{Context, Result};

#[derive(Parser)]
#[command(author, version, about = "Post-Quantum Safe File Transfer Client", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum, Debug)]
enum CliCryptoMode {
    /// Hybrid: PQ (Kyber/Dilithium) + Classical (X25519/Ed25519)
    Hybrid,
    /// Classical only: X25519 + Ed25519
    Classical,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new keypair
    Keygen {
        /// Output directory for keys
        #[arg(short, long, default_value = ".")]
        output: PathBuf,
        /// Name prefix for key files (e.g. "alice")
        #[arg(short, long)]
        name: String,
        /// Cryptographic mode
        #[arg(short, long, value_enum, default_value = "hybrid")]
        mode: CliCryptoMode,
    },
    /// Upload and encrypt a file
    Upload {
        /// File to upload
        #[arg(short, long)]
        file: PathBuf,
        /// Recipient's public key file (JSON)
        #[arg(long)]
        recipient_pk: PathBuf,
        /// Sender's signing secret key file (JSON)
        #[arg(long)]
        sender_sk: PathBuf,
        /// Server URL
        #[arg(long, default_value = "http://localhost:3000")]
        url: String,
        /// Cryptographic mode
        #[arg(short, long, value_enum, default_value = "hybrid")]
        mode: CliCryptoMode,
    },
    /// Download and decrypt a file
    Download {
        /// File ID (on server)
        #[arg(short, long)]
        id: String,
        /// Output file path
        #[arg(short, long)]
        output: PathBuf,
        /// Receiver's secret key file (JSON)
        #[arg(long)]
        receiver_sk: PathBuf,
        /// Sender's signing public key file (JSON) to verify signature
        #[arg(long)]
        sender_pk: PathBuf,
        /// Server URL
        #[arg(long, default_value = "http://localhost:3000")]
        url: String,
        /// Cryptographic mode
        #[arg(short, long, value_enum, default_value = "hybrid")]
        mode: CliCryptoMode,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { output, name, mode } => {
            std::fs::create_dir_all(&output)?;
            
            match mode {
                CliCryptoMode::Hybrid => {
                    let (kem_pk, kem_sk) = HybridKem::keygen()?;
                    let (sig_pk, sig_sk) = HybridSig::keygen()?;

                    save_json(&kem_pk, &output.join(format!("{}_kem.pub", name)))?;
                    save_json(&kem_sk, &output.join(format!("{}_kem.key", name)))?;
                    save_json(&sig_pk, &output.join(format!("{}_sig.pub", name)))?;
                    save_json(&sig_sk, &output.join(format!("{}_sig.key", name)))?;
                    println!("Hybrid keys generated for {} in {:?}", name, output);
                }
                CliCryptoMode::Classical => {
                    let (kem_pk, kem_sk) = ClassicalKem::keygen()?;
                    let (sig_pk, sig_sk) = ClassicalSig::keygen()?;

                    save_json(&kem_pk, &output.join(format!("{}_classical_kem.pub", name)))?;
                    save_json(&kem_sk, &output.join(format!("{}_classical_kem.key", name)))?;
                    save_json(&sig_pk, &output.join(format!("{}_classical_sig.pub", name)))?;
                    save_json(&sig_sk, &output.join(format!("{}_classical_sig.key", name)))?;
                    println!("Classical keys generated for {} in {:?}", name, output);
                }
            }
        }
        Commands::Upload { file, recipient_pk, sender_sk, url, mode } => {
            println!("Reading file...");
            let mut file_content = Vec::new();
            File::open(&file)?.read_to_end(&mut file_content)?;

            match mode {
                CliCryptoMode::Hybrid => {
                    let recipient_kem_pk: HybridPublicKey = load_json(&recipient_pk)?;
                    let sender_sig_sk: HybridSigSecretKey = load_json(&sender_sk)?;

                    println!("Encrypting (Hybrid mode)...");
                    let encrypted_package = encrypt_data(&file_content, &recipient_kem_pk, &sender_sig_sk)?;

                    println!("Uploading...");
                    let client = reqwest::Client::new();
                    let res = client.post(format!("{}/upload", url))
                        .json(&encrypted_package)
                        .send()
                        .await?;
                    
                    if res.status().is_success() {
                        let id = res.text().await?;
                        println!("Upload successful! File ID: {}", id);
                    } else {
                        eprintln!("Upload failed: {:?}", res.status());
                    }
                }
                CliCryptoMode::Classical => {
                    let recipient_kem_pk: ClassicalPublicKey = load_json(&recipient_pk)?;
                    let sender_sig_sk: ClassicalSigSecretKey = load_json(&sender_sk)?;

                    println!("Encrypting (Classical mode)...");
                    let encrypted_package = encrypt_data_classical(&file_content, &recipient_kem_pk, &sender_sig_sk)?;

                    println!("Uploading...");
                    let client = reqwest::Client::new();
                    let res = client.post(format!("{}/upload/classical", url))
                        .json(&encrypted_package)
                        .send()
                        .await?;
                    
                    if res.status().is_success() {
                        let id = res.text().await?;
                        println!("Upload successful! File ID: {}", id);
                    } else {
                        eprintln!("Upload failed: {:?}", res.status());
                    }
                }
            }
        }
        Commands::Download { id, output, receiver_sk, sender_pk, url, mode } => {
            println!("Downloading...");
            let client = reqwest::Client::new();
            
            match mode {
                CliCryptoMode::Hybrid => {
                    let res = client.get(format!("{}/download/{}", url, id))
                        .send()
                        .await?;
                    
                    if !res.status().is_success() {
                        anyhow::bail!("Download failed: {:?}", res.status());
                    }

                    let encrypted_package: EncryptedFilePackage = res.json().await?;

                    let kem_sk: HybridSecretKey = load_json(&receiver_sk)?;
                    let sig_pk: HybridSigPublicKey = load_json(&sender_pk)?;

                    println!("Decrypting (Hybrid mode)...");
                    let plaintext = decrypt_data(&encrypted_package, &kem_sk, &sig_pk)?;

                    File::create(&output)?.write_all(&plaintext)?;
                    println!("Decryption successful! Saved to {:?}", output);
                }
                CliCryptoMode::Classical => {
                    let res = client.get(format!("{}/download/classical/{}", url, id))
                        .send()
                        .await?;
                    
                    if !res.status().is_success() {
                        anyhow::bail!("Download failed: {:?}", res.status());
                    }

                    let encrypted_package: ClassicalEncryptedFilePackage = res.json().await?;

                    let kem_sk: ClassicalSecretKey = load_json(&receiver_sk)?;
                    let sig_pk: ClassicalSigPublicKey = load_json(&sender_pk)?;

                    println!("Decrypting (Classical mode)...");
                    let plaintext = decrypt_data_classical(&encrypted_package, &kem_sk, &sig_pk)?;

                    File::create(&output)?.write_all(&plaintext)?;
                    println!("Decryption successful! Saved to {:?}", output);
                }
            }
        }
    }

    Ok(())
}

fn save_json<T: serde::Serialize>(data: &T, path: &PathBuf) -> Result<()> {
    let file = File::create(path)?;
    serde_json::to_writer_pretty(file, data)?;
    Ok(())
}

fn load_json<T: serde::de::DeserializeOwned>(path: &PathBuf) -> Result<T> {
    let file = File::open(path)?;
    let data = serde_json::from_reader(file)?;
    Ok(data)
}
