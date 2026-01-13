use aes_gcm::AeadCore;
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit, OsRng},
    Tag, XChaCha20Poly1305, XNonce,
};
use clap::{Parser, Subcommand};
use argon2::{self, Argon2, Params};
use rpassword;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use anyhow::{bail, Context, Result};
use rand::RngCore;
use indicatif::{ProgressBar, ProgressStyle};

const CHUNK_SIZE: usize = 1024 * 1024; // 1 MiB
const TAG_SIZE: usize = 16;

// Argon2id parameters (modern, secure defaults as of 2026)
const ARGON2_MEMORY: u32 = 64 * 1024;     // 64 MiB
const ARGON2_ITERATIONS: u32 = 3;
const ARGON2_PARALLELISM: u32 = 4;

#[derive(Parser)]
#[command(
    name = "file-crypt",
    about = "Secure streaming XChaCha20Poly1305 file encrypt/decrypt tool",
    version,
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Encrypt {
        file: String,
        #[arg(short, long)]
        output: Option<String>,
    },
    Decrypt {
        file: String,
        #[arg(short, long)]
        output: Option<String>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Encrypt { file, output } => encrypt_file(&file, output.as_deref()),
        Commands::Decrypt { file, output } => decrypt_file(&file, output.as_deref()),
    }
}

fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let mut key = [0u8; 32];

    let params = Params::new(
        ARGON2_MEMORY,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        None,
    ).expect("Invalid Argon2 parameters");

    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

    argon2.hash_password_into(password.as_bytes(), salt, &mut key)
        .expect("Argon2id key derivation failed");

    Ok(key)
}

fn ask_overwrite_if_exists(path: &str) -> Result<()> {
    if Path::new(path).exists() {
        println!("Warning: File already exists: {}", path);
        let answer = rpassword::prompt_password("Overwrite? (y/N): ")?;
        if !answer.trim().eq_ignore_ascii_case("y") {
            bail!("Operation cancelled by user");
        }
    }
    Ok(())
}

fn encrypt_file(input_path: &str, custom_output: Option<&str>) -> Result<()> {
    let password = rpassword::prompt_password("Enter password: ")?;
    let confirm = rpassword::prompt_password("Confirm password: ")?;
    if password != confirm {
        bail!("Passwords do not match");
    }

    let input_file = File::open(input_path)?;
    let file_size = input_file.metadata()?.len(); // for progress bar

    let mut input = BufReader::new(input_file);

    let output_path = custom_output.map_or_else(
        || format!("{}.enc", input_path),
        |s| s.to_string(),
    );

    ask_overwrite_if_exists(&output_path)?;

    let mut output = BufWriter::new(File::create(&output_path)?);

    // Header: version(1) + salt(16) + nonce(24)
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);

    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);

    let key = derive_key(&password, &salt)?;
    let cipher = XChaCha20Poly1305::new((&key).into());

    output.write_all(&[1u8])?;
    output.write_all(&salt)?;
    output.write_all(nonce.as_slice())?;

    // ── Progress Bar ──
    let pb = ProgressBar::new(file_size);
    pb.set_style(ProgressStyle::default_bar()
        .template("{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({eta})")
        .expect("=>-"));

    let mut buffer = vec![0u8; CHUNK_SIZE];
    let mut chunk_index: u64 = 0;
    let mut total_original: u64 = 0;

    loop {
        let n = input.read(&mut buffer)?;
        if n == 0 { break; }
        total_original += n as u64;

        let mut aad = [0u8; 9];
        aad[..8].copy_from_slice(&chunk_index.to_be_bytes());
        aad[8] = if n < CHUNK_SIZE { 1 } else { 0 };

        let tag = cipher
            .encrypt_in_place_detached(&nonce, &aad, &mut buffer[..n])
            .map_err(|e| anyhow::anyhow!("Encryption failed in chunk {}: {:?}", chunk_index, e))?;

        output.write_all(&buffer[..n])?;
        output.write_all(tag.as_slice())?;

        pb.inc(n as u64);
        chunk_index += 1;
    }

    pb.finish_with_message("Encryption complete");

    output.flush()?;

    println!("\nEncrypted successfully → {}", output_path);
    println!("  Original size:  {} bytes", total_original);
    println!("  Encrypted overhead: ~{} bytes", 1 + 16 + 24 + (chunk_index * TAG_SIZE as u64));

    Ok(())
}

fn decrypt_file(input_path: &str, custom_output: Option<&str>) -> Result<()> {
    let password = rpassword::prompt_password("Enter password: ")?;

    let mut input = BufReader::new(File::open(input_path)?);

    let output_path = custom_output.map_or_else(
        || {
            if input_path.ends_with(".enc") {
                input_path[..input_path.len() - 4].to_string()
            } else {
                format!("{}.dec", input_path)
            }
        },
        |s| s.to_string(),
    );

    ask_overwrite_if_exists(&output_path)?;

    let mut output = BufWriter::new(File::create(&output_path)?);

    // Read header
    let mut version = [0u8; 1];
    input.read_exact(&mut version)?;
    if version[0] != 1 {
        bail!("Unsupported file version (expected 1)");
    }

    let mut salt = [0u8; 16];
    input.read_exact(&mut salt)?;

    let mut nonce_bytes = [0u8; 24];
    input.read_exact(&mut nonce_bytes)?;
    let nonce = XNonce::from(nonce_bytes);

    let key = derive_key(&password, &salt)?;
    let cipher = XChaCha20Poly1305::new((&key).into());

    // Progress bar (spinner style since we don't know exact size in advance)
    let pb = ProgressBar::new_spinner();
    pb.set_message("Decrypting...");
    pb.enable_steady_tick(std::time::Duration::from_millis(120));

    let mut buffer = vec![0u8; CHUNK_SIZE + TAG_SIZE];
    let mut chunk_index: u64 = 0;
    let mut total_restored: u64 = 0;

    loop {
        let bytes_read = input.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }

        if bytes_read < TAG_SIZE {
            bail!("Corrupted file: incomplete tag at the end (got {} bytes)", bytes_read);
        }

        let (ciphertext, tag_slice) = buffer[..bytes_read].split_at(bytes_read - TAG_SIZE);
        let tag = Tag::from_slice(tag_slice);

        let mut ciphertext_copy = ciphertext.to_vec();

        let mut aad = [0u8; 9];
        aad[..8].copy_from_slice(&chunk_index.to_be_bytes());
        aad[8] = if ciphertext_copy.len() < CHUNK_SIZE { 1 } else { 0 };

        cipher
            .decrypt_in_place_detached(&nonce, &aad, &mut ciphertext_copy, tag)
            .map_err(|_| anyhow::anyhow!("Decryption failed in chunk {} - wrong password or tampered file", chunk_index))?;

        output.write_all(&ciphertext_copy)?;
        total_restored += ciphertext_copy.len() as u64;

        chunk_index += 1;
        pb.tick();
    }

    pb.finish_with_message("Decryption complete");

    output.flush()?;

    println!("\nDecrypted successfully → {}", output_path);
    println!("  Restored size: {} bytes", total_restored);
    println!("  Note: original size was approximately the same (small padding possible)");

    Ok(())
}