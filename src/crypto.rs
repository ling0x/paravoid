//! Hybrid post-quantum + classical encryption.
//!
//! Scheme:
//!   1. Generate an ML-KEM-768 keypair (FIPS 203 / CRYSTALS-Kyber).
//!   2. Encapsulate: produces a (ciphertext_kem, shared_secret_pq).
//!   3. Also generate a random 32-byte classical secret.
//!   4. Derive final AES-256 key via HKDF-SHA256 over:
//!        shared_secret_pq || classical_secret
//!      This means breaking EITHER is not enough — both must fall.
//!   5. Encrypt the message with AES-256-GCM.
//!
//! What the server stores (in redb):
//!   - AES ciphertext + nonce
//!   - ML-KEM encapsulation key (public key) — useless without decap key
//!   - KEM ciphertext (ct_kem)
//!   - Classical secret ciphertext (encrypted under AES key so not in the clear)
//!
//! What is returned to the creator (NEVER stored server-side):
//!   - ML-KEM decapsulation key (private key, hex)
//!   - Classical secret (hex)
//!
//! The recipient needs BOTH to reconstruct the AES key and decrypt.

use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng as AesOsRng},
    Aes256Gcm, Key, Nonce,
};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate},
    MlKem768,
    MlKem768Params,
    KemCore,
};
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;

use crate::error::AppError;

/// Output of the encryption step — what is stored vs. what is sent to creator.
pub struct EncryptResult {
    // --- stored in redb ---
    /// AES-256-GCM ciphertext (hex)
    pub ciphertext: String,
    /// AES-256-GCM nonce (hex)
    pub nonce: String,
    /// ML-KEM-768 encapsulation key / public key (hex) — stored so we can
    /// verify the ct_kem on reveal, though technically not needed post-store
    pub ek_hex: String,
    /// ML-KEM-768 KEM ciphertext from encapsulation (hex)
    pub ct_kem_hex: String,

    // --- returned to creator, NEVER stored ---
    /// ML-KEM-768 decapsulation key / private key (hex)
    pub dk_hex: String,
    /// Classical random secret (hex) — second half of the hybrid
    pub classical_secret_hex: String,
}

/// Encrypt `plaintext` using hybrid ML-KEM-768 + AES-256-GCM.
pub fn encrypt(plaintext: &str) -> Result<EncryptResult, AppError> {
    // 1. Generate ML-KEM-768 keypair
    let (dk, ek) = MlKem768::generate(&mut OsRng);

    // 2. Encapsulate: recipient uses ek to get (ct_kem, ss_pq)
    let (ct_kem, ss_pq) = ek
        .encapsulate(&mut OsRng)
        .map_err(|_| AppError::Crypto("ML-KEM encapsulation failed".into()))?;

    // 3. Classical secret (32 random bytes)
    let mut classical_secret = [0u8; 32];
    OsRng.fill_bytes(&mut classical_secret);

    // 4. Derive AES-256 key via HKDF-SHA256 over ss_pq || classical_secret
    let ikm: Vec<u8> = ss_pq
        .as_ref()
        .iter()
        .chain(classical_secret.iter())
        .copied()
        .collect();
    let hk = Hkdf::<Sha256>::new(Some(b"paravoid-hybrid-v1"), &ikm);
    let mut aes_key_bytes = [0u8; 32];
    hk.expand(b"aes-256-gcm", &mut aes_key_bytes)
        .map_err(|_| AppError::Crypto("HKDF expand failed".into()))?;

    // 5. Encrypt with AES-256-GCM
    let key = Key::<Aes256Gcm>::from_slice(&aes_key_bytes);
    let cipher = Aes256Gcm::new(key);
    let nonce = Aes256Gcm::generate_nonce(&mut AesOsRng);
    let ciphertext_bytes = cipher
        .encrypt(&nonce, plaintext.as_bytes())
        .map_err(|_| AppError::Crypto("AES-GCM encryption failed".into()))?;

    Ok(EncryptResult {
        ciphertext: hex::encode(&ciphertext_bytes),
        nonce: hex::encode(nonce),
        ek_hex: hex::encode(ek.as_bytes()),
        ct_kem_hex: hex::encode(ct_kem.as_bytes()),
        dk_hex: hex::encode(dk.as_bytes()),
        classical_secret_hex: hex::encode(classical_secret),
    })
}

/// Decrypt using the stored record data + creator-supplied keys.
///
/// `dk_hex`               — ML-KEM-768 decapsulation key (from creator)
/// `classical_secret_hex` — classical random secret (from creator)
/// `ct_kem_hex`           — KEM ciphertext (from redb record)
/// `ciphertext_hex`       — AES ciphertext (from redb record)
/// `nonce_hex`            — AES nonce (from redb record)
pub fn decrypt(
    dk_hex: &str,
    classical_secret_hex: &str,
    ct_kem_hex: &str,
    ciphertext_hex: &str,
    nonce_hex: &str,
) -> Result<String, AppError> {
    // 1. Decode ML-KEM decapsulation key
    let dk_bytes = hex::decode(dk_hex)
        .map_err(|e| AppError::Crypto(format!("Invalid dk hex: {e}")))?;
    let dk = <MlKem768 as KemCore>::DecapsulationKey::try_from(dk_bytes.as_slice())
        .map_err(|_| AppError::Crypto("Invalid ML-KEM decapsulation key".into()))?;

    // 2. Decode KEM ciphertext
    let ct_kem_bytes = hex::decode(ct_kem_hex)
        .map_err(|e| AppError::Crypto(format!("Invalid ct_kem hex: {e}")))?;
    let ct_kem = <MlKem768 as KemCore>::CiphertextType::try_from(ct_kem_bytes.as_slice())
        .map_err(|_| AppError::Crypto("Invalid ML-KEM ciphertext".into()))?;

    // 3. Decapsulate to recover ss_pq
    let ss_pq = dk
        .decapsulate(&ct_kem)
        .map_err(|_| AppError::Crypto("ML-KEM decapsulation failed".into()))?;

    // 4. Decode classical secret
    let classical_secret = hex::decode(classical_secret_hex)
        .map_err(|e| AppError::Crypto(format!("Invalid classical_secret hex: {e}")))?;

    // 5. Re-derive AES key via HKDF
    let ikm: Vec<u8> = ss_pq
        .as_ref()
        .iter()
        .chain(classical_secret.iter())
        .copied()
        .collect();
    let hk = Hkdf::<Sha256>::new(Some(b"paravoid-hybrid-v1"), &ikm);
    let mut aes_key_bytes = [0u8; 32];
    hk.expand(b"aes-256-gcm", &mut aes_key_bytes)
        .map_err(|_| AppError::Crypto("HKDF expand failed".into()))?;

    // 6. AES-256-GCM decrypt
    let key = Key::<Aes256Gcm>::from_slice(&aes_key_bytes);
    let cipher = Aes256Gcm::new(key);
    let nonce_bytes = hex::decode(nonce_hex)
        .map_err(|e| AppError::Crypto(format!("Invalid nonce hex: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct_bytes = hex::decode(ciphertext_hex)
        .map_err(|e| AppError::Crypto(format!("Invalid ciphertext hex: {e}")))?;

    let plaintext = cipher
        .decrypt(nonce, ct_bytes.as_ref())
        .map_err(|_| AppError::Crypto("AES-GCM decryption failed — wrong key or tampered data".into()))?;

    String::from_utf8(plaintext)
        .map_err(|e| AppError::Crypto(format!("Invalid UTF-8 after decryption: {e}")))
}
