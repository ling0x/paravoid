use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    Aes256Gcm, Key, Nonce,
};
use crate::error::AppError;

/// Generate a fresh 256-bit AES key, returning it as hex
pub fn generate_key() -> String {
    let key = Aes256Gcm::generate_key(OsRng);
    hex::encode(key)
}

/// Encrypt `plaintext` with the given hex-encoded key.
/// Returns (ciphertext_hex, nonce_hex).
pub fn encrypt(plaintext: &str, key_hex: &str) -> Result<(String, String), AppError> {
    let key_bytes = hex::decode(key_hex)
        .map_err(|e| AppError::Crypto(format!("Invalid key hex: {e}")))?;
    let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
    let cipher = Aes256Gcm::new(key);

    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext.as_bytes())
        .map_err(|e| AppError::Crypto(format!("Encryption failed: {e}")))?;

    Ok((hex::encode(ciphertext), hex::encode(nonce)))
}

/// Decrypt `ciphertext_hex` using the hex-encoded key and nonce.
pub fn decrypt(ciphertext_hex: &str, nonce_hex: &str, key_hex: &str) -> Result<String, AppError> {
    let key_bytes = hex::decode(key_hex)
        .map_err(|e| AppError::Crypto(format!("Invalid key hex: {e}")))?;
    let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
    let cipher = Aes256Gcm::new(key);

    let nonce_bytes = hex::decode(nonce_hex)
        .map_err(|e| AppError::Crypto(format!("Invalid nonce hex: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext_bytes = hex::decode(ciphertext_hex)
        .map_err(|e| AppError::Crypto(format!("Invalid ciphertext hex: {e}")))?;

    let plaintext = cipher
        .decrypt(nonce, ciphertext_bytes.as_ref())
        .map_err(|e| AppError::Crypto(format!("Decryption failed: {e}")))?;

    String::from_utf8(plaintext)
        .map_err(|e| AppError::Crypto(format!("Invalid UTF-8 after decryption: {e}")))
}
