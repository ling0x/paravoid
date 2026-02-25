use serde::{Deserialize, Serialize};

/// Request body for creating a new secret note
#[derive(Debug, Deserialize)]
pub struct CreateSecretRequest {
    /// The plaintext secret message
    pub message: String,
    /// Optional TTL in seconds (default: 24 hours)
    pub ttl_secs: Option<u64>,
}

/// Response after creating a secret — the creator must pass dk + classical_secret to the recipient
#[derive(Debug, Serialize)]
pub struct CreateSecretResponse {
    /// The unique ID used to retrieve the secret
    pub id: String,
    /// ML-KEM-768 decapsulation key (hex) — NEVER stored server-side
    pub dk: String,
    /// Classical random secret (hex) — NEVER stored server-side
    pub classical_secret: String,
    /// Shareable reveal endpoint
    pub link: String,
    /// Unix timestamp when this secret expires
    pub expires_at: u64,
}

/// The stored secret record persisted in redb.
/// Contains ONLY ciphertext material — nothing that can reconstruct the AES key alone.
#[derive(Debug, Serialize, Deserialize)]
pub struct SecretRecord {
    /// AES-256-GCM ciphertext (hex)
    pub ciphertext: String,
    /// AES-256-GCM nonce (hex)
    pub nonce: String,
    /// ML-KEM-768 encapsulation key / public key (hex)
    pub ek_hex: String,
    /// ML-KEM-768 KEM ciphertext (hex)
    pub ct_kem_hex: String,
    /// Unix timestamp (seconds) after which the secret is invalid
    pub expires_at: u64,
}
