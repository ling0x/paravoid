use serde::{Deserialize, Serialize};

/// Request body for creating a new secret note
#[derive(Debug, Deserialize)]
pub struct CreateSecretRequest {
    /// The plaintext secret message (encrypted client-side or here server-side)
    pub message: String,
    /// Optional TTL in seconds (default: 24 hours)
    pub ttl_secs: Option<u64>,
}

/// Response after creating a secret
#[derive(Debug, Serialize)]
pub struct CreateSecretResponse {
    /// The unique ID used to retrieve the secret
    pub id: String,
    /// The decryption key (never stored server-side in plaintext alongside data)
    pub key: String,
    /// Full shareable link (informational)
    pub link: String,
    /// Unix timestamp when this secret expires
    pub expires_at: u64,
}

/// The stored secret record persisted in redb
#[derive(Debug, Serialize, Deserialize)]
pub struct SecretRecord {
    /// AES-GCM ciphertext (hex-encoded)
    pub ciphertext: String,
    /// AES-GCM nonce (hex-encoded)
    pub nonce: String,
    /// Unix timestamp (seconds) after which the secret is invalid
    pub expires_at: u64,
}
