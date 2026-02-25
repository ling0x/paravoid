use axum::{
    extract::{Path, State},
    Json,
};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
use serde::Deserialize;

use crate::{
    crypto,
    db::Database,
    error::AppError,
    models::{CreateSecretRequest, CreateSecretResponse, SecretRecord},
};

const DEFAULT_TTL_SECS: u64 = 86_400; // 24 hours

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// POST /api/secrets
/// Body: { "message": "...", "ttl_secs": 3600 }
///
/// Encrypts with hybrid ML-KEM-768 + AES-256-GCM.
/// Returns id + dk + classical_secret to the creator (NEVER stored).
pub async fn create_secret(
    State(db): State<Arc<Database>>,
    Json(payload): Json<CreateSecretRequest>,
) -> Result<Json<CreateSecretResponse>, AppError> {
    let id = Uuid::new_v4().to_string();
    let enc = crypto::encrypt(&payload.message)?;

    let ttl = payload.ttl_secs.unwrap_or(DEFAULT_TTL_SECS);
    let expires_at = now_unix() + ttl;

    let record = SecretRecord {
        ciphertext: enc.ciphertext,
        nonce: enc.nonce,
        ek_hex: enc.ek_hex,
        ct_kem_hex: enc.ct_kem_hex,
        expires_at,
    };

    db.insert(&id, &record)?;

    tracing::info!(id = %id, expires_at = expires_at, "Secret created (hybrid PQ+classical)");

    Ok(Json(CreateSecretResponse {
        link: format!("/api/secrets/{}/reveal", id),
        id,
        dk: enc.dk_hex,
        classical_secret: enc.classical_secret_hex,
        expires_at,
    }))
}

/// GET /api/secrets/:id
/// Metadata check — existence and expiry only, no ciphertext exposed.
pub async fn peek_secret(
    State(db): State<Arc<Database>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let record = db.peek(&id)?.ok_or(AppError::NotFound)?;

    if now_unix() > record.expires_at {
        let _ = db.take(&id);
        return Err(AppError::Expired);
    }

    Ok(Json(serde_json::json!({
        "id": id,
        "exists": true,
        "expires_at": record.expires_at,
    })))
}

#[derive(Debug, Deserialize)]
pub struct RevealRequest {
    /// ML-KEM-768 decapsulation key (hex) — from the creator
    pub dk: String,
    /// Classical random secret (hex) — from the creator
    pub classical_secret: String,
}

/// POST /api/secrets/:id/reveal
/// Body: { "dk": "<hex>", "classical_secret": "<hex>" }
///
/// Atomically deletes the record FIRST, then decrypts.
/// The server re-derives the AES key using both components — if either is
/// wrong the decryption fails with a 500 crypto error.
pub async fn reveal_secret(
    State(db): State<Arc<Database>>,
    Path(id): Path<String>,
    Json(payload): Json<RevealRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    // Atomically remove — after this the secret is gone regardless of outcome
    let record = db.take(&id)?.ok_or(AppError::NotFound)?;

    if now_unix() > record.expires_at {
        return Err(AppError::Expired);
    }

    let plaintext = crypto::decrypt(
        &payload.dk,
        &payload.classical_secret,
        &record.ct_kem_hex,
        &record.ciphertext,
        &record.nonce,
    )?;

    tracing::info!(id = %id, "Secret revealed and permanently deleted");

    Ok(Json(serde_json::json!({
        "id": id,
        "message": plaintext,
    })))
}
