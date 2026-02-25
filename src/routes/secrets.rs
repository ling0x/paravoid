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
/// Creates an encrypted one-time secret and returns the ID + decryption key.
pub async fn create_secret(
    State(db): State<Arc<Database>>,
    Json(payload): Json<CreateSecretRequest>,
) -> Result<Json<CreateSecretResponse>, AppError> {
    let id = Uuid::new_v4().to_string();
    let key = crypto::generate_key();
    let (ciphertext, nonce) = crypto::encrypt(&payload.message, &key)?;

    let ttl = payload.ttl_secs.unwrap_or(DEFAULT_TTL_SECS);
    let expires_at = now_unix() + ttl;

    let record = SecretRecord {
        ciphertext,
        nonce,
        expires_at,
    };

    db.insert(&id, &record)?;

    tracing::info!(id = %id, expires_at = expires_at, "Secret created");

    Ok(Json(CreateSecretResponse {
        link: format!("/api/secrets/{}/reveal", id),
        id,
        key,
        expires_at,
    }))
}

/// GET /api/secrets/:id
/// Checks if the secret exists and is still valid (metadata only, no plaintext).
pub async fn peek_secret(
    State(db): State<Arc<Database>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let record = db.peek(&id)?.ok_or(AppError::NotFound)?;

    if now_unix() > record.expires_at {
        // Clean up expired record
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
    /// The decryption key (provided by the client who received the link)
    pub key: String,
}

/// POST /api/secrets/:id/reveal
/// Body: { "key": "<hex-key>" }
/// Decrypts, returns plaintext, then PERMANENTLY DELETES the record.
/// After this call the secret is gone forever.
pub async fn reveal_secret(
    State(db): State<Arc<Database>>,
    Path(id): Path<String>,
    Json(payload): Json<RevealRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    // Atomically remove — after this the secret is gone
    let record = db.take(&id)?.ok_or(AppError::NotFound)?;

    if now_unix() > record.expires_at {
        return Err(AppError::Expired);
    }

    let plaintext = crypto::decrypt(&record.ciphertext, &record.nonce, &payload.key)?;

    tracing::info!(id = %id, "Secret revealed and deleted");

    Ok(Json(serde_json::json!({
        "id": id,
        "message": plaintext,
    })))
}
