pub mod secrets;

use axum::{
    Router,
    routing::{get, post},
};
use std::sync::Arc;
use crate::db::Database;

pub fn router() -> Router<Arc<Database>> {
    Router::new()
        .route("/health", get(health))
        .route("/api/secrets", post(secrets::create_secret))
        .route("/api/secrets/:id", get(secrets::peek_secret))
        .route("/api/secrets/:id/reveal", post(secrets::reveal_secret))
}

async fn health() -> &'static str {
    "ok"
}
