//! Account data export (Phase 3, SR-V06; GDPR Art. 15 and 20).
//!
//! * `GET /v1/account/export` (bearer) → JSON document
//!
//! Everything the server stores that names the caller's account or its
//! devices (migration 0015), plus the size and time of the encrypted
//! backup. Public keys and ciphertexts are included as base64; token
//! hashes, push tokens and the access-key hash are reported as present,
//! never copied. Served with `Content-Disposition: attachment` and
//! `no-store` (the security headers layer adds the latter to every reply).

use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};

use crate::app::AppState;
use crate::error::ApiError;
use crate::session_api::{principal, store};

pub fn routes() -> Router<AppState> {
    Router::new().route("/v1/account/export", get(export))
}

async fn export(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    let mut doc: Value = store
        .export_account(p.account_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "account export failed");
            ApiError::Internal
        })?
        .ok_or(ApiError::Unauthorized)?;
    doc["channels"] = store.export_channels(p.account_id).await.map_err(|e| {
        tracing::error!(error = %e, "channel export failed");
        ApiError::Internal
    })?;
    let backup = match &state.backups {
        Some(b) => b.info(p.account_id).await.map_err(|e| {
            tracing::error!(error = %e, "backup info failed");
            ApiError::Internal
        })?,
        None => None,
    };
    doc["encrypted_backup"] = match backup {
        Some((size, uploaded)) => json!({"size_bytes": size, "uploaded_at_unix": uploaded}),
        None => Value::Null,
    };
    let mut res = Json(doc).into_response();
    res.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"velochat-account-export.json\""),
    );
    Ok(res)
}
