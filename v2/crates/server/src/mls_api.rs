//! MLS KeyPackage directory for groups (Phase 2).
//!
//! * `PUT /v1/mls/keys`                       vouched signature key, KeyPackages
//! * `GET /v1/mls/keys/count`                 remaining one-time KeyPackages
//! * `GET /v1/mls/key-packages/{account_id}`  one KeyPackage per device
//!
//! The server cannot add itself to a group: each KeyPackage is signed by
//! the device's MLS signature key, and that key is signed by the device's
//! libsignal identity key. Clients check both before adding a member.
//! Group messages travel as ordinary envelopes (`/v1/messages`).

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, put};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::app::AppState;
use crate::error::ApiError;
use crate::keys::{KeyStore, UploadError};
use crate::session_api::principal;

/// KeyPackages per request (each is a few hundred bytes).
pub const MAX_KEY_PACKAGES_PER_UPLOAD: usize = 50;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/mls/keys", put(upload))
        .route("/v1/mls/keys/count", get(count))
        .route("/v1/mls/key-packages/{account_id}", get(claim))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadRequest {
    signature_key: Option<String>,
    signature: Option<String>,
    last_resort: Option<String>,
    #[serde(default)]
    key_packages: Vec<String>,
}

#[derive(Serialize)]
struct CountJson {
    key_packages: i64,
}

#[derive(Serialize)]
struct MemberJson {
    device_id: Uuid,
    device_number: i16,
    identity_key: String,
    signature_key: String,
    signature: String,
    key_package: String,
}

#[derive(Serialize)]
struct ClaimResponse {
    account_id: Uuid,
    devices: Vec<MemberJson>,
}

fn keys(state: &AppState) -> Result<&KeyStore, ApiError> {
    state.keys.as_ref().ok_or(ApiError::Unavailable)
}

fn b64(s: &str) -> Result<Vec<u8>, ApiError> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| ApiError::BadRequest)
}

fn enc(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

async fn upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<UploadRequest>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let store = keys(&state)?;
    let p = principal(&state, &headers).await?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    if req.key_packages.len() > MAX_KEY_PACKAGES_PER_UPLOAD {
        return Err(ApiError::BadRequest);
    }
    let identity = match (&req.signature_key, &req.signature) {
        (None, None) => None,
        (Some(k), Some(s)) => Some((b64(k)?, b64(s)?)),
        _ => return Err(ApiError::BadRequest),
    };
    let last_resort = req.last_resort.as_deref().map(b64).transpose()?;
    let kps = req
        .key_packages
        .iter()
        .map(|k| b64(k))
        .collect::<Result<Vec<_>, _>>()?;
    if kps.iter().chain(last_resort.iter()).any(Vec::is_empty) {
        return Err(ApiError::BadRequest);
    }
    store
        .upload_mls(
            p.device_id,
            identity.as_ref().map(|(k, s)| (k.as_slice(), s.as_slice())),
            last_resort.as_deref(),
            &kps,
        )
        .await
        .map_err(|e| match e {
            UploadError::DeviceInactive => ApiError::Unauthorized,
            UploadError::DuplicateKeyId | UploadError::Invalid => ApiError::BadRequest,
            UploadError::Store(e) => {
                tracing::error!(error = %e, "MLS upload failed");
                ApiError::Internal
            }
        })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn count(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<CountJson>, ApiError> {
    let store = keys(&state)?;
    let p = principal(&state, &headers).await?;
    let n = store.key_package_count(p.device_id).await.map_err(|e| {
        tracing::error!(error = %e, "MLS count failed");
        ApiError::Internal
    })?;
    Ok(Json(CountJson { key_packages: n }))
}

async fn claim(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(account_id): Path<Uuid>,
) -> Result<Json<ClaimResponse>, ApiError> {
    let store = keys(&state)?;
    // Claiming consumes KeyPackages, so only signed-in devices may do it.
    principal(&state, &headers).await?;
    let found = store.claim_key_packages(account_id).await.map_err(|e| {
        tracing::error!(error = %e, "MLS claim failed");
        ApiError::Internal
    })?;
    if found.is_empty() {
        return Err(ApiError::NotFound);
    }
    Ok(Json(ClaimResponse {
        account_id,
        devices: found
            .into_iter()
            .map(|m| MemberJson {
                device_id: m.device_id,
                device_number: m.device_number,
                identity_key: enc(&m.identity_key),
                signature_key: enc(&m.signature_key),
                signature: enc(&m.signature),
                key_package: enc(&m.key_package),
            })
            .collect(),
    }))
}
