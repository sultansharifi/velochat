//! Prekey directory API for libsignal sessions (Phase 2).
//!
//! * `PUT /v1/keys`                      upload this device's public prekeys
//! * `GET /v1/keys/count`                remaining one-time prekeys
//! * `GET /v1/keys/bundles/{account_id}` one bundle per active device
//! * `GET /v1/certificate/sender`        sealed-sender certificate for
//!   this device, valid 24 hours
//!
//! All routes need a bearer access token. Every key is base64url (no
//! padding). Prekey signatures are verified by the fetching client, which
//! refuses a bundle not signed by the identity key it expects.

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
use crate::keys::{KeyStore, OneTimeKey, SignedKey, Upload, UploadError};
use crate::session_api::principal;

/// Per request; also bounded per device (200) in the database.
pub const MAX_EC_PER_UPLOAD: usize = 100;
/// Kyber1024 keys are ~1.6 KB each; 20 keep a request well under 64 KiB.
pub const MAX_KYBER_PER_UPLOAD: usize = 20;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/keys", put(upload))
        .route("/v1/keys/count", get(count))
        .route("/v1/keys/bundles/{account_id}", get(bundles))
        .route("/v1/certificate/sender", get(sender_certificate))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedKeyJson {
    pub key_id: u32,
    pub public_key: String,
    pub signature: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OneTimeKeyJson {
    pub key_id: u32,
    pub public_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadRequest {
    signed_prekey: Option<SignedKeyJson>,
    kyber_last_resort: Option<SignedKeyJson>,
    #[serde(default)]
    one_time_prekeys: Vec<OneTimeKeyJson>,
    #[serde(default)]
    kyber_one_time_prekeys: Vec<SignedKeyJson>,
}

#[derive(Serialize)]
struct Counts {
    one_time_prekeys: i64,
    kyber_one_time_prekeys: i64,
}

#[derive(Serialize)]
struct BundleJson {
    device_id: Uuid,
    device_number: i16,
    registration_id: i32,
    identity_key: String,
    signed_prekey: SignedKeyJson,
    kyber_prekey: SignedKeyJson,
    one_time_prekey: Option<OneTimeKeyJson>,
}

#[derive(Serialize)]
struct BundlesResponse {
    account_id: Uuid,
    devices: Vec<BundleJson>,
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

fn key_id(id: u32) -> Result<i32, ApiError> {
    i32::try_from(id).map_err(|_| ApiError::BadRequest)
}

fn signed(k: &SignedKeyJson) -> Result<SignedKey, ApiError> {
    Ok(SignedKey {
        key_id: key_id(k.key_id)?,
        public_key: b64(&k.public_key)?,
        signature: b64(&k.signature)?,
    })
}

fn signed_json(k: SignedKey) -> SignedKeyJson {
    SignedKeyJson {
        // Stored ids are checked >= 0 in the database.
        key_id: u32::try_from(k.key_id).unwrap_or_default(),
        public_key: enc(&k.public_key),
        signature: enc(&k.signature),
    }
}

async fn upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<UploadRequest>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let store = keys(&state)?;
    let p = principal(&state, &headers).await?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    if req.one_time_prekeys.len() > MAX_EC_PER_UPLOAD
        || req.kyber_one_time_prekeys.len() > MAX_KYBER_PER_UPLOAD
    {
        return Err(ApiError::BadRequest);
    }
    let u = Upload {
        signed_prekey: req.signed_prekey.as_ref().map(signed).transpose()?,
        kyber_last_resort: req.kyber_last_resort.as_ref().map(signed).transpose()?,
        one_time: req
            .one_time_prekeys
            .iter()
            .map(|k| {
                Ok(OneTimeKey {
                    key_id: key_id(k.key_id)?,
                    public_key: b64(&k.public_key)?,
                })
            })
            .collect::<Result<_, ApiError>>()?,
        kyber_one_time: req
            .kyber_one_time_prekeys
            .iter()
            .map(signed)
            .collect::<Result<_, _>>()?,
    };
    store.upload(p.device_id, &u).await.map_err(|e| match e {
        UploadError::DeviceInactive => ApiError::Unauthorized,
        UploadError::DuplicateKeyId => ApiError::DuplicateKeyId,
        UploadError::Invalid => ApiError::BadRequest,
        UploadError::Store(e) => {
            tracing::error!(error = %e, "prekey upload failed");
            ApiError::Internal
        }
    })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn count(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Counts>, ApiError> {
    let store = keys(&state)?;
    let p = principal(&state, &headers).await?;
    let (ec, kem) = store.counts(p.device_id).await.map_err(|e| {
        tracing::error!(error = %e, "prekey count failed");
        ApiError::Internal
    })?;
    Ok(Json(Counts {
        one_time_prekeys: ec,
        kyber_one_time_prekeys: kem,
    }))
}

async fn bundles(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(account_id): Path<Uuid>,
) -> Result<Json<BundlesResponse>, ApiError> {
    let store = keys(&state)?;
    // Fetching claims one-time keys, so only signed-in devices may do it.
    principal(&state, &headers).await?;
    let found = store.fetch_bundles(account_id).await.map_err(|e| {
        tracing::error!(error = %e, "bundle fetch failed");
        ApiError::Internal
    })?;
    if found.is_empty() {
        return Err(ApiError::NotFound);
    }
    let devices = found
        .into_iter()
        .map(|b| BundleJson {
            device_id: b.device_id,
            device_number: b.device_number,
            registration_id: b.registration_id,
            identity_key: enc(&b.identity_key),
            signed_prekey: signed_json(b.signed_prekey),
            kyber_prekey: signed_json(b.kyber_prekey),
            one_time_prekey: b.one_time_prekey.map(|k| OneTimeKeyJson {
                key_id: u32::try_from(k.key_id).unwrap_or_default(),
                public_key: enc(&k.public_key),
            }),
        })
        .collect();
    Ok(Json(BundlesResponse {
        account_id,
        devices,
    }))
}

#[derive(Serialize)]
struct SenderCertJson {
    certificate: String,
    /// Unix milliseconds.
    expires_at: u64,
}

async fn sender_certificate(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SenderCertJson>, ApiError> {
    let store = keys(&state)?;
    let issuer = state.sender_certs.as_ref().ok_or(ApiError::Unavailable)?;
    let p = principal(&state, &headers).await?;
    let (account, number, ik) = store
        .sender_identity(p.device_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "sender identity lookup failed");
            ApiError::Internal
        })?
        .ok_or(ApiError::Unauthorized)?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .map_err(|_| ApiError::Internal)?;
    let (cert, expires_at) = issuer.issue(account, number, &ik, now_ms).map_err(|e| {
        tracing::error!(error = %e, "sender certificate failed");
        ApiError::Internal
    })?;
    Ok(Json(SenderCertJson {
        certificate: enc(&cert),
        expires_at,
    }))
}
