//! Encrypted profiles keyed by zkgroup profile keys (Phase 2).
//!
//! * `PUT /v1/profile`                      set this account's profile
//! * `GET /v1/profile/{account_id}/{version}` read it
//!
//! The profile key never reaches the server. Clients share it with contacts
//! inside end-to-end encrypted messages and derive from it the profile key
//! version (hex, the capability to read the profile), the commitment
//! (stored for zkgroup credentials) and the unidentified access key.
//! Name, about and emoji are AES-256-GCM ciphertexts under the profile key,
//! padded to fixed buckets. Reading needs no account: knowing the version
//! already proves knowledge of the profile key, and an anonymous read keeps
//! the server from learning who looks at whom. Wrong version, unknown and
//! deleted accounts all give the same 404.

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, put};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zkgroup::profiles::ProfileKeyCommitment;

use crate::app::AppState;
use crate::error::ApiError;
use crate::keys::{KeyStore, Profile, UploadError};
use crate::session_api::principal;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/profile", put(set_profile))
        .route("/v1/profile/{account_id}/{version}", get(get_profile))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetRequest {
    /// Profile key version, 64 hex characters.
    version: String,
    commitment: String,
    name: String,
    about: Option<String>,
    about_emoji: Option<String>,
}

#[derive(Serialize)]
struct ProfileJson {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    about: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    about_emoji: Option<String>,
}

fn keys(state: &AppState) -> Result<&KeyStore, ApiError> {
    state.keys.as_ref().ok_or(ApiError::Unavailable)
}

fn b64(s: &str) -> Result<Vec<u8>, ApiError> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| ApiError::BadRequest)
}

fn version(s: &str) -> Option<Vec<u8>> {
    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    hex::decode(s).ok()
}

async fn set_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<SetRequest>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let store = keys(&state)?;
    let p = principal(&state, &headers).await?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    let commitment = b64(&req.commitment)?;
    // A commitment that does not decode as Ristretto points is useless for
    // credentials later; refuse it now.
    zkgroup::deserialize::<ProfileKeyCommitment>(&commitment).map_err(|_| ApiError::BadRequest)?;
    let profile = Profile {
        version: version(&req.version).ok_or(ApiError::BadRequest)?,
        commitment,
        name: b64(&req.name)?,
        about: req.about.as_deref().map(b64).transpose()?,
        about_emoji: req.about_emoji.as_deref().map(b64).transpose()?,
    };
    store
        .set_profile(p.device_id, &profile)
        .await
        .map_err(|e| match e {
            UploadError::DeviceInactive => ApiError::Unauthorized,
            UploadError::DuplicateKeyId | UploadError::Invalid => ApiError::BadRequest,
            UploadError::Store(e) => {
                tracing::error!(error = %e, "profile upload failed");
                ApiError::Internal
            }
        })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_profile(
    State(state): State<AppState>,
    Path((account, ver)): Path<(Uuid, String)>,
) -> Result<Json<ProfileJson>, ApiError> {
    let store = keys(&state)?;
    let ver = version(&ver).ok_or(ApiError::NotFound)?;
    let p = store.get_profile(account, &ver).await.map_err(|e| {
        tracing::error!(error = %e, "profile read failed");
        ApiError::Internal
    })?;
    let p = p.ok_or(ApiError::NotFound)?;
    Ok(Json(ProfileJson {
        name: URL_SAFE_NO_PAD.encode(&p.name),
        about: p.about.map(|b| URL_SAFE_NO_PAD.encode(b)),
        about_emoji: p.about_emoji.map(|b| URL_SAFE_NO_PAD.encode(b)),
    }))
}

#[cfg(test)]
mod tests {
    use super::version;

    #[test]
    fn version_is_64_lowercase_hex() {
        assert_eq!(version(&"ab".repeat(32)), Some(vec![0xab; 32]));
        assert_eq!(version(&"AB".repeat(32)), None, "one spelling per version");
        assert_eq!(version(&"ab".repeat(31)), None);
        assert_eq!(version(&"zz".repeat(32)), None);
        assert_eq!(version(""), None);
    }
}
