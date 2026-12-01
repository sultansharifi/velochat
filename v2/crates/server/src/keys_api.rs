//! Prekey directory API for libsignal sessions (Phase 2).
//!
//! * `PUT /v1/keys`                      upload this device's public prekeys
//! * `GET /v1/keys/count`                remaining one-time prekeys
//! * `GET /v1/keys/bundles/{account_id}` one bundle per active device
//! * `GET /v1/certificate/sender`        sealed-sender certificate for
//!   this device, valid 24 hours
//!
//! All routes need a bearer access token. Every key is base64url (no
//! padding). On upload the server checks that each public key parses and
//! that every signed prekey is signed by the uploading device's identity
//! key, so a buggy or malicious client cannot publish keys that break
//! session setup for others. The fetching client still verifies the
//! signatures itself and refuses a bundle not signed by the identity key it
//! expects: the server is not trusted for this.

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, put};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use libsignal_protocol::{kem, IdentityKey, PublicKey};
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
    if u.signed_prekey.is_some()
        || u.kyber_last_resort.is_some()
        || !u.one_time.is_empty()
        || !u.kyber_one_time.is_empty()
    {
        let identity = store
            .sender_identity(p.device_id)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "identity lookup failed");
                ApiError::Internal
            })?
            .ok_or(ApiError::Unauthorized)?
            .2;
        if !keys_are_valid(&identity, &u) {
            tracing::warn!("prekey upload with an invalid key or signature");
            return Err(ApiError::BadRequest);
        }
    }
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

/// Every public key parses, and every signed key is signed by `identity`
/// (the device's libsignal identity key, as stored at enrolment) over the
/// key's serialized form, exactly as libsignal checks it in
/// `process_prekey_bundle`.
fn keys_are_valid(identity: &[u8], u: &Upload) -> bool {
    let Ok(identity) = IdentityKey::decode(identity) else {
        return false;
    };
    let signed_by_identity = |k: &SignedKey| {
        identity
            .public_key()
            .verify_signature(&k.public_key, &k.signature)
    };
    let ec_ok = |k: &[u8]| PublicKey::deserialize(k).is_ok();
    let kem_ok = |k: &[u8]| kem::PublicKey::deserialize(k).is_ok();
    u.signed_prekey
        .iter()
        .all(|k| ec_ok(&k.public_key) && signed_by_identity(k))
        && u.kyber_last_resort
            .iter()
            .chain(u.kyber_one_time.iter())
            .all(|k| kem_ok(&k.public_key) && signed_by_identity(k))
        && u.one_time.iter().all(|k| ec_ok(&k.public_key))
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

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::keys::OneTimeKey;
    use libsignal_protocol::{IdentityKeyPair, KeyPair};
    use rand::TryRngCore as _;

    fn upload(ik: &IdentityKeyPair) -> Upload {
        let mut r = rand::rngs::OsRng.unwrap_err();
        let mut sign = |pk: Vec<u8>, id: i32| {
            let signature = ik
                .private_key()
                .calculate_signature(&pk, &mut r)
                .expect("sig")
                .to_vec();
            SignedKey {
                key_id: id,
                public_key: pk,
                signature,
            }
        };
        let spk = KeyPair::generate(&mut rand::rngs::OsRng.unwrap_err());
        let kyber = || {
            kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rand::rngs::OsRng.unwrap_err())
                .public_key
                .serialize()
                .to_vec()
        };
        Upload {
            signed_prekey: Some(sign(spk.public_key.serialize().to_vec(), 1)),
            kyber_last_resort: Some(sign(kyber(), 2)),
            one_time: vec![OneTimeKey {
                key_id: 3,
                public_key: KeyPair::generate(&mut rand::rngs::OsRng.unwrap_err())
                    .public_key
                    .serialize()
                    .to_vec(),
            }],
            kyber_one_time: vec![sign(kyber(), 4)],
        }
    }

    fn identity() -> IdentityKeyPair {
        IdentityKeyPair::generate(&mut rand::rngs::OsRng.unwrap_err())
    }

    #[test]
    fn keys_signed_by_the_device_identity_are_accepted() {
        let ik = identity();
        assert!(keys_are_valid(&ik.identity_key().serialize(), &upload(&ik)));
    }

    #[test]
    fn keys_signed_by_another_identity_are_rejected() {
        let (ik, other) = (identity(), identity());
        let u = upload(&other);
        assert!(!keys_are_valid(&ik.identity_key().serialize(), &u));

        // Only one bad signature, in each position.
        let good = || upload(&ik);
        let id = ik.identity_key().serialize();
        let mut u = good();
        u.signed_prekey.as_mut().expect("spk").signature =
            upload(&other).signed_prekey.expect("spk").signature;
        assert!(!keys_are_valid(&id, &u), "signed prekey");
        let mut u = good();
        u.kyber_last_resort.as_mut().expect("lr").signature[0] ^= 1;
        assert!(!keys_are_valid(&id, &u), "kyber last resort");
        let mut u = good();
        u.kyber_one_time[0].signature[5] ^= 1;
        assert!(!keys_are_valid(&id, &u), "kyber one-time");
    }

    #[test]
    fn swapped_key_under_a_valid_signature_is_rejected() {
        let ik = identity();
        let id = ik.identity_key().serialize();
        let mut u = upload(&ik);
        u.signed_prekey.as_mut().expect("spk").public_key =
            KeyPair::generate(&mut rand::rngs::OsRng.unwrap_err())
                .public_key
                .serialize()
                .to_vec();
        assert!(!keys_are_valid(&id, &u));
    }

    #[test]
    fn malformed_keys_are_rejected() {
        let ik = identity();
        let id = ik.identity_key().serialize();
        let mut u = upload(&ik);
        u.one_time[0].public_key = vec![1u8; 33];
        assert!(
            !keys_are_valid(&id, &u),
            "one-time key with a bad type byte"
        );
        let mut u = upload(&ik);
        u.kyber_one_time[0].public_key.truncate(100);
        assert!(!keys_are_valid(&id, &u), "short kyber key");
        assert!(!keys_are_valid(&[0u8; 5], &upload(&ik)), "bad identity key");
    }
}
