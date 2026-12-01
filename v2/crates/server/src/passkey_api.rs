//! Passkey (WebAuthn) sign-up and sign-in (ADR-005, SR-A01/SR-A02).
//!
//! * `POST /v1/register/start`  `{username}` → `{ceremony_id, options}`
//! * `POST /v1/register/finish` `{ceremony_id, credential, device}` → tokens
//! * `POST /v1/login/start`     `{username}` → `{ceremony_id, options}`
//! * `POST /v1/login/finish`    `{ceremony_id, credential, device}` → tokens
//! * `POST /v1/account/delete/start`  (bearer) → `{ceremony_id, options}`
//! * `POST /v1/account/delete/finish` (bearer) `{ceremony_id, credential}` → 204
//!
//! Deleting the account needs a fresh assertion with one of its passkeys,
//! not just an access token: a stolen token cannot destroy the account.
//! It removes every row that names the account (see migration 0013) and
//! then its encrypted backup.
//!
//! There are no passwords, no email and no phone number. Each successful
//! finish registers the calling device (its public identity key and its
//! Ed25519 auth key used for refresh proof of possession) and starts a
//! session for that device only.
//!
//! Every WebAuthn verification failure, unknown username, expired or reused
//! ceremony gives the same `401 invalid_token`. Usernames are public
//! handles, so `login/start` revealing that a name exists is accepted; the
//! per-IP rate limit bounds probing.

use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use webauthn_rs::prelude::{
    CreationChallengeResponse, Passkey, PasskeyAuthentication, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse,
};
use webauthn_rs::Webauthn;

use crate::app::AppState;
use crate::error::ApiError;
use crate::passkeys::{CeremonyKind, NewDevice, SignUpError};
use crate::session_api::{principal, store, TokenResponse};
use crate::sessions::SessionStore;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/register/start", post(register_start))
        .route("/v1/register/finish", post(register_finish))
        .route("/v1/login/start", post(login_start))
        .route("/v1/login/finish", post(login_finish))
        .route("/v1/account/delete/start", post(delete_start))
        .route("/v1/account/delete/finish", post(delete_finish))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartRequest {
    username: String,
}

#[derive(Serialize)]
struct RegisterStartResponse {
    ceremony_id: Uuid,
    options: CreationChallengeResponse,
}

#[derive(Serialize)]
struct LoginStartResponse {
    ceremony_id: Uuid,
    options: RequestChallengeResponse,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceKeys {
    /// base64url Signal identity public key.
    identity_key: String,
    registration_id: i32,
    /// base64url Ed25519 public key for refresh proof of possession.
    auth_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterFinishRequest {
    ceremony_id: Uuid,
    credential: RegisterPublicKeyCredential,
    device: DeviceKeys,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginFinishRequest {
    ceremony_id: Uuid,
    credential: PublicKeyCredential,
    device: DeviceKeys,
}

#[derive(Serialize)]
struct SignedIn {
    account_id: Uuid,
    device_id: Uuid,
    #[serde(flatten)]
    tokens: TokenResponse,
}

fn internal(what: &'static str) -> impl FnOnce(crate::sessions::StoreError) -> ApiError {
    move |e| {
        tracing::error!(error = %e, what, "passkey store error");
        ApiError::Internal
    }
}

fn deps(state: &AppState) -> Result<(&SessionStore, &Webauthn), ApiError> {
    let store = store(state)?;
    let wa = state.webauthn.as_deref().ok_or(ApiError::Unavailable)?;
    Ok((store, wa))
}

/// Same rule as the `identity.accounts.username` check constraint.
pub fn valid_username(u: &str) -> bool {
    let len = u.len();
    (5..=32).contains(&len)
        && u.starts_with(|c: char| c.is_ascii_lowercase())
        && u.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn parse_device(d: &DeviceKeys) -> Result<NewDevice, ApiError> {
    let identity_key = URL_SAFE_NO_PAD
        .decode(&d.identity_key)
        .map_err(|_| ApiError::BadRequest)?;
    if !(32..=64).contains(&identity_key.len()) {
        return Err(ApiError::BadRequest);
    }
    if !(1..=16380).contains(&d.registration_id) {
        return Err(ApiError::BadRequest);
    }
    let auth_key = URL_SAFE_NO_PAD
        .decode(&d.auth_key)
        .map_err(|_| ApiError::BadRequest)?;
    let bytes: [u8; 32] = auth_key
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::BadRequest)?;
    // Must be a valid, non-weak Ed25519 point or refresh could never verify.
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| ApiError::BadRequest)?;
    if vk.is_weak() {
        return Err(ApiError::BadRequest);
    }
    Ok(NewDevice {
        identity_key,
        registration_id: d.registration_id,
        auth_key,
    })
}

fn to_json<T: Serialize>(v: &T) -> Result<serde_json::Value, ApiError> {
    serde_json::to_value(v).map_err(|_| ApiError::Internal)
}

async fn register_start(
    State(state): State<AppState>,
    body: Result<Json<StartRequest>, JsonRejection>,
) -> Result<Json<RegisterStartResponse>, ApiError> {
    let (store, wa) = deps(&state)?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    if !valid_username(&req.username) {
        return Err(ApiError::BadRequest);
    }
    if store
        .username_exists(&req.username)
        .await
        .map_err(internal("username lookup"))?
    {
        return Err(ApiError::Conflict);
    }
    // The account id is fixed now and becomes the WebAuthn user handle.
    let account = Uuid::new_v4();
    let (options, reg): (_, PasskeyRegistration) = wa
        .start_passkey_registration(account, &req.username, &req.username, None)
        .map_err(|e| {
            tracing::error!(error = %e, "start registration failed");
            ApiError::Internal
        })?;
    let ceremony_id = store
        .create_ceremony(
            CeremonyKind::Register,
            &to_json(&reg)?,
            account,
            Some(&req.username),
        )
        .await
        .map_err(internal("create ceremony"))?;
    Ok(Json(RegisterStartResponse {
        ceremony_id,
        options,
    }))
}

async fn register_finish(
    State(state): State<AppState>,
    body: Result<Json<RegisterFinishRequest>, JsonRejection>,
) -> Result<Json<SignedIn>, ApiError> {
    let (store, wa) = deps(&state)?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    let device = parse_device(&req.device)?;
    let ceremony = store
        .take_ceremony(req.ceremony_id, CeremonyKind::Register)
        .await
        .map_err(internal("take ceremony"))?
        .ok_or(ApiError::Unauthorized)?;
    let username = ceremony.username.ok_or(ApiError::Internal)?;
    let reg: PasskeyRegistration =
        serde_json::from_value(ceremony.state).map_err(|_| ApiError::Internal)?;
    let passkey = wa
        .finish_passkey_registration(&req.credential, &reg)
        .map_err(|e| {
            tracing::warn!(error = %e, "passkey registration rejected");
            ApiError::Unauthorized
        })?;
    let (device_id, pair) = store
        .register_account(
            ceremony.account_id,
            &username,
            passkey.cred_id().as_ref(),
            &to_json(&passkey)?,
            &device,
        )
        .await
        .map_err(|e| match e {
            SignUpError::UsernameTaken => ApiError::Conflict,
            SignUpError::Invalid => ApiError::BadRequest,
            SignUpError::Store(e) => internal("register account")(e),
        })?;
    Ok(Json(SignedIn {
        account_id: ceremony.account_id,
        device_id,
        tokens: pair.into(),
    }))
}

async fn login_start(
    State(state): State<AppState>,
    body: Result<Json<StartRequest>, JsonRejection>,
) -> Result<Json<LoginStartResponse>, ApiError> {
    let (store, wa) = deps(&state)?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    if !valid_username(&req.username) {
        return Err(ApiError::Unauthorized);
    }
    let (account, stored) = store
        .login_passkeys(&req.username)
        .await
        .map_err(internal("passkey lookup"))?;
    let Some(account) = account else {
        return Err(ApiError::Unauthorized);
    };
    let passkeys: Vec<Passkey> = stored
        .into_iter()
        .map(serde_json::from_value)
        .collect::<Result<_, _>>()
        .map_err(|_| ApiError::Internal)?;
    let (options, auth): (_, PasskeyAuthentication) =
        wa.start_passkey_authentication(&passkeys).map_err(|e| {
            tracing::error!(error = %e, "start authentication failed");
            ApiError::Internal
        })?;
    let ceremony_id = store
        .create_ceremony(
            CeremonyKind::Login,
            &to_json(&auth)?,
            account,
            Some(&req.username),
        )
        .await
        .map_err(internal("create ceremony"))?;
    Ok(Json(LoginStartResponse {
        ceremony_id,
        options,
    }))
}

async fn login_finish(
    State(state): State<AppState>,
    body: Result<Json<LoginFinishRequest>, JsonRejection>,
) -> Result<Json<SignedIn>, ApiError> {
    let (store, wa) = deps(&state)?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    let device = parse_device(&req.device)?;
    let ceremony = store
        .take_ceremony(req.ceremony_id, CeremonyKind::Login)
        .await
        .map_err(internal("take ceremony"))?
        .ok_or(ApiError::Unauthorized)?;
    let username = ceremony.username.ok_or(ApiError::Internal)?;
    let auth: PasskeyAuthentication =
        serde_json::from_value(ceremony.state).map_err(|_| ApiError::Internal)?;
    // Verifies challenge, origin, RP ID, user verification, signature and
    // that the credential is one of those offered at start.
    let result = wa
        .finish_passkey_authentication(&req.credential, &auth)
        .map_err(|e| {
            tracing::warn!(error = %e, "passkey authentication rejected");
            ApiError::Unauthorized
        })?;
    // Re-read the account's passkeys: the account may have been deleted or
    // the passkey removed since the ceremony started.
    let (account, stored) = store
        .login_passkeys(&username)
        .await
        .map_err(internal("passkey lookup"))?;
    if account != Some(ceremony.account_id) {
        return Err(ApiError::Unauthorized);
    }
    let mut passkey = stored
        .into_iter()
        .filter_map(|v| serde_json::from_value::<Passkey>(v).ok())
        .find(|p| p.cred_id() == result.cred_id())
        .ok_or(ApiError::Unauthorized)?;
    passkey.update_credential(&result);
    let (device_id, pair) = store
        .login_new_device(
            ceremony.account_id,
            passkey.cred_id().as_ref(),
            &to_json(&passkey)?,
            &device,
        )
        .await
        .map_err(internal("register device"))?
        .ok_or(ApiError::Unauthorized)?;
    Ok(Json(SignedIn {
        account_id: ceremony.account_id,
        device_id,
        tokens: pair.into(),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteFinishRequest {
    ceremony_id: Uuid,
    credential: PublicKeyCredential,
}

async fn delete_start(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<LoginStartResponse>, ApiError> {
    let (store, wa) = deps(&state)?;
    let p = principal(&state, &headers).await?;
    let passkeys: Vec<Passkey> = store
        .account_passkeys(p.account_id)
        .await
        .map_err(internal("passkey lookup"))?
        .into_iter()
        .map(serde_json::from_value)
        .collect::<Result<_, _>>()
        .map_err(|_| ApiError::Internal)?;
    if passkeys.is_empty() {
        return Err(ApiError::Unauthorized);
    }
    let (options, auth): (_, PasskeyAuthentication) =
        wa.start_passkey_authentication(&passkeys).map_err(|e| {
            tracing::error!(error = %e, "start authentication failed");
            ApiError::Internal
        })?;
    let ceremony_id = store
        .create_ceremony(CeremonyKind::Delete, &to_json(&auth)?, p.account_id, None)
        .await
        .map_err(internal("create ceremony"))?;
    Ok(Json(LoginStartResponse {
        ceremony_id,
        options,
    }))
}

async fn delete_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<DeleteFinishRequest>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let (store, wa) = deps(&state)?;
    let p = principal(&state, &headers).await?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    let ceremony = store
        .take_ceremony(req.ceremony_id, CeremonyKind::Delete)
        .await
        .map_err(internal("take ceremony"))?
        .ok_or(ApiError::Unauthorized)?;
    // A ceremony started by another account's session is never usable.
    if ceremony.account_id != p.account_id {
        return Err(ApiError::Unauthorized);
    }
    let auth: PasskeyAuthentication =
        serde_json::from_value(ceremony.state).map_err(|_| ApiError::Internal)?;
    let result = wa
        .finish_passkey_authentication(&req.credential, &auth)
        .map_err(|e| {
            tracing::warn!(error = %e, "passkey authentication rejected");
            ApiError::Unauthorized
        })?;
    let deleted = store
        .delete_account(p.account_id, result.cred_id().as_ref())
        .await
        .map_err(internal("delete account"))?;
    if !deleted {
        return Err(ApiError::Unauthorized);
    }
    // The database is the record of truth and is committed first. If this
    // removal fails, the backup sweep deletes the file at its retention time.
    if let Some(backups) = &state.backups {
        if let Err(e) = backups.delete(p.account_id).await {
            tracing::error!(error = %e, "backup removal after account deletion failed");
        }
    }
    tracing::info!("account deleted");
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::valid_username;

    #[test]
    fn usernames_follow_the_database_rule() {
        assert!(valid_username("alice"));
        assert!(valid_username("a_1234"));
        assert!(!valid_username("abc"));
        assert!(!valid_username("Alice"));
        assert!(!valid_username("1alice"));
        assert!(!valid_username("alice-x"));
        assert!(!valid_username(&"a".repeat(33)));
        assert!(!valid_username("alicé"));
    }
}
