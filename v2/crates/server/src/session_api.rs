//! HTTP endpoints for sessions (SR-A03).
//!
//! * `POST /v1/session/refresh`  rotate a refresh token
//! * `GET  /v1/session`          who am I (bearer access token)
//! * `POST /v1/session/logout`   end this device's session
//! * `POST /v1/session/logout-all` end every session of the account
//!
//! There is deliberately no endpoint that issues a first session yet: that
//! is the passkey login flow, which comes next. All token failures give the
//! same `401 invalid_token`, so a client cannot tell "unknown" from
//! "expired", "revoked" or "replayed".

use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::app::AppState;
use crate::error::ApiError;
use crate::pop;
use crate::sessions::{Principal, RefreshOutcome, SessionStore, TokenPair, ACCESS_TTL_SECS};
use crate::tokens::{self, TokenHash};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/session", get(whoami))
        .route("/v1/session/refresh", post(refresh))
        .route("/v1/session/logout", post(logout))
        .route("/v1/session/logout-all", post(logout_all))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefreshRequest {
    refresh_token: String,
    /// Unix seconds, signed together with the token (see `pop`).
    timestamp: u64,
    /// base64url Ed25519 signature by the device auth key.
    signature: String,
}

#[derive(Serialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: String,
    token_type: &'static str,
    expires_in: u64,
}

impl From<TokenPair> for TokenResponse {
    fn from(p: TokenPair) -> Self {
        Self {
            access_token: p.access.value,
            refresh_token: p.refresh.value,
            token_type: "Bearer",
            expires_in: ACCESS_TTL_SECS,
        }
    }
}

#[derive(Serialize)]
struct WhoAmI {
    account_id: Uuid,
    device_id: Uuid,
}

fn store(state: &AppState) -> Result<&SessionStore, ApiError> {
    state.sessions.as_ref().ok_or(ApiError::Unavailable)
}

fn bearer(headers: &HeaderMap) -> Option<TokenHash> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = value.strip_prefix("Bearer ")?;
    tokens::hash_presented(token)
}

async fn principal(state: &AppState, headers: &HeaderMap) -> Result<Principal, ApiError> {
    let store = store(state)?;
    let hash = bearer(headers).ok_or(ApiError::Unauthorized)?;
    store
        .authenticate(hash)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "authenticate failed");
            ApiError::Internal
        })?
        .ok_or(ApiError::Unauthorized)
}

async fn whoami(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<WhoAmI>, ApiError> {
    let p = principal(&state, &headers).await?;
    Ok(Json(WhoAmI {
        account_id: p.account_id,
        device_id: p.device_id,
    }))
}

async fn refresh(
    State(state): State<AppState>,
    body: Result<Json<RefreshRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let store = store(&state)?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    let hash = tokens::hash_presented(&req.refresh_token).ok_or(ApiError::Unauthorized)?;

    // Proof of possession: the request must be signed by the device's key.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| ApiError::Internal)?;
    if !pop::timestamp_fresh(req.timestamp, now) {
        return Err(ApiError::Unauthorized);
    }
    let key = store.refresh_auth_key(hash).await.map_err(|e| {
        tracing::error!(error = %e, "refresh key lookup failed");
        ApiError::Internal
    })?;
    // Unknown token, or a device without a registered key: fail closed.
    let Some(key) = key else {
        return Err(ApiError::Unauthorized);
    };
    if !pop::verify(
        &key,
        &pop::refresh_message(&hash, req.timestamp),
        &req.signature,
    ) {
        tracing::warn!("refresh with invalid device signature");
        store.audit_event("session.refresh_bad_proof").await;
        return Err(ApiError::Unauthorized);
    }

    let (outcome, pair) = store.refresh(hash).await.map_err(|e| {
        tracing::error!(error = %e, "refresh failed");
        ApiError::Internal
    })?;
    match (outcome, pair) {
        (RefreshOutcome::Rotated, Some(pair)) => {
            Ok(Json(TokenResponse::from(pair)).into_response())
        }
        (RefreshOutcome::Reused, _) => {
            tracing::warn!("refresh token reuse detected; session family revoked");
            Err(ApiError::Unauthorized)
        }
        _ => Err(ApiError::Unauthorized),
    }
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Result<StatusCode, ApiError> {
    let p = principal(&state, &headers).await?;
    store(&state)?.logout(&p).await.map_err(|e| {
        tracing::error!(error = %e, "logout failed");
        ApiError::Internal
    })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn logout_all(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let p = principal(&state, &headers).await?;
    store(&state)?.logout_all(&p).await.map_err(|e| {
        tracing::error!(error = %e, "logout-all failed");
        ApiError::Internal
    })?;
    Ok(StatusCode::NO_CONTENT)
}
