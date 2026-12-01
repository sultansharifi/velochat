//! Push token registration (Phase 2).
//!
//! * `PUT /v1/push`     register this device's FCM or APNs token (bearer)
//! * `DELETE /v1/push`  turn wake-ups off for this device (bearer)
//!
//! See `push.rs`: wake-ups carry no content.

use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::put;
use axum::{Json, Router};
use serde::Deserialize;

use crate::app::AppState;
use crate::delivery::DeliveryStore;
use crate::error::ApiError;
use crate::session_api::principal;

pub fn routes() -> Router<AppState> {
    Router::new().route("/v1/push", put(register).delete(unregister))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterRequest {
    platform: String,
    token: String,
}

fn store(state: &AppState) -> Result<&DeliveryStore, ApiError> {
    state.delivery.as_ref().ok_or(ApiError::Unavailable)
}

/// The shapes FCM and APNs tokens have; the database checks again.
pub fn valid_token(platform: &str, token: &str) -> bool {
    match platform {
        "apns" => token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()),
        "fcm" => {
            (32..=4096).contains(&token.len())
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.'))
        }
        _ => false,
    }
}

async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<RegisterRequest>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    if !valid_token(&req.platform, &req.token) {
        return Err(ApiError::BadRequest);
    }
    match store
        .set_push_token(p.device_id, &req.platform, &req.token)
        .await
    {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(ApiError::Unauthorized),
        Err(e) => {
            tracing::error!(error = %e, "push token registration failed");
            Err(ApiError::Internal)
        }
    }
}

async fn unregister(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    store.clear_push_token(p.device_id).await.map_err(|e| {
        tracing::error!(error = %e, "push token removal failed");
        ApiError::Internal
    })?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::valid_token;

    #[test]
    fn token_shapes() {
        assert!(valid_token("apns", &"ab".repeat(32)));
        assert!(!valid_token("apns", &"ab".repeat(31)));
        assert!(!valid_token("apns", &"zz".repeat(32)));
        assert!(valid_token(
            "fcm",
            &format!("{}:APA91b{}", "c".repeat(11), "x_-".repeat(40))
        ));
        assert!(!valid_token("fcm", "short"));
        assert!(!valid_token("fcm", &format!("{} ;drop", "a".repeat(40))));
        assert!(!valid_token("sms", &"a".repeat(40)));
    }
}
