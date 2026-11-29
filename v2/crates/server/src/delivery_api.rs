//! Encrypted message delivery API (Phase 2).
//!
//! * `POST /v1/messages`      store one envelope per recipient device
//! * `GET  /v1/messages`      this device's pending envelopes (oldest first)
//! * `POST /v1/messages/ack`  delete envelopes this device has processed
//!
//! All routes need a bearer access token. Payloads are base64url (no
//! padding) ciphertext from libsignal; the server never decrypts them and
//! stores no sender. A send must cover exactly the recipient's active
//! devices (minus the sending device); otherwise it answers 409 with the
//! missing and extra device ids and stores nothing.

use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::app::AppState;
use crate::delivery::{DeliveryStore, SendError};
use crate::error::ApiError;
use crate::session_api::principal;

/// Devices per send. Accounts with more active devices cannot be reached
/// until some are unlinked; the limit keeps one request bounded.
pub const MAX_DEVICES_PER_SEND: usize = 16;
/// Envelopes returned per fetch.
pub const FETCH_LIMIT: i32 = 100;
/// Ids per acknowledgement.
pub const MAX_ACK: usize = 100;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/messages", post(send).get(fetch))
        .route("/v1/messages/ack", post(ack))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OutgoingJson {
    device_id: Uuid,
    payload: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendRequest {
    recipient: Uuid,
    idempotency_key: String,
    messages: Vec<OutgoingJson>,
}

#[derive(Serialize)]
struct MismatchJson {
    error: &'static str,
    missing_devices: Vec<Uuid>,
    extra_devices: Vec<Uuid>,
}

#[derive(Serialize)]
struct EnvelopeJson {
    id: Uuid,
    payload: String,
    received_at: i64,
}

#[derive(Serialize)]
struct FetchResponse {
    messages: Vec<EnvelopeJson>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckRequest {
    ids: Vec<Uuid>,
}

#[derive(Serialize)]
struct AckResponse {
    acknowledged: i64,
}

fn store(state: &AppState) -> Result<&DeliveryStore, ApiError> {
    state.delivery.as_ref().ok_or(ApiError::Unavailable)
}

fn b64(s: &str) -> Result<Vec<u8>, ApiError> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| ApiError::BadRequest)
}

async fn send(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<SendRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    if req.messages.is_empty() || req.messages.len() > MAX_DEVICES_PER_SEND {
        return Err(ApiError::BadRequest);
    }
    let idem = b64(&req.idempotency_key)?;
    if !(16..=32).contains(&idem.len()) {
        return Err(ApiError::BadRequest);
    }
    let devices: Vec<Uuid> = req.messages.iter().map(|m| m.device_id).collect();
    let payloads = req
        .messages
        .iter()
        .map(|m| match b64(&m.payload)? {
            v if v.is_empty() => Err(ApiError::BadRequest),
            v => Ok(v),
        })
        .collect::<Result<Vec<_>, _>>()?;
    match store
        .send(p.device_id, req.recipient, &devices, &payloads, &idem)
        .await
    {
        Ok(()) => Ok(StatusCode::NO_CONTENT.into_response()),
        Err(SendError::Mismatch { missing, extra }) => Ok((
            StatusCode::CONFLICT,
            Json(MismatchJson {
                error: "device_mismatch",
                missing_devices: missing,
                extra_devices: extra,
            }),
        )
            .into_response()),
        Err(SendError::SenderInactive) => Err(ApiError::Unauthorized),
        Err(SendError::NoRecipient) => Err(ApiError::NotFound),
        Err(SendError::QueueFull) => Err(ApiError::QueueFull),
        Err(SendError::Invalid) => Err(ApiError::BadRequest),
        Err(SendError::Store(e)) => {
            tracing::error!(error = %e, "message send failed");
            Err(ApiError::Internal)
        }
    }
}

async fn fetch(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<FetchResponse>, ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    let found = store.fetch(p.device_id, FETCH_LIMIT).await.map_err(|e| {
        tracing::error!(error = %e, "message fetch failed");
        ApiError::Internal
    })?;
    Ok(Json(FetchResponse {
        messages: found
            .into_iter()
            .map(|e| EnvelopeJson {
                id: e.id,
                payload: URL_SAFE_NO_PAD.encode(&e.payload),
                received_at: e.received_at,
            })
            .collect(),
    }))
}

async fn ack(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<AckRequest>, JsonRejection>,
) -> Result<Json<AckResponse>, ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    if req.ids.is_empty() || req.ids.len() > MAX_ACK {
        return Err(ApiError::BadRequest);
    }
    let n = store.ack(p.device_id, &req.ids).await.map_err(|e| {
        tracing::error!(error = %e, "message ack failed");
        ApiError::Internal
    })?;
    Ok(Json(AckResponse { acknowledged: n }))
}
