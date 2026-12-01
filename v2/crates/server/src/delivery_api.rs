//! Encrypted message delivery API (Phase 2).
//!
//! * `POST /v1/messages`      store one envelope per recipient device
//! * `GET  /v1/messages`      this device's pending envelopes (oldest first)
//! * `POST /v1/messages/ack`  delete envelopes this device has processed
//! * `POST /v1/messages/unidentified` sealed-sender send without account
//!   credentials, authorised by the recipient's unidentified access key
//! * `PUT  /v1/messages/access-key` set this account's access key
//! * `POST /v1/groups`        register an MLS group id and its epoch-0 token
//! * `POST /v1/groups/{id}/messages` send one MLS message to all members'
//!   devices, authorised by the group token; commits are ordered by epoch
//!
//! All routes need a bearer access token. Payloads are base64url (no
//! padding) ciphertext from libsignal; the server never decrypts them and
//! stores no sender. A send must cover exactly the recipient's active
//! devices (minus the sending device); otherwise it answers 409 with the
//! missing and extra device ids and stores nothing.

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::app::AppState;
use crate::delivery::{DeliveryStore, GroupError, Recipient, SendError};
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
        .route("/v1/messages/unidentified", post(send_unidentified))
        .route("/v1/messages/access-key", put(set_access_key))
        .route("/v1/groups", post(create_group))
        .route("/v1/groups/{group_id}/messages", post(group_send))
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

/// Validated send body: (devices, payloads, idempotency key).
type Parsed = (Uuid, Vec<Uuid>, Vec<Vec<u8>>, Vec<u8>);

fn parse_send(body: Result<Json<SendRequest>, JsonRejection>) -> Result<Parsed, ApiError> {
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
    Ok((req.recipient, devices, payloads, idem))
}

fn send_response(res: Result<(), SendError>) -> Result<Response, ApiError> {
    match res {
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

async fn send(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<SendRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    let (recipient, devices, payloads, idem) = parse_send(body)?;
    let res = store
        .send(p.device_id, recipient, &devices, &payloads, &idem)
        .await;
    if res.is_ok() {
        crate::push::wake_devices(&state, devices);
    }
    send_response(res)
}

/// Header carrying the recipient's 16-byte unidentified access key.
pub const ACCESS_KEY_HEADER: &str = "unidentified-access-key";

/// Sealed-sender send with no account credentials. The caller proves it is
/// allowed to write to the recipient by presenting the recipient's access
/// key; the server learns nothing about who sends. A bearer token on this
/// route is refused so a client cannot link the two by mistake.
async fn send_unidentified(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<SendRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let store = store(&state)?;
    if headers.contains_key(axum::http::header::AUTHORIZATION) {
        return Err(ApiError::BadRequest);
    }
    let key = headers
        .get(ACCESS_KEY_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| URL_SAFE_NO_PAD.decode(v).ok())
        .filter(|k| k.len() == ACCESS_KEY_LEN)
        .ok_or(ApiError::Unauthorized)?;
    let (recipient, devices, payloads, idem) = parse_send(body)?;
    let hash = Sha256::digest(&key);
    let res = store
        .send_unidentified(recipient, &hash, &devices, &payloads, &idem)
        .await;
    if res.is_ok() {
        crate::push::wake_devices(&state, devices);
    }
    send_response(res)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessKeyRequest {
    key: String,
}

/// Access keys are 16 bytes, derived by the app from the profile key.
pub const ACCESS_KEY_LEN: usize = 16;

async fn set_access_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<AccessKeyRequest>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    let key = b64(&req.key)?;
    if key.len() != ACCESS_KEY_LEN {
        return Err(ApiError::BadRequest);
    }
    let ok = store
        .set_access_key(p.device_id, &Sha256::digest(&key))
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "access key update failed");
            ApiError::Internal
        })?;
    if ok {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::Unauthorized)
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

/// Header carrying the MLS-exporter-derived group token (32 bytes).
pub const GROUP_TOKEN_HEADER: &str = "group-token";
/// Recipient accounts per group send.
pub const MAX_GROUP_ACCOUNTS: usize = 100;
/// Recipient devices per group send.
pub const MAX_GROUP_DEVICES: usize = 500;

fn group_id(s: &str) -> Result<Vec<u8>, ApiError> {
    let id = b64(s)?;
    if (16..=64).contains(&id.len()) {
        Ok(id)
    } else {
        Err(ApiError::BadRequest)
    }
}

fn hash32(s: &str) -> Result<Vec<u8>, ApiError> {
    let h = b64(s)?;
    if h.len() == 32 {
        Ok(h)
    } else {
        Err(ApiError::BadRequest)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateGroupRequest {
    group_id: String,
    token_hash: String,
}

/// Registers a group for ordering. Needs a signed-in device so anonymous
/// clients cannot fill the table; the server learns only that this account
/// created some group id.
async fn create_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<CreateGroupRequest>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let store = store(&state)?;
    principal(&state, &headers).await?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    let gid = group_id(&req.group_id)?;
    let th = hash32(&req.token_hash)?;
    match store.create_group(&gid, &th).await {
        Ok(()) => Ok(StatusCode::CREATED),
        Err(GroupError::Exists) => Err(ApiError::GroupExists),
        Err(GroupError::Invalid) => Err(ApiError::BadRequest),
        Err(e) => {
            tracing::error!(error = %e, "group create failed");
            Err(ApiError::Internal)
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecipientJson {
    account: Uuid,
    devices: Vec<Uuid>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupSendRequest {
    /// Set for a commit: the epoch it was created in.
    commit_epoch: Option<i64>,
    /// SHA-256 of the next epoch's group token; required with a commit.
    next_token_hash: Option<String>,
    payload: String,
    idempotency_key: String,
    recipients: Vec<RecipientJson>,
}

#[derive(Serialize)]
struct GroupSendResponse {
    epoch: i64,
}

#[derive(Serialize)]
struct StaleJson {
    error: &'static str,
    epoch: i64,
}

#[derive(Serialize)]
struct AccountMismatchJson {
    account: Uuid,
    missing_devices: Vec<Uuid>,
    extra_devices: Vec<Uuid>,
    gone: bool,
}

#[derive(Serialize)]
struct GroupMismatchJson {
    error: &'static str,
    accounts: Vec<AccountMismatchJson>,
}

/// No account credentials: the group token is the authorisation, so the
/// server does not learn which member wrote. A bearer token is refused.
/// The sending device may list itself and gets its own copy back.
async fn group_send(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(gid): Path<String>,
    body: Result<Json<GroupSendRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let store = store(&state)?;
    if headers.contains_key(axum::http::header::AUTHORIZATION) {
        return Err(ApiError::BadRequest);
    }
    let token = headers
        .get(GROUP_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| URL_SAFE_NO_PAD.decode(v).ok())
        .filter(|t| t.len() == 32)
        .ok_or(ApiError::Unauthorized)?;
    let gid = group_id(&gid)?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    let devices: usize = req.recipients.iter().map(|r| r.devices.len()).sum();
    if req.recipients.is_empty()
        || req.recipients.len() > MAX_GROUP_ACCOUNTS
        || devices > MAX_GROUP_DEVICES
        || req.recipients.iter().any(|r| r.devices.is_empty())
    {
        return Err(ApiError::BadRequest);
    }
    let mut seen = std::collections::HashSet::new();
    if !req.recipients.iter().all(|r| seen.insert(r.account)) {
        return Err(ApiError::BadRequest);
    }
    let payload = b64(&req.payload)?;
    let idem = b64(&req.idempotency_key)?;
    if payload.is_empty() || !(16..=32).contains(&idem.len()) {
        return Err(ApiError::BadRequest);
    }
    let next = req.next_token_hash.as_deref().map(hash32).transpose()?;
    let commit = match (req.commit_epoch, next.as_deref()) {
        (None, None) => None,
        (Some(e), Some(n)) if e >= 0 => Some((e, n)),
        _ => return Err(ApiError::BadRequest),
    };
    let recipients: Vec<Recipient> = req
        .recipients
        .into_iter()
        .map(|r| Recipient {
            account: r.account,
            devices: r.devices,
        })
        .collect();
    let token_hash = Sha256::digest(&token);
    match store
        .group_send(&gid, &token_hash, commit, &payload, &recipients, &idem)
        .await
    {
        Ok(epoch) => {
            crate::push::wake_devices(
                &state,
                recipients.into_iter().flat_map(|r| r.devices).collect(),
            );
            Ok(Json(GroupSendResponse { epoch }).into_response())
        }
        Err(GroupError::StaleEpoch(epoch)) => Ok((
            StatusCode::CONFLICT,
            Json(StaleJson {
                error: "stale_epoch",
                epoch,
            }),
        )
            .into_response()),
        Err(GroupError::Mismatch(list)) => Ok((
            StatusCode::CONFLICT,
            Json(GroupMismatchJson {
                error: "device_mismatch",
                accounts: list
                    .into_iter()
                    .map(|m| AccountMismatchJson {
                        account: m.account,
                        missing_devices: m.missing,
                        extra_devices: m.extra,
                        gone: m.gone,
                    })
                    .collect(),
            }),
        )
            .into_response()),
        Err(GroupError::Denied) => Err(ApiError::Unauthorized),
        Err(GroupError::QueueFull) => Err(ApiError::QueueFull),
        Err(GroupError::Invalid) | Err(GroupError::Exists) => Err(ApiError::BadRequest),
        Err(GroupError::Store(e)) => {
            tracing::error!(error = %e, "group send failed");
            Err(ApiError::Internal)
        }
    }
}
