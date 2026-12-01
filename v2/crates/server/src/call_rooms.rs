//! LiveKit room access for group calls (Phase 4, ADR-006).
//!
//! * `POST /v1/calls/join` (bearer) `{call_secret}` → LiveKit URL and token
//!
//! The server keeps no call records and never learns who is in a call.
//! Every call has a 32-byte **call secret** that only its members have:
//! for a group call it is an MLS exporter secret of the group's current
//! epoch (label `velochat-call`), for a 1:1 call the caller makes a random
//! one and sends it inside the end-to-end encrypted call offer. The room
//! name is derived from it:
//!
//! ```text
//! room = base64url(SHA-256("velochat-call-room-v1\0" || call_secret))
//! ```
//!
//! so joining a room needs the secret (a 256-bit value that cannot be
//! guessed), and the server, which sees the secret only in passing and
//! keeps nothing, cannot list or link calls later. A member removed from a
//! group does not learn the next epoch's secret, so the group moves to a
//! new room with the next call. The LiveKit identity is random per join,
//! not the account or device id, so LiveKit cannot tell who is speaking
//! either; members recognise each other through the end-to-end encrypted
//! frame keys (ADR-006), which never reach the server.
//!
//! The token is signed HS256 with the LiveKit API secret, only grants
//! joining that one room (no room creation, listing, admin or recording),
//! and is accepted for 2 minutes; LiveKit keeps a joined participant in the
//! room with its own refreshed tokens.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::post;
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::app::AppState;
use crate::config::LivekitConfig;
use crate::error::ApiError;
use crate::session_api::principal;

/// How long a join token is accepted by LiveKit.
pub const TOKEN_TTL: Duration = Duration::from_secs(120);

pub fn routes() -> Router<AppState> {
    Router::new().route("/v1/calls/join", post(join))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinRequest {
    call_secret: String,
}

#[derive(Debug, Serialize)]
pub struct JoinReply {
    pub url: String,
    pub token: String,
    pub room: String,
    pub identity: String,
    pub expires_at_unix: u64,
}

/// LiveKit's video grant: join this room, publish and subscribe, nothing else.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VideoGrant {
    pub room: String,
    pub room_join: bool,
    pub can_publish: bool,
    pub can_subscribe: bool,
    pub can_publish_data: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub iss: String,
    pub sub: String,
    pub nbf: u64,
    pub exp: u64,
    pub jti: String,
    pub video: VideoGrant,
}

/// The room a call secret names.
pub fn room_name(call_secret: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(b"velochat-call-room-v1\0");
    h.update(call_secret);
    URL_SAFE_NO_PAD.encode(h.finalize())
}

/// A token for a fresh random identity in the room of `call_secret`.
pub fn issue(
    cfg: &LivekitConfig,
    call_secret: &[u8; 32],
    now: SystemTime,
) -> Result<JoinReply, ApiError> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| ApiError::Internal)?;
    let identity = URL_SAFE_NO_PAD.encode(id);
    let now = now
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let exp = now + TOKEN_TTL.as_secs();
    let room = room_name(call_secret);
    let claims = Claims {
        iss: cfg.api_key.clone(),
        sub: identity.clone(),
        // A little leeway for clocks that run behind the server's.
        nbf: now.saturating_sub(30),
        exp,
        jti: identity.clone(),
        video: VideoGrant {
            room: room.clone(),
            room_join: true,
            can_publish: true,
            can_subscribe: true,
            can_publish_data: true,
        },
    };
    let token = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(cfg.api_secret.expose().as_bytes()),
    )
    .map_err(|_| ApiError::Internal)?;
    Ok(JoinReply {
        url: cfg.url.clone(),
        token,
        room,
        identity,
        expires_at_unix: exp,
    })
}

async fn join(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<JoinRequest>, JsonRejection>,
) -> Result<Json<JoinReply>, ApiError> {
    let cfg = state.config.livekit.as_ref().ok_or(ApiError::Unavailable)?;
    principal(&state, &headers).await?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    let secret: [u8; 32] = URL_SAFE_NO_PAD
        .decode(req.call_secret.as_bytes())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(ApiError::BadRequest)?;
    issue(cfg, &secret, SystemTime::now()).map(Json)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::config::Secret;

    fn cfg() -> LivekitConfig {
        LivekitConfig {
            url: "wss://media.example.org".into(),
            api_key: "vckey".into(),
            api_secret: Secret::new("livekit-test-secret-0123456789abcdef0123"),
        }
    }

    fn secret() -> [u8; 32] {
        let mut s = [0u8; 32];
        getrandom::fill(&mut s).expect("os rng");
        s
    }

    #[test]
    fn room_is_bound_to_the_secret_and_reveals_nothing_of_it() {
        let a = secret();
        let b = secret();
        assert_eq!(room_name(&a), room_name(&a));
        assert_ne!(room_name(&a), room_name(&b));
        assert_eq!(room_name(&a).len(), 43);
        assert!(!room_name(&a).contains(&URL_SAFE_NO_PAD.encode(a)));
    }

    #[test]
    fn token_grants_only_that_room_and_expires() {
        let s = secret();
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let r = issue(&cfg(), &s, now).expect("issue");
        let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
        v.validate_exp = false;
        v.validate_nbf = false;
        let c = jsonwebtoken::decode::<Claims>(
            &r.token,
            &jsonwebtoken::DecodingKey::from_secret(cfg().api_secret.expose().as_bytes()),
            &v,
        )
        .expect("valid HS256 token")
        .claims;
        assert_eq!(c.iss, "vckey");
        assert_eq!(c.sub, r.identity);
        assert_eq!(c.exp, 1_700_000_120);
        assert_eq!(r.expires_at_unix, c.exp);
        assert_eq!(
            c.video,
            VideoGrant {
                room: room_name(&s),
                room_join: true,
                can_publish: true,
                can_subscribe: true,
                can_publish_data: true,
            }
        );
        // No admin, create, list or record grants appear in the token at all.
        let payload = r.token.split('.').nth(1).expect("payload");
        let json = String::from_utf8(URL_SAFE_NO_PAD.decode(payload).expect("b64")).expect("utf8");
        for grant in [
            "roomAdmin",
            "roomCreate",
            "roomList",
            "roomRecord",
            "hidden",
            "agent",
        ] {
            assert!(!json.contains(grant), "token has {grant}");
        }
    }

    #[test]
    fn each_join_gets_a_new_identity() {
        let s = secret();
        let now = SystemTime::now();
        let a = issue(&cfg(), &s, now).expect("issue");
        let b = issue(&cfg(), &s, now).expect("issue");
        assert_eq!(a.room, b.room);
        assert_ne!(a.identity, b.identity);
    }
}
