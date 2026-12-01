//! Short-lived TURN credentials for calls (Phase 4, ADR-006, fixes legacy F-07).
//!
//! * `POST /v1/calls/turn` (bearer) → ICE servers for one call
//!
//! The legacy app shipped one long-lived TURN username and password in the
//! web bundle, so anyone could relay traffic through it. Here the server
//! and coturn share a secret (`use-auth-secret` / `static-auth-secret` in
//! coturn) and the server hands each signed-in device a credential that
//! coturn accepts only until it expires:
//!
//! ```text
//! username   = "<unix expiry>:<16 random bytes, base64url>"
//! credential = base64(HMAC-SHA1(secret, username))
//! ```
//!
//! This is coturn's "TURN REST API" scheme; HMAC-SHA1 is what coturn
//! verifies, and it is used here only as a MAC, where SHA-1's collision
//! weakness does not apply. The username carries no account or device id,
//! so the relay cannot tell who is calling. Only `turn:`/`turns:` URIs are
//! accepted in configuration and the reply asks clients to use the relay
//! only, so neither participant learns the other's IP address.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::post;
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::Serialize;

use crate::app::AppState;
use crate::config::TurnConfig;
use crate::error::ApiError;
use crate::session_api::principal;

pub fn routes() -> Router<AppState> {
    Router::new().route("/v1/calls/turn", post(turn))
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct IceServer {
    pub urls: Vec<String>,
    pub username: String,
    pub credential: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct TurnReply {
    pub ice_servers: Vec<IceServer>,
    /// Clients must set `iceTransportPolicy` to this (always `relay`).
    pub ice_transport_policy: &'static str,
    pub expires_at_unix: u64,
}

/// The credential coturn accepts for `username` under `secret`.
pub fn credential(secret: &[u8], username: &str) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    STANDARD.encode(ring::hmac::sign(&key, username.as_bytes()).as_ref())
}

/// Credentials valid from `now` for `cfg.ttl`. The opaque part of the
/// username is 16 fresh bytes from the OS random generator.
pub fn issue(cfg: &TurnConfig, now: SystemTime) -> Result<TurnReply, getrandom::Error> {
    let mut opaque = [0u8; 16];
    getrandom::fill(&mut opaque)?;
    let expires = now
        .checked_add(cfg.ttl)
        .unwrap_or(now)
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let username = format!("{expires}:{}", URL_SAFE_NO_PAD.encode(opaque));
    let credential = credential(cfg.secret.expose().as_bytes(), &username);
    Ok(TurnReply {
        ice_servers: vec![IceServer {
            urls: cfg.uris.clone(),
            username,
            credential,
        }],
        ice_transport_policy: "relay",
        expires_at_unix: expires,
    })
}

async fn turn(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<TurnReply>, ApiError> {
    let cfg = state.config.turn.as_ref().ok_or(ApiError::Unavailable)?;
    principal(&state, &headers).await?;
    issue(cfg, SystemTime::now())
        .map(Json)
        .map_err(|_| ApiError::Internal)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::config::Secret;

    fn cfg() -> TurnConfig {
        TurnConfig {
            uris: vec!["turns:media.example.org:5349?transport=tcp".into()],
            secret: Secret::new("velochat-test-turn-secret-0123456789"),
            ttl: Duration::from_secs(600),
        }
    }

    #[test]
    fn matches_coturn_rest_api_vector() {
        // Computed independently with Python's hmac/hashlib.
        assert_eq!(
            credential(
                b"velochat-test-turn-secret-0123456789",
                "1700000600:AAAAAAAAAAAAAAAAAAAAAA"
            ),
            "u1sV61Be+oyBxzODo05lmTsC40g="
        );
    }

    #[test]
    fn issue_sets_expiry_and_relay_policy() {
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let r = issue(&cfg(), now).expect("os rng");
        assert_eq!(r.expires_at_unix, 1_700_000_600);
        assert_eq!(r.ice_transport_policy, "relay");
        assert_eq!(r.ice_servers.len(), 1);
        let s = &r.ice_servers[0];
        let opaque = s
            .username
            .strip_prefix("1700000600:")
            .expect("expiry first");
        assert_eq!(URL_SAFE_NO_PAD.decode(opaque).expect("base64url").len(), 16);
        assert_eq!(
            s.credential,
            credential(cfg().secret.expose().as_bytes(), &s.username)
        );
        assert_eq!(s.urls, cfg().uris);
    }

    #[test]
    fn each_issue_gives_an_unlinkable_username() {
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let a = issue(&cfg(), now).expect("os rng");
        let b = issue(&cfg(), now).expect("os rng");
        assert_ne!(a.ice_servers[0].username, b.ice_servers[0].username);
        assert_ne!(a.ice_servers[0].credential, b.ice_servers[0].credential);
    }
}
