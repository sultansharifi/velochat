//! Proof of possession for refresh (SR-A03 "device-bound").
//!
//! The client signs, with the device's Ed25519 auth key:
//!
//! ```text
//! "velochat-refresh-v1\0" || SHA-256(refresh token bytes) || timestamp (u64, big-endian, unix seconds)
//! ```
//!
//! The refresh token itself is single-use, so replaying a signed request is
//! already caught as token reuse; the timestamp bounds how long a captured
//! request stays usable before that.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};

use crate::tokens::TokenHash;

pub const CONTEXT: &[u8] = b"velochat-refresh-v1\0";
/// Allowed clock difference between client and server.
pub const MAX_SKEW_SECS: u64 = 120;

pub fn refresh_message(token: &TokenHash, timestamp: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(CONTEXT.len() + 32 + 8);
    m.extend_from_slice(CONTEXT);
    m.extend_from_slice(&token.0);
    m.extend_from_slice(&timestamp.to_be_bytes());
    m
}

pub fn timestamp_fresh(timestamp: u64, now: u64) -> bool {
    timestamp.abs_diff(now) <= MAX_SKEW_SECS
}

/// Verify a base64url signature. Uses `verify_strict`, which rejects
/// malleable signatures and weak (small-order) public keys.
pub fn verify(public_key: &[u8], message: &[u8], signature_b64: &str) -> bool {
    let Ok(pk) = <[u8; 32]>::try_from(public_key) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    let Ok(sig_bytes) = URL_SAFE_NO_PAD.decode(signature_b64) else {
        return false;
    };
    let Ok(sig) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
        return false;
    };
    vk.verify_strict(message, &Signature::from_bytes(&sig))
        .is_ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn sign(k: &SigningKey, m: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(k.sign(m).to_bytes())
    }

    #[test]
    fn valid_signature_verifies() {
        let k = key(1);
        let m = refresh_message(&TokenHash([9; 32]), 1_700_000_000);
        assert!(verify(k.verifying_key().as_bytes(), &m, &sign(&k, &m)));
    }

    #[test]
    fn signature_is_bound_to_token_and_time() {
        let k = key(1);
        let m = refresh_message(&TokenHash([9; 32]), 1_700_000_000);
        let s = sign(&k, &m);
        let other_token = refresh_message(&TokenHash([8; 32]), 1_700_000_000);
        let other_time = refresh_message(&TokenHash([9; 32]), 1_700_000_001);
        assert!(!verify(k.verifying_key().as_bytes(), &other_token, &s));
        assert!(!verify(k.verifying_key().as_bytes(), &other_time, &s));
    }

    #[test]
    fn other_device_key_is_rejected() {
        let m = refresh_message(&TokenHash([9; 32]), 1);
        let s = sign(&key(1), &m);
        assert!(!verify(key(2).verifying_key().as_bytes(), &m, &s));
    }

    #[test]
    fn malformed_inputs_are_rejected() {
        let k = key(1);
        let m = refresh_message(&TokenHash([9; 32]), 1);
        let pk = k.verifying_key();
        assert!(!verify(&pk.as_bytes()[..31], &m, &sign(&k, &m)));
        assert!(!verify(pk.as_bytes(), &m, "not base64!"));
        assert!(!verify(
            pk.as_bytes(),
            &m,
            &URL_SAFE_NO_PAD.encode([0u8; 63])
        ));
        // Small-order public key (identity point) must be refused.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(!verify(&identity, &m, &URL_SAFE_NO_PAD.encode([0u8; 64])));
    }

    #[test]
    fn clock_skew_window() {
        assert!(timestamp_fresh(1000, 1000 + MAX_SKEW_SECS));
        assert!(timestamp_fresh(1000 + MAX_SKEW_SECS, 1000));
        assert!(!timestamp_fresh(1000, 1001 + MAX_SKEW_SECS));
    }
}
