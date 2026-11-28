//! Opaque bearer tokens.
//!
//! A token is 32 bytes from the OS CSPRNG, sent to the client as unpadded
//! base64url (43 characters). The server stores only SHA-256 of the raw
//! bytes, so a database dump yields no usable token. Token values never
//! implement `Debug`/`Display` in a way that reveals them.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

pub const TOKEN_BYTES: usize = 32;
const ENCODED_LEN: usize = 43;

/// The hash under which a token is stored and looked up.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TokenHash(pub [u8; 32]);

impl std::fmt::Debug for TokenHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenHash(..)")
    }
}

/// A freshly minted token: the value for the client and the hash for the DB.
pub struct NewToken {
    pub value: String,
    pub hash: TokenHash,
}

impl std::fmt::Debug for NewToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NewToken([redacted])")
    }
}

#[derive(Debug, thiserror::Error)]
#[error("random number generator unavailable")]
pub struct RngError;

pub fn mint() -> Result<NewToken, RngError> {
    let mut raw = [0u8; TOKEN_BYTES];
    getrandom::fill(&mut raw).map_err(|_| RngError)?;
    Ok(NewToken {
        value: URL_SAFE_NO_PAD.encode(raw),
        hash: hash_raw(&raw),
    })
}

/// Hash a token presented by a client. Malformed input returns `None`
/// without touching the database.
pub fn hash_presented(value: &str) -> Option<TokenHash> {
    if value.len() != ENCODED_LEN {
        return None;
    }
    let raw = URL_SAFE_NO_PAD.decode(value).ok()?;
    if raw.len() != TOKEN_BYTES {
        return None;
    }
    Some(hash_raw(&raw))
}

fn hash_raw(raw: &[u8]) -> TokenHash {
    TokenHash(Sha256::digest(raw).into())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn minted_token_round_trips_to_same_hash() {
        let t = mint().unwrap();
        assert_eq!(t.value.len(), ENCODED_LEN);
        assert_eq!(hash_presented(&t.value), Some(t.hash));
    }

    #[test]
    fn tokens_are_unique() {
        let a = mint().unwrap();
        let b = mint().unwrap();
        assert_ne!(a.value, b.value);
        assert_ne!(a.hash, b.hash);
    }

    #[test]
    fn malformed_tokens_are_rejected() {
        for bad in [
            "",
            "short",
            &"A".repeat(44),
            &"!".repeat(43),
            &"A".repeat(42),
        ] {
            assert_eq!(hash_presented(bad), None, "{bad}");
        }
    }

    #[test]
    fn debug_never_shows_secret() {
        let t = mint().unwrap();
        let shown = format!("{t:?} {:?}", t.hash);
        assert!(!shown.contains(&t.value));
    }
}
