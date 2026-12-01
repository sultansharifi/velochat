//! Key schedule for Velochat calls (Phase 4, ADR-006, SR-C08).
//!
//! Every call starts from a 32-byte **call root** that only its members
//! have:
//!
//! * group call: the MLS exporter secret of the group's current epoch,
//!   label [`MLS_EXPORTER_LABEL`], empty context, 32 bytes;
//! * 1:1 call: [`CallRoot::random`], sent to the callee inside the
//!   libsignal-encrypted call offer.
//!
//! Two keys come out of it with HKDF-SHA256 (salt `velochat-call-v1`):
//!
//! | output | info | who sees it |
//! |---|---|---|
//! | [`CallRoot::join_secret`] | `join` | sent to the server (`POST /v1/calls/join`), which turns it into the LiveKit room name |
//! | [`CallRoot::frame_key`] | `frame` | **never leaves the device**: key material for LiveKit's end-to-end frame encryption (`ExternalE2EEKeyProvider.setKey`) |
//!
//! HKDF outputs under different `info` are independent, so the server,
//! which sees the join secret, learns nothing about the frame key, and the
//! SFU never receives either.
//!
//! In a group call the room stays the one named by the root of the epoch
//! the call started in, while the frame key follows the group: after every
//! commit (a member added or removed, a key update) each member derives the
//! new epoch's root and sets its frame key at [`key_index`] of that epoch.
//! A removed member does not get the next epoch's exporter secret, so it
//! may still reach the room but cannot decrypt any frame sent after the
//! commit.
//!
//! A voice room is a long-lived group call with audio only, and a screen
//! share is one more track under the same frame key. A member added while
//! the room is open cannot derive the starting epoch's root, so a member
//! sends the room's join secret in an MLS application message of the new
//! epoch (the server sees that secret anyway); the newcomer derives the
//! frame key of the current epoch, which gives no access to frames sent
//! before it joined (spike `g11`).

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// MLS exporter label for the call root of a group call.
pub const MLS_EXPORTER_LABEL: &str = "velochat-call";
/// Length of the call root, join secret and frame key.
pub const KEY_LEN: usize = 32;
/// Size of LiveKit's key ring (`keyringSize`); keys are indexed by epoch.
pub const KEY_RING_SIZE: u8 = 16;

const SALT: &[u8] = b"velochat-call-v1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CallKeyError {
    #[error("call root must be exactly 32 bytes")]
    BadLength,
    #[error("operating system random generator failed")]
    Random,
}

/// The secret a call's keys are derived from. Zeroed on drop, never
/// printed.
pub struct CallRoot([u8; KEY_LEN]);

impl Drop for CallRoot {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for CallRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CallRoot([redacted])")
    }
}

impl CallRoot {
    /// A fresh root for a 1:1 call, from the OS random generator.
    pub fn random() -> Result<Self, CallKeyError> {
        let mut b = [0u8; KEY_LEN];
        getrandom::fill(&mut b).map_err(|_| CallKeyError::Random)?;
        Ok(Self(b))
    }

    /// The root carried in a 1:1 call offer, or an MLS exporter secret
    /// (label [`MLS_EXPORTER_LABEL`], 32 bytes) for a group call.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CallKeyError> {
        let b: [u8; KEY_LEN] = bytes.try_into().map_err(|_| CallKeyError::BadLength)?;
        Ok(Self(b))
    }

    /// The bytes to put in the encrypted 1:1 call offer.
    pub fn to_offer_bytes(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(self.0)
    }

    fn expand(&self, info: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
        let hk = Hkdf::<Sha256>::new(Some(SALT), &self.0);
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        // 32 bytes is far below HKDF-SHA256's 8160-byte limit.
        if hk.expand(info, out.as_mut()).is_err() {
            unreachable!("HKDF output length is valid");
        }
        out
    }

    /// Sent to the server to join the call's LiveKit room.
    pub fn join_secret(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.expand(b"join")
    }

    /// Frame encryption key material. Stays on the device.
    pub fn frame_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.expand(b"frame")
    }
}

/// LiveKit key-ring slot for an MLS epoch (1:1 calls use epoch 0).
pub fn key_index(epoch: u64) -> u8 {
    (epoch % u64::from(KEY_RING_SIZE)) as u8
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use sha2::Digest;

    fn vector_root() -> CallRoot {
        // Input derived at run time so no literal key appears in the source.
        CallRoot::from_bytes(&Sha256::digest(b"velochat call-keys test vector")).unwrap()
    }

    #[test]
    fn matches_independent_hkdf_vectors() {
        // Computed with Python's hmac/hashlib (RFC 5869 by hand).
        let r = vector_root();
        assert_eq!(
            hex::encode(r.join_secret().as_ref()),
            "b0d754e47b571bcb0dd5c11bdb76a0e9da6598dda516b38a38a2aff1dd040655"
        );
        assert_eq!(
            hex::encode(r.frame_key().as_ref()),
            "83d0f858e21931714276b3db08f6d101e2983ecb787090077c90c005c22e957a"
        );
    }

    #[test]
    fn join_secret_and_frame_key_are_distinct_and_differ_per_call() {
        let a = CallRoot::random().unwrap();
        let b = CallRoot::random().unwrap();
        assert_ne!(*a.join_secret(), *a.frame_key());
        assert_ne!(*a.join_secret(), a.0);
        assert_ne!(*a.frame_key(), a.0);
        assert_ne!(*a.join_secret(), *b.join_secret());
        assert_ne!(*a.frame_key(), *b.frame_key());
    }

    #[test]
    fn offer_round_trips_and_wrong_lengths_are_refused() {
        let a = CallRoot::random().unwrap();
        let b = CallRoot::from_bytes(a.to_offer_bytes().as_ref()).unwrap();
        assert_eq!(*a.frame_key(), *b.frame_key());
        assert_eq!(
            CallRoot::from_bytes(&[0u8; 31]).unwrap_err(),
            CallKeyError::BadLength
        );
        assert_eq!(
            CallRoot::from_bytes(&[0u8; 33]).unwrap_err(),
            CallKeyError::BadLength
        );
    }

    #[test]
    fn debug_hides_the_root() {
        let a = CallRoot::random().unwrap();
        let shown = format!("{a:?}");
        assert_eq!(shown, "CallRoot([redacted])");
    }

    #[test]
    fn key_index_wraps_at_the_ring_size() {
        assert_eq!(key_index(0), 0);
        assert_eq!(key_index(15), 15);
        assert_eq!(key_index(16), 0);
        assert_eq!(key_index(u64::MAX), 15);
    }
}
