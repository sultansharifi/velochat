//! Safety numbers and verification state (Phase 2).
//!
//! A safety number is libsignal's `Fingerprint` (version 2, 5200 SHA-512
//! iterations, as Signal) over both accounts' ids and identity keys: 60
//! digits to compare aloud and a QR payload to scan. If the server handed
//! either side a key that is not the other's, the numbers differ.
//!
//! Verification state lives in the encrypted store: the identity key the
//! user verified is kept, so a later key change shows as
//! [`Verification::ChangedSinceVerified`] until the user verifies again.
//! A changed key is never trusted silently: libsignal refuses it
//! (`is_trusted_identity`) until the app calls
//! [`EncryptedStore::accept_new_identity`] after warning the user.

use libsignal_protocol::{Fingerprint, IdentityKey, ProtocolAddress};
use rusqlite::{params, OptionalExtension};

use crate::{addr, EncryptedStore, StoreError};

const VERSION: u32 = 2;
const ITERATIONS: u32 = 5200;

pub(crate) const SCHEMA_V4: &str = "begin;
     create table verified (address text primary key, identity_key blob not null);
     pragma user_version = 4;
     commit;";

/// What to show the user and encode in the QR code.
#[derive(Clone, PartialEq, Eq)]
pub struct SafetyNumber {
    /// 60 digits (12 groups of 5), the same on both phones.
    pub digits: String,
    /// This side's QR payload; the other phone scans it with [`compare_scanned`].
    pub qr: Vec<u8>,
}

impl std::fmt::Debug for SafetyNumber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SafetyNumber(..)")
    }
}

/// Safety number between this account and a contact, from stable ids
/// (16-byte account UUIDs) and identity keys.
pub fn safety_number(
    local_id: &[u8],
    local_key: &IdentityKey,
    remote_id: &[u8],
    remote_key: &IdentityKey,
) -> Result<SafetyNumber, StoreError> {
    let f = Fingerprint::new(
        VERSION, ITERATIONS, local_id, local_key, remote_id, remote_key,
    )
    .map_err(|e| StoreError::Fingerprint(e.to_string()))?;
    Ok(SafetyNumber {
        digits: f
            .display_string()
            .map_err(|e| StoreError::Fingerprint(e.to_string()))?,
        qr: f
            .scannable
            .serialize()
            .map_err(|e| StoreError::Fingerprint(e.to_string()))?,
    })
}

/// True only when `scanned` (the other phone's QR payload) matches ours.
/// Compared in constant time by libsignal; a malformed or other-version
/// payload is false.
pub fn compare_scanned(ours: &SafetyNumber, scanned: &[u8]) -> bool {
    libsignal_protocol::ScannableFingerprint::deserialize(&ours.qr)
        .and_then(|f| f.compare(scanned))
        .unwrap_or(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verification {
    /// Never verified.
    Unverified,
    /// The current identity key is the one the user verified.
    Verified,
    /// The user verified an earlier key; the contact's key has changed since.
    ChangedSinceVerified,
}

impl EncryptedStore {
    /// Record that the user verified `key` for `address` (numbers compared
    /// or QR scanned). Refused unless `key` is the identity currently saved.
    pub fn mark_verified(
        &self,
        address: &ProtocolAddress,
        key: &IdentityKey,
    ) -> Result<(), StoreError> {
        if self.saved_identity(address)?.as_ref() != Some(key) {
            return Err(StoreError::NotCurrentIdentity);
        }
        self.conn.execute(
            "insert into verified (address, identity_key) values (?1, ?2)
             on conflict (address) do update set identity_key = excluded.identity_key",
            params![addr(address), key.serialize().as_ref()],
        )?;
        Ok(())
    }

    /// Remove a verification (user choice).
    pub fn clear_verified(&self, address: &ProtocolAddress) -> Result<(), StoreError> {
        self.conn
            .execute("delete from verified where address = ?1", [addr(address)])?;
        Ok(())
    }

    pub fn verification(&self, address: &ProtocolAddress) -> Result<Verification, StoreError> {
        let verified: Option<Vec<u8>> = self
            .conn
            .query_row(
                "select identity_key from verified where address = ?1",
                [addr(address)],
                |r| r.get(0),
            )
            .optional()?;
        let Some(v) = verified else {
            return Ok(Verification::Unverified);
        };
        let current = self.saved_identity(address)?;
        Ok(match current {
            Some(k) if k.serialize().as_ref() == v.as_slice() => Verification::Verified,
            _ => Verification::ChangedSinceVerified,
        })
    }

    /// Trust a contact's new identity key after the app warned the user.
    /// The old verification is kept, so the contact shows as changed since
    /// verified until the user verifies the new number.
    pub fn accept_new_identity(
        &self,
        address: &ProtocolAddress,
        key: &IdentityKey,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "insert into identities (address, identity_key) values (?1, ?2)
             on conflict (address) do update set identity_key = excluded.identity_key",
            params![addr(address), key.serialize().as_ref()],
        )?;
        Ok(())
    }

    fn saved_identity(&self, address: &ProtocolAddress) -> Result<Option<IdentityKey>, StoreError> {
        let k: Option<Vec<u8>> = self
            .conn
            .query_row(
                "select identity_key from identities where address = ?1",
                [addr(address)],
                |r| r.get(0),
            )
            .optional()?;
        Ok(k.map(|k| IdentityKey::decode(&k)).transpose()?)
    }
}
