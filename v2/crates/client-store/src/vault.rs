//! Where the database key lives: the platform keystore, behind [`KeyVault`].
//!
//! The store's 32-byte key must never be written to disk next to the
//! database. Each app implements [`KeyVault`] over its platform keystore:
//!
//! * Android: a non-exportable AES-256-GCM key in the Android Keystore
//!   (StrongBox when the device has it) wraps the store key; only the
//!   wrapped bytes are kept in app-private storage.
//! * iOS: a Keychain generic-password item with
//!   `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, not synchronizable,
//!   so it never leaves the device in an iCloud or iTunes backup.
//! * Desktop: the OS credential store (DPAPI, macOS Keychain, Secret Service).
//!
//! This module holds the rules every platform follows, so they are written
//! and tested once:
//!
//! * a store is created only at an empty path, with a fresh random key that
//!   is saved in the vault before any database byte is written;
//! * a missing key is an error, never a reason to start a new, empty store;
//! * wiping deletes the key first. Once the key is gone, any copy of the
//!   file (a disk image, a forgotten backup) stays unreadable.

use std::path::{Path, PathBuf};

use libsignal_protocol::IdentityKeyPair;

use crate::{EncryptedStore, StoreError, StoreKey};

/// The platform keystore, as the store sees it. Implementations must keep
/// the key bytes out of logs, crash reports and cloud backups.
pub trait KeyVault {
    /// The key saved under `label`, or `None` if there is none.
    fn load(&self, label: &str) -> Result<Option<StoreKey>, VaultError>;
    /// Save `key` under `label`, replacing any key there.
    fn save(&self, label: &str, key: &StoreKey) -> Result<(), VaultError>;
    /// Delete the key under `label`. Deleting a missing key is not an error.
    fn delete(&self, label: &str) -> Result<(), VaultError>;
}

/// A keystore failure, described without key material.
#[derive(Debug, thiserror::Error)]
#[error("keystore: {0}")]
pub struct VaultError(pub String);

/// Files SQLCipher keeps for one store: the database and its WAL journal.
fn store_files(path: &Path) -> [PathBuf; 3] {
    let with = |suffix: &str| {
        let mut p = path.as_os_str().to_owned();
        p.push(suffix);
        PathBuf::from(p)
    };
    [path.to_path_buf(), with("-wal"), with("-shm")]
}

impl EncryptedStore {
    /// Create a new store at an empty `path`, with a fresh key saved in
    /// `vault` under `label` before the database is written.
    ///
    /// A key already under `label` belongs to no store (the path is empty),
    /// for example after a crash between saving the key and creating the
    /// file, so it is replaced.
    pub fn create_in_vault(
        path: &Path,
        vault: &dyn KeyVault,
        label: &str,
        identity: &IdentityKeyPair,
        registration_id: u32,
    ) -> Result<Self, StoreError> {
        if store_files(path).iter().any(|p| p.exists()) {
            return Err(StoreError::AlreadyExists);
        }
        let key = StoreKey::generate()?;
        vault.save(label, &key)?;
        // Read back: a vault that silently drops writes would leave a store
        // nobody can open.
        match vault.load(label)? {
            Some(k) if k.as_bytes() == key.as_bytes() => {}
            _ => return Err(VaultError("key did not persist".into()).into()),
        }
        Self::create(path, &key, identity, registration_id)
    }

    /// Open the store at `path` with its key from `vault`. A missing key is
    /// [`StoreError::KeyMissing`]: the app must not create a new store over
    /// the old one, which may still be recoverable from a backup.
    pub fn open_in_vault(
        path: &Path,
        vault: &dyn KeyVault,
        label: &str,
    ) -> Result<Self, StoreError> {
        if !path.exists() {
            return Err(StoreError::Io(std::io::Error::from(
                std::io::ErrorKind::NotFound,
            )));
        }
        let key = vault.load(label)?.ok_or(StoreError::KeyMissing)?;
        Self::open(path, &key)
    }

    /// Destroy the store at `path`: the key is deleted from `vault` first,
    /// then the files. If deleting a file fails, the data in it is already
    /// unreadable.
    pub fn wipe(path: &Path, vault: &dyn KeyVault, label: &str) -> Result<(), StoreError> {
        vault.delete(label)?;
        if vault.load(label)?.is_some() {
            return Err(VaultError("key still present after delete".into()).into());
        }
        for p in store_files(path) {
            match std::fs::remove_file(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}
