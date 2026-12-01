//! The rules every platform keystore follows (`KeyVault`): the key never
//! reaches the disk, a lost key never becomes a new empty store, and a
//! wipe makes every copy of the file unreadable.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;

use libsignal_protocol::{IdentityKeyPair, IdentityKeyStore as _};
use rand::rngs::OsRng;
use rand::TryRngCore as _;
use velochat_client_store::{EncryptedStore, KeyVault, StoreError, StoreKey, VaultError};

const LABEL: &str = "velochat.store.v1";

/// Stands in for the platform keystore in tests.
#[derive(Default)]
struct MemVault(RefCell<HashMap<String, [u8; 32]>>);

impl KeyVault for MemVault {
    fn load(&self, label: &str) -> Result<Option<StoreKey>, VaultError> {
        Ok(self.0.borrow().get(label).map(|b| StoreKey::from_bytes(*b)))
    }
    fn save(&self, label: &str, key: &StoreKey) -> Result<(), VaultError> {
        self.0
            .borrow_mut()
            .insert(label.to_owned(), *key.as_bytes());
        Ok(())
    }
    fn delete(&self, label: &str) -> Result<(), VaultError> {
        self.0.borrow_mut().remove(label);
        Ok(())
    }
}

/// A keystore that accepts writes and keeps nothing.
struct LossyVault;

impl KeyVault for LossyVault {
    fn load(&self, _: &str) -> Result<Option<StoreKey>, VaultError> {
        Ok(None)
    }
    fn save(&self, _: &str, _: &StoreKey) -> Result<(), VaultError> {
        Ok(())
    }
    fn delete(&self, _: &str) -> Result<(), VaultError> {
        Ok(())
    }
}

fn identity() -> IdentityKeyPair {
    IdentityKeyPair::generate(&mut OsRng.unwrap_err())
}

fn key_bytes(v: &MemVault) -> [u8; 32] {
    *v.0.borrow().get(LABEL).expect("key in vault")
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn all_files(dir: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).expect("dir") {
        out.extend(std::fs::read(e.expect("entry").path()).expect("read"));
    }
    out
}

#[tokio::test]
async fn v01_key_lives_only_in_the_vault_and_reopens_the_store() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("a.db");
    let vault = MemVault::default();
    let ik = identity();
    let store = EncryptedStore::create_in_vault(&path, &vault, LABEL, &ik, 7).expect("create");
    store.checkpoint().expect("checkpoint");
    drop(store);

    let raw = key_bytes(&vault);
    let files = all_files(dir.path());
    assert!(!find(&files, &raw), "raw key bytes on disk");
    assert!(
        !find(&files, hex::encode(raw).as_bytes()),
        "hex key on disk"
    );

    let again = EncryptedStore::open_in_vault(&path, &vault, LABEL).expect("reopen");
    let kp = again
        .identity_store
        .get_identity_key_pair()
        .await
        .expect("identity");
    assert_eq!(kp.serialize(), ik.serialize(), "same identity after reopen");
}

#[test]
fn v02_a_lost_key_is_an_error_and_the_file_is_left_alone() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("a.db");
    let vault = MemVault::default();
    drop(EncryptedStore::create_in_vault(&path, &vault, LABEL, &identity(), 7).expect("create"));
    let before = std::fs::read(&path).expect("read");

    let empty = MemVault::default();
    assert!(matches!(
        EncryptedStore::open_in_vault(&path, &empty, LABEL),
        Err(StoreError::KeyMissing)
    ));
    assert!(empty.0.borrow().is_empty(), "no key was made up");
    assert_eq!(
        std::fs::read(&path).expect("read"),
        before,
        "file unchanged"
    );

    // A missing file is not a reason to make a new store either.
    assert!(matches!(
        EncryptedStore::open_in_vault(&dir.path().join("none.db"), &vault, LABEL),
        Err(StoreError::Io(_))
    ));
    assert!(!dir.path().join("none.db").exists());
}

#[test]
fn v03_create_never_replaces_an_existing_store_or_its_key() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("a.db");
    let vault = MemVault::default();
    drop(EncryptedStore::create_in_vault(&path, &vault, LABEL, &identity(), 7).expect("create"));
    let k = key_bytes(&vault);

    assert!(matches!(
        EncryptedStore::create_in_vault(&path, &vault, LABEL, &identity(), 8),
        Err(StoreError::AlreadyExists)
    ));
    assert_eq!(key_bytes(&vault), k, "key kept");
    EncryptedStore::open_in_vault(&path, &vault, LABEL).expect("still opens");

    // Only the WAL left behind also counts as an existing store.
    let lone = dir.path().join("b.db");
    std::fs::write(dir.path().join("b.db-wal"), b"x").expect("write");
    assert!(matches!(
        EncryptedStore::create_in_vault(&lone, &vault, "other", &identity(), 9),
        Err(StoreError::AlreadyExists)
    ));
}

#[test]
fn v04_wipe_deletes_the_key_first_and_every_copy_stays_unreadable() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("a.db");
    let vault = MemVault::default();
    let store =
        EncryptedStore::create_in_vault(&path, &vault, LABEL, &identity(), 7).expect("create");
    store.checkpoint().expect("checkpoint");
    drop(store);
    // An attacker's copy, taken before the wipe.
    let copy = dir.path().join("copy.db");
    std::fs::copy(&path, &copy).expect("copy");

    EncryptedStore::wipe(&path, &vault, LABEL).expect("wipe");
    assert!(vault.0.borrow().is_empty(), "key deleted");
    for suffix in ["", "-wal", "-shm"] {
        assert!(!dir.path().join(format!("a.db{suffix}")).exists());
    }
    assert!(matches!(
        EncryptedStore::open_in_vault(&copy, &vault, LABEL),
        Err(StoreError::KeyMissing)
    ));
    let guess = StoreKey::generate().expect("key");
    assert!(matches!(
        EncryptedStore::open(&copy, &guess),
        Err(StoreError::WrongKeyOrCorrupt)
    ));
    // Wiping twice is fine.
    EncryptedStore::wipe(&path, &vault, LABEL).expect("wipe again");
}

#[test]
fn v05_a_vault_that_keeps_nothing_stops_creation_before_any_file() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("a.db");
    assert!(matches!(
        EncryptedStore::create_in_vault(&path, &LossyVault, LABEL, &identity(), 7),
        Err(StoreError::Vault(_))
    ));
    assert!(
        std::fs::read_dir(dir.path()).expect("dir").next().is_none(),
        "no file written"
    );
}

#[test]
fn v06_an_orphan_key_with_no_store_is_replaced() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("a.db");
    let vault = MemVault::default();
    let orphan = StoreKey::generate().expect("key");
    vault.save(LABEL, &orphan).expect("save");

    drop(EncryptedStore::create_in_vault(&path, &vault, LABEL, &identity(), 7).expect("create"));
    assert_ne!(key_bytes(&vault), *orphan.as_bytes(), "fresh key");
    EncryptedStore::open_in_vault(&path, &vault, LABEL).expect("opens");
}
