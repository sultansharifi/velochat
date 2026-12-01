//! Encrypted on-device store for Velochat clients.
//!
//! libsignal keeps its long-term identity key, prekeys and Double Ratchet
//! sessions in the stores defined by `libsignal_protocol`. Kept in memory
//! they die with the app; kept in a plain file they are readable by anyone
//! who copies it. This crate keeps them in a SQLCipher database: every page
//! (data, schema and indexes) is AES-256 encrypted and HMAC-SHA512
//! authenticated, so the file reveals neither contents nor which contacts
//! exist, and a modified page is refused.
//!
//! The 32-byte database key is random and lives in the platform keystore
//! (Android Keystore, iOS Keychain), not on disk next to the database; the
//! app's [`KeyVault`] hands it to [`EncryptedStore::open_in_vault`]. It is used as a raw SQLCipher
//! key, without passphrase stretching, because it is already random.
//!
//! No cryptography is implemented here: page encryption is SQLCipher's and
//! everything stored is a serialized libsignal record.

use async_trait::async_trait;
use libsignal_protocol::{
    CiphertextMessageType, Direction, GenericSignedPreKey as _, IdentityChange, IdentityKey,
    IdentityKeyPair, IdentityKeyStore, KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore,
    PreKeyId, PreKeyRecord, PreKeyStore, ProtocolAddress, PublicKey, SessionRecord, SessionStore,
    SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore,
};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use rusqlite::{params, Connection, OptionalExtension};

mod backup;
mod history;
mod meta;
mod requests;
mod safety;
mod vault;
pub use backup::{RecoveryKey, MAX_BACKUP};
pub use history::{Cursor, StoredMessage, MAX_BODY};
pub use meta::MAX_META;
pub use requests::ConversationState;
pub use safety::{compare_scanned, safety_number, SafetyNumber, Verification};
pub use vault::{KeyVault, VaultError};
use zeroize::{Zeroize, ZeroizeOnDrop};

type SignalResult<T> = Result<T, SignalProtocolError>;

/// Schema version written to `PRAGMA user_version`.
const SCHEMA_VERSION: i32 = 6;

/// The raw 32-byte SQLCipher key. Zeroized on drop; never printed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StoreKey([u8; 32]);

impl StoreKey {
    /// A fresh random key, to be saved in the platform keystore.
    pub fn generate() -> Result<Self, StoreError> {
        let mut k = [0u8; 32];
        getrandom::fill(&mut k).map_err(|_| StoreError::Random)?;
        Ok(Self(k))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoreKey(<redacted>)")
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("no randomness available")]
    Random,
    #[error("SQLCipher is not active in this build")]
    NoEncryption,
    #[error("wrong key or not a Velochat store")]
    WrongKeyOrCorrupt,
    #[error("store already holds a different identity")]
    IdentityMismatch,
    #[error("store has no identity yet")]
    NoIdentity,
    #[error("OpenMLS storage lock poisoned")]
    Poisoned,
    #[error("message body is larger than {} bytes", history::MAX_BODY)]
    TooLarge,
    #[error("that is not the contact's current identity key")]
    NotCurrentIdentity,
    #[error("safety number: {0}")]
    Fingerprint(String),
    #[error("the store's key is not in the keystore")]
    KeyMissing,
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error("a store already exists at that path")]
    AlreadyExists,
    #[error("not a recovery key")]
    BadRecoveryKey,
    #[error("wrong recovery key or damaged backup")]
    BackupWrongKeyOrCorrupt,
    #[error("backup is larger than {} bytes", backup::MAX_BACKUP)]
    BackupTooLarge,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("unsupported store version {0}")]
    Version(i32),
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    #[error("stored record is invalid: {0}")]
    Record(#[from] SignalProtocolError),
}

/// libsignal state of one device, persisted in SQLCipher.
///
/// libsignal takes each store as a separate `&mut` argument, so the store
/// is split into one handle per role, all sharing the same connection (the
/// same layout as libsignal's `InMemSignalProtocolStore`). Handles are not
/// `Send`: one store belongs to one thread.
pub struct EncryptedStore {
    pub identity_store: IdentityDb,
    pub session_store: SessionDb,
    pub pre_key_store: PreKeyDb,
    pub signed_pre_key_store: SignedPreKeyDb,
    pub kyber_pre_key_store: KyberPreKeyDb,
    conn: Rc<Connection>,
    /// MLS rows as last written, to save only what changed.
    mls_saved: RefCell<HashMap<Vec<u8>, Vec<u8>>>,
}

impl std::fmt::Debug for EncryptedStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedStore").finish_non_exhaustive()
    }
}

/// Identity keys: this device's key pair and the keys seen for contacts.
pub struct IdentityDb {
    conn: Rc<Connection>,
    identity: IdentityKeyPair,
    registration_id: u32,
}

/// Double Ratchet sessions, one per contact device.
pub struct SessionDb {
    conn: Rc<Connection>,
}

/// One-time EC prekeys.
pub struct PreKeyDb {
    conn: Rc<Connection>,
}

/// Signed EC prekeys.
pub struct SignedPreKeyDb {
    conn: Rc<Connection>,
}

/// Kyber (ML-KEM) prekeys, one-time and last-resort.
pub struct KyberPreKeyDb {
    conn: Rc<Connection>,
}

fn unlock(path: &std::path::Path, key: &StoreKey) -> Result<Connection, StoreError> {
    let conn = Connection::open(path)?;
    // Refuse to run if this build is plain SQLite: `PRAGMA key` would be a
    // silent no-op and the store would be written in clear.
    let cipher: Option<String> = conn
        .query_row("pragma cipher_version", [], |r| r.get(0))
        .optional()?;
    if cipher.is_none_or(|v| v.is_empty()) {
        return Err(StoreError::NoEncryption);
    }
    let mut hex_key = hex::encode(key.as_bytes());
    // Raw key form x'..': no PBKDF2, the key is already uniformly random.
    let res = conn.execute_batch(&format!("pragma key = \"x'{hex_key}'\";"));
    hex_key.zeroize();
    res?;
    // The first read decrypts page 1; a wrong key or a modified page fails here.
    conn.query_row("select count(*) from sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    })
    .map_err(|_| StoreError::WrongKeyOrCorrupt)?;
    conn.execute_batch(
        "pragma foreign_keys = on;
         pragma secure_delete = on;
         pragma journal_mode = wal;",
    )?;
    Ok(conn)
}

fn migrate(conn: &Connection) -> Result<(), StoreError> {
    let v: i32 = conn.query_row("pragma user_version", [], |r| r.get(0))?;
    match v {
        0 => {
            conn.execute_batch(
                "begin;
                 create table local_identity (
                   id integer primary key check (id = 1),
                   key_pair blob not null,
                   registration_id integer not null);
                 create table identities (address text primary key, identity_key blob not null);
                 create table sessions (address text primary key, record blob not null);
                 create table prekeys (id integer primary key, record blob not null);
                 create table signed_prekeys (id integer primary key, record blob not null);
                 create table kyber_prekeys (
                   id integer primary key, record blob not null,
                   last_resort integer not null default 0);
                 create table kyber_base_keys_seen (
                   kyber_id integer not null, signed_id integer not null, base_key blob not null,
                   primary key (kyber_id, signed_id, base_key));
                 pragma user_version = 1;
                 commit;",
            )?;
            migrate(conn)
        }
        1 => {
            conn.execute_batch(
                "begin;
                 create table mls_kv (k blob primary key, v blob not null);
                 pragma user_version = 2;
                 commit;",
            )?;
            migrate(conn)
        }
        2 => {
            conn.execute_batch(history::SCHEMA_V3)?;
            migrate(conn)
        }
        3 => {
            conn.execute_batch(safety::SCHEMA_V4)?;
            migrate(conn)
        }
        4 => {
            conn.execute_batch(requests::SCHEMA_V5)?;
            migrate(conn)
        }
        5 => {
            conn.execute_batch(meta::SCHEMA_V6)?;
            Ok(())
        }
        SCHEMA_VERSION => Ok(()),
        other => Err(StoreError::Version(other)),
    }
}

fn addr(a: &ProtocolAddress) -> String {
    format!("{}.{}", a.name(), u32::from(a.device_id()))
}

/// Storage failures surface to libsignal as its own error type.
fn sig(e: impl std::fmt::Display) -> SignalProtocolError {
    SignalProtocolError::InvalidState("encrypted store", e.to_string())
}

impl EncryptedStore {
    /// Create a new store for a freshly registered device.
    pub fn create(
        path: &std::path::Path,
        key: &StoreKey,
        identity: &IdentityKeyPair,
        registration_id: u32,
    ) -> Result<Self, StoreError> {
        let conn = unlock(path, key)?;
        migrate(&conn)?;
        let existing: Option<Vec<u8>> = conn
            .query_row(
                "select key_pair from local_identity where id = 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(kp) = existing {
            if kp != identity.serialize().as_ref() {
                return Err(StoreError::IdentityMismatch);
            }
        } else {
            conn.execute(
                "insert into local_identity (id, key_pair, registration_id) values (1, ?1, ?2)",
                params![identity.serialize().as_ref(), registration_id],
            )?;
        }
        Self::open(path, key)
    }

    /// Open an existing store.
    pub fn open(path: &std::path::Path, key: &StoreKey) -> Result<Self, StoreError> {
        let conn = unlock(path, key)?;
        migrate(&conn)?;
        let (kp, registration_id): (Vec<u8>, u32) = conn
            .query_row(
                "select key_pair, registration_id from local_identity where id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or(StoreError::NoIdentity)?;
        let identity = IdentityKeyPair::try_from(kp.as_slice())?;
        let conn = Rc::new(conn);
        let store = Self {
            identity_store: IdentityDb {
                conn: conn.clone(),
                identity,
                registration_id,
            },
            session_store: SessionDb { conn: conn.clone() },
            pre_key_store: PreKeyDb { conn: conn.clone() },
            signed_pre_key_store: SignedPreKeyDb { conn: conn.clone() },
            kyber_pre_key_store: KyberPreKeyDb { conn: conn.clone() },
            conn,
            mls_saved: RefCell::new(HashMap::new()),
        };
        // Disappearing messages whose time passed while the app was closed.
        store.purge_expired(history::now_ms())?;
        Ok(store)
    }

    /// Save a last-resort Kyber prekey: kept after use, but a base key may
    /// use it only once (libsignal's replay rule for last-resort keys).
    pub fn save_last_resort_kyber_pre_key(
        &mut self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "insert into kyber_prekeys (id, record, last_resort) values (?1, ?2, 1)
             on conflict (id) do update set record = excluded.record, last_resort = 1",
            params![u32::from(id), record.serialize()?],
        )?;
        Ok(())
    }

    /// Load the persisted OpenMLS state into `storage` (the provider's
    /// `MemoryStorage`, e.g. `OpenMlsRustCrypto::storage()`), replacing what
    /// it holds. Call once after opening, before using any group.
    pub fn load_mls(
        &self,
        storage: &openmls_memory_storage::MemoryStorage,
    ) -> Result<usize, StoreError> {
        let mut stmt = self.conn.prepare("select k, v from mls_kv")?;
        let rows = stmt
            .query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<Result<HashMap<_, _>, _>>()?;
        let n = rows.len();
        let mut values = storage.values.write().map_err(|_| StoreError::Poisoned)?;
        values.clone_from(&rows);
        *self.mls_saved.borrow_mut() = rows;
        Ok(n)
    }

    /// Persist OpenMLS state after an operation (creating or joining a
    /// group, a commit, a message). Writes only changed and removed rows,
    /// in one transaction: after a crash the store holds either the state
    /// before or after the operation, never a mix. Returns rows written.
    pub fn save_mls(
        &self,
        storage: &openmls_memory_storage::MemoryStorage,
    ) -> Result<usize, StoreError> {
        let values = storage.values.read().map_err(|_| StoreError::Poisoned)?;
        let mut saved = self.mls_saved.borrow_mut();
        let tx = self.conn.unchecked_transaction()?;
        let mut n = 0;
        for k in saved.keys() {
            if !values.contains_key(k) {
                n += tx.execute("delete from mls_kv where k = ?1", [k])?;
            }
        }
        for (k, v) in values.iter() {
            if saved.get(k) != Some(v) {
                n += tx.execute(
                    "insert into mls_kv (k, v) values (?1, ?2)
                     on conflict (k) do update set v = excluded.v",
                    params![k, v],
                )?;
            }
        }
        tx.commit()?;
        saved.clone_from(&values);
        Ok(n)
    }

    /// Fold the write-ahead log into the database file (on app close).
    pub fn checkpoint(&self) -> Result<(), StoreError> {
        self.conn
            .execute_batch("pragma wal_checkpoint(truncate);")?;
        Ok(())
    }

    /// (SQLite version, SQLCipher version, crypto provider), for diagnostics.
    pub fn engine(&self) -> Result<(String, String, String), StoreError> {
        let q = |sql: &str| -> Result<String, StoreError> {
            Ok(self.conn.query_row(sql, [], |r| r.get(0))?)
        };
        Ok((
            q("select sqlite_version()")?,
            q("pragma cipher_version")?,
            q("pragma cipher_provider")?,
        ))
    }

    /// Check the HMAC of every page (SQLCipher `cipher_integrity_check`).
    /// Pages are also checked whenever they are read; this checks them all.
    pub fn integrity_check(&self) -> Result<(), StoreError> {
        let mut stmt = self.conn.prepare("pragma cipher_integrity_check")?;
        let errors = stmt.query_map([], |r| r.get::<_, String>(0))?.count();
        if errors > 0 {
            return Err(StoreError::WrongKeyOrCorrupt);
        }
        Ok(())
    }

    /// Number of one-time EC prekeys still stored (for replenishment).
    pub fn pre_key_count(&self) -> Result<i64, StoreError> {
        Ok(self
            .conn
            .query_row("select count(*) from prekeys", [], |r| r.get(0))?)
    }

    /// Number of one-time Kyber prekeys still stored.
    pub fn kyber_one_time_count(&self) -> Result<i64, StoreError> {
        Ok(self.conn.query_row(
            "select count(*) from kyber_prekeys where last_resort = 0",
            [],
            |r| r.get(0),
        )?)
    }
}

fn get_blob(conn: &Connection, sql: &str, id: u32) -> SignalResult<Option<Vec<u8>>> {
    conn.query_row(sql, [id], |r| r.get(0))
        .optional()
        .map_err(sig)
}

#[async_trait(?Send)]
impl IdentityKeyStore for IdentityDb {
    async fn get_identity_key_pair(&self) -> SignalResult<IdentityKeyPair> {
        Ok(self.identity)
    }

    async fn get_local_registration_id(&self) -> SignalResult<u32> {
        Ok(self.registration_id)
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> SignalResult<IdentityChange> {
        let a = addr(address);
        let old = self.get_identity(address).await?;
        self.conn
            .execute(
                "insert into identities (address, identity_key) values (?1, ?2)
                 on conflict (address) do update set identity_key = excluded.identity_key",
                params![a, identity.serialize().as_ref()],
            )
            .map_err(sig)?;
        Ok(match old {
            Some(k) if &k != identity => IdentityChange::ReplacedExisting,
            _ => IdentityChange::NewOrUnchanged,
        })
    }

    /// Trust on first use; afterwards only the saved key is trusted until
    /// the app records a new one (after the user verified safety numbers).
    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        _direction: Direction,
    ) -> SignalResult<bool> {
        Ok(match self.get_identity(address).await? {
            None => true,
            Some(k) => &k == identity,
        })
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> SignalResult<Option<IdentityKey>> {
        let k: Option<Vec<u8>> = self
            .conn
            .query_row(
                "select identity_key from identities where address = ?1",
                [addr(address)],
                |r| r.get(0),
            )
            .optional()
            .map_err(sig)?;
        k.map(|k| IdentityKey::decode(&k)).transpose()
    }
}

#[async_trait(?Send)]
impl PreKeyStore for PreKeyDb {
    async fn get_pre_key(&self, id: PreKeyId) -> SignalResult<PreKeyRecord> {
        let b = get_blob(
            &self.conn,
            "select record from prekeys where id = ?1",
            id.into(),
        )?
        .ok_or(SignalProtocolError::InvalidPreKeyId)?;
        PreKeyRecord::deserialize(&b)
    }

    async fn save_pre_key(&mut self, id: PreKeyId, record: &PreKeyRecord) -> SignalResult<()> {
        self.conn
            .execute(
                "insert into prekeys (id, record) values (?1, ?2)
                 on conflict (id) do update set record = excluded.record",
                params![u32::from(id), record.serialize()?],
            )
            .map_err(sig)?;
        Ok(())
    }

    async fn remove_pre_key(&mut self, id: PreKeyId) -> SignalResult<()> {
        self.conn
            .execute("delete from prekeys where id = ?1", [u32::from(id)])
            .map_err(sig)?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl SignedPreKeyStore for SignedPreKeyDb {
    async fn get_signed_pre_key(&self, id: SignedPreKeyId) -> SignalResult<SignedPreKeyRecord> {
        let b = get_blob(
            &self.conn,
            "select record from signed_prekeys where id = ?1",
            id.into(),
        )?
        .ok_or(SignalProtocolError::InvalidSignedPreKeyId)?;
        SignedPreKeyRecord::deserialize(&b)
    }

    async fn save_signed_pre_key(
        &mut self,
        id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> SignalResult<()> {
        self.conn
            .execute(
                "insert into signed_prekeys (id, record) values (?1, ?2)
                 on conflict (id) do update set record = excluded.record",
                params![u32::from(id), record.serialize()?],
            )
            .map_err(sig)?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl KyberPreKeyStore for KyberPreKeyDb {
    async fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> SignalResult<KyberPreKeyRecord> {
        let b = get_blob(
            &self.conn,
            "select record from kyber_prekeys where id = ?1",
            id.into(),
        )?
        .ok_or(SignalProtocolError::InvalidKyberPreKeyId)?;
        KyberPreKeyRecord::deserialize(&b)
    }

    /// Saves a one-time Kyber prekey (deleted once used). Use
    /// [`EncryptedStore::save_last_resort_kyber_pre_key`] for the last-resort one.
    async fn save_kyber_pre_key(
        &mut self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> SignalResult<()> {
        self.conn
            .execute(
                "insert into kyber_prekeys (id, record, last_resort) values (?1, ?2, 0)
                 on conflict (id) do update set record = excluded.record",
                params![u32::from(id), record.serialize()?],
            )
            .map_err(sig)?;
        Ok(())
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        id: KyberPreKeyId,
        ec_prekey_id: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> SignalResult<()> {
        let last_resort: Option<bool> = self
            .conn
            .query_row(
                "select last_resort from kyber_prekeys where id = ?1",
                [u32::from(id)],
                |r| r.get(0),
            )
            .optional()
            .map_err(sig)?;
        match last_resort {
            None => Err(SignalProtocolError::InvalidKyberPreKeyId),
            Some(false) => {
                self.conn
                    .execute("delete from kyber_prekeys where id = ?1", [u32::from(id)])
                    .map_err(sig)?;
                Ok(())
            }
            Some(true) => {
                let inserted = self
                    .conn
                    .execute(
                        "insert into kyber_base_keys_seen (kyber_id, signed_id, base_key)
                         values (?1, ?2, ?3) on conflict do nothing",
                        params![
                            u32::from(id),
                            u32::from(ec_prekey_id),
                            base_key.serialize().as_ref()
                        ],
                    )
                    .map_err(sig)?;
                if inserted == 0 {
                    return Err(SignalProtocolError::InvalidMessage(
                        CiphertextMessageType::PreKey,
                        "reused base key".to_owned(),
                    ));
                }
                Ok(())
            }
        }
    }
}

#[async_trait(?Send)]
impl SessionStore for SessionDb {
    async fn load_session(&self, address: &ProtocolAddress) -> SignalResult<Option<SessionRecord>> {
        let b: Option<Vec<u8>> = self
            .conn
            .query_row(
                "select record from sessions where address = ?1",
                [addr(address)],
                |r| r.get(0),
            )
            .optional()
            .map_err(sig)?;
        b.map(|b| SessionRecord::deserialize(&b)).transpose()
    }

    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> SignalResult<()> {
        self.conn
            .execute(
                "insert into sessions (address, record) values (?1, ?2)
                 on conflict (address) do update set record = excluded.record",
                params![addr(address), record.serialize()?],
            )
            .map_err(sig)?;
        Ok(())
    }
}
