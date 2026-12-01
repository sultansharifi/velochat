//! Encrypted backups (Phase 3, SR-C09).
//!
//! A backup is unreadable without the user's 256-bit **recovery key**, which
//! the app shows once (to write down or print as a QR code) and never sends
//! anywhere. There is no PIN- or password-derived backup key: a short secret
//! could be brute-forced offline by whoever holds the blob.
//!
//! What a backup holds: this account's identity key pair (so contacts'
//! safety numbers stay the same), contacts' identity keys and verified
//! marks, and message history. What it leaves out on purpose:
//! - Double Ratchet sessions, prekeys and MLS group state. Restoring old
//!   ratchet state would reuse keys; the restored device starts new
//!   sessions and rejoins groups instead.
//! - Disappearing messages, so a backup never brings one back.
//!
//! Format, version 1:
//! ```text
//! "VCBK" | 0x01 | nonce (12) | AES-256-GCM(inner, aad = "VCBK" | 0x01)
//! ```
//! `inner` is itself a SQLCipher database, so the export never writes
//! plaintext to disk. Both keys come from the recovery key by HKDF-SHA256
//! with distinct labels. The outer GCM layer authenticates the whole file
//! (SQLCipher authenticates pages, not the file as a whole).
//!
//! No cryptography is implemented here: AES-GCM and HKDF are RustCrypto's,
//! page encryption is SQLCipher's.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use rusqlite::{params, Connection};
use sha2::Sha256;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

use crate::{history, unlock, StoreError, StoreKey};

const MAGIC: &[u8; 4] = b"VCBK";
const FORMAT: u8 = 1;
const HEADER: usize = 5;
const NONCE: usize = 12;
const TAG: usize = 16;

/// Largest backup the client makes and the server accepts (64 MiB).
pub const MAX_BACKUP: usize = 64 * 1024 * 1024;

/// Crockford base32: no I, L, O or U, so the key reads aloud and copies by
/// hand without confusing letters and digits.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// 256 bits in 5-bit characters: 52 characters, the last 4 bits zero.
const KEY_CHARS: usize = 52;

/// The 256-bit recovery key. Zeroized on drop; never printed by `Debug`.
#[derive(Clone, Zeroize, zeroize::ZeroizeOnDrop)]
pub struct RecoveryKey([u8; 32]);

impl std::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryKey(<redacted>)")
    }
}

impl RecoveryKey {
    /// A fresh random key. Show it to the user once with [`Self::display`].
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

    /// 52 characters in 13 groups of 4, for the user to write down.
    pub fn display(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(KEY_CHARS + 12));
        let (mut acc, mut bits) = (0u32, 0u32);
        let mut n = 0;
        let mut push = |c: u8, out: &mut String| {
            if n > 0 && n % 4 == 0 {
                out.push(' ');
            }
            out.push(char::from(ALPHABET[c as usize]));
            n += 1;
        };
        for &b in &self.0 {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                push(((acc >> bits) & 31) as u8, &mut out);
            }
        }
        if bits > 0 {
            push(((acc << (5 - bits)) & 31) as u8, &mut out);
        }
        acc.zeroize();
        out
    }

    /// Parse what the user typed: case-insensitive, spaces and dashes
    /// ignored, O read as 0 and I or L as 1.
    pub fn parse(s: &str) -> Result<Self, StoreError> {
        let mut out = [0u8; 32];
        let (mut acc, mut bits, mut i, mut chars) = (0u32, 0u32, 0usize, 0usize);
        for c in s.chars() {
            let c = match c.to_ascii_uppercase() {
                ' ' | '-' => continue,
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            let v = ALPHABET
                .iter()
                .position(|&a| char::from(a) == c)
                .ok_or(StoreError::BadRecoveryKey)?;
            chars += 1;
            if chars > KEY_CHARS {
                return Err(StoreError::BadRecoveryKey);
            }
            acc = (acc << 5) | v as u32;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                if i < 32 {
                    out[i] = (acc >> bits) as u8;
                }
                i += 1;
            }
        }
        // Exactly 52 characters, and the 4 padding bits must be zero.
        let ok = chars == KEY_CHARS && i == 32 && acc & ((1 << bits) - 1) == 0;
        acc.zeroize();
        if !ok {
            out.zeroize();
            return Err(StoreError::BadRecoveryKey);
        }
        Ok(Self(out))
    }

    fn derive(&self, label: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut k = Zeroizing::new([0u8; 32]);
        // 32 bytes is far below HKDF-SHA256's limit, so expand cannot fail.
        let _ = Hkdf::<Sha256>::new(None, &self.0).expand(label, k.as_mut());
        k
    }

    fn page_key(&self) -> StoreKey {
        StoreKey::from_bytes(*self.derive(b"Velochat backup v1: SQLCipher page key"))
    }

    fn seal_key(&self) -> Zeroizing<[u8; 32]> {
        self.derive(b"Velochat backup v1: file seal key")
    }
}

/// A file in `dir` with a random name, removed (with its journal) on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(dir: &Path) -> Result<Self, StoreError> {
        let mut r = [0u8; 16];
        getrandom::fill(&mut r).map_err(|_| StoreError::Random)?;
        Ok(Self(
            dir.join(format!(".velochat-backup-{}", hex::encode(r))),
        ))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let mut p = self.0.clone().into_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
    }
}

/// `ATTACH` an encrypted database under a raw key, keeping the key out of
/// the SQL text.
fn attach(conn: &Connection, path: &Path, key: &StoreKey) -> Result<(), StoreError> {
    let mut k = format!("x'{}'", hex::encode(key.as_bytes()));
    let res = conn.execute(
        "attach database ?1 as bk key ?2",
        params![path.to_string_lossy(), k],
    );
    k.zeroize();
    res?;
    Ok(())
}

const BACKUP_SCHEMA: &str = "
    create table bk.meta (
      id integer primary key check (id = 1),
      format integer not null,
      created_at integer not null);
    create table bk.local_identity (id integer primary key check (id = 1), key_pair blob not null);
    create table bk.identities (address text primary key, identity_key blob not null);
    create table bk.verified (address text primary key, identity_key blob not null);
    create table bk.conversations (
      conversation blob primary key, state integer not null, updated_at integer not null) without rowid;
    create table bk.messages (
      conversation blob not null,
      id blob not null check (length(id) = 16),
      sender text not null,
      sent_at integer not null,
      received_at integer not null,
      body blob not null,
      primary key (conversation, id)) without rowid;";

impl crate::EncryptedStore {
    /// Make an encrypted backup of this store. `scratch_dir` (the app's
    /// private data directory) briefly holds the inner database, which is
    /// SQLCipher-encrypted under a key derived from `recovery`; it is
    /// removed before this returns.
    pub fn export_backup(
        &self,
        recovery: &RecoveryKey,
        scratch_dir: &Path,
    ) -> Result<Vec<u8>, StoreError> {
        let scratch = Scratch::new(scratch_dir)?;
        attach(&self.conn, &scratch.0, &recovery.page_key())?;
        let res = (|| -> Result<(), StoreError> {
            let tx = self.conn.unchecked_transaction()?;
            tx.execute_batch(BACKUP_SCHEMA)?;
            tx.execute(
                "insert into bk.meta (id, format, created_at) values (1, ?1, ?2)",
                params![FORMAT, history::now_ms()],
            )?;
            tx.execute_batch(
                "insert into bk.local_identity select id, key_pair from main.local_identity;
                 insert into bk.identities select address, identity_key from main.identities;
                 insert into bk.verified select address, identity_key from main.verified;
                 insert into bk.conversations select conversation, state, updated_at from main.conversations;
                 insert into bk.messages
                   select conversation, id, sender, sent_at, received_at, body
                   from main.messages where expires_at is null;",
            )?;
            tx.commit()?;
            Ok(())
        })();
        self.conn.execute_batch("detach database bk;")?;
        res?;
        let inner = Zeroizing::new(std::fs::read(&scratch.0)?);
        drop(scratch);
        seal(recovery, &inner)
    }

    /// Restore a backup into a new store at `path` (which must not hold a
    /// store yet), encrypted under this device's `key`. The restored store
    /// has the backed-up identity and history but no sessions or prekeys:
    /// the app registers this device anew (with `registration_id`) and
    /// uploads fresh prekeys, as after a normal install.
    pub fn restore_backup(
        blob: &[u8],
        recovery: &RecoveryKey,
        scratch_dir: &Path,
        path: &Path,
        key: &StoreKey,
        registration_id: u32,
    ) -> Result<Self, StoreError> {
        let inner = open_sealed(recovery, blob)?;
        if path.exists() {
            return Err(StoreError::AlreadyExists);
        }
        let scratch = Scratch::new(scratch_dir)?;
        write_private(&scratch.0, &inner)?;
        drop(inner);
        let conn = unlock(path, key)?;
        crate::migrate(&conn)?;
        attach(&conn, &scratch.0, &recovery.page_key())
            .map_err(|_| StoreError::BackupWrongKeyOrCorrupt)?;
        let res = (|| -> Result<(), StoreError> {
            let format: i64 = conn
                .query_row("select format from bk.meta where id = 1", [], |r| r.get(0))
                .map_err(|_| StoreError::BackupWrongKeyOrCorrupt)?;
            if format != i64::from(FORMAT) {
                return Err(StoreError::Version(i32::try_from(format).unwrap_or(-1)));
            }
            let tx = conn.unchecked_transaction()?;
            let n = tx.execute(
                "insert into main.local_identity (id, key_pair, registration_id)
                 select 1, key_pair, ?1 from bk.local_identity where id = 1",
                [registration_id],
            )?;
            if n != 1 {
                return Err(StoreError::BackupWrongKeyOrCorrupt);
            }
            tx.execute_batch(
                "insert into main.identities select address, identity_key from bk.identities;
                 insert into main.verified select address, identity_key from bk.verified;
                 insert into main.conversations
                   select conversation, state, updated_at from bk.conversations
                   where state in (0, 1, 2);
                 insert into main.messages
                   (conversation, id, sender, sent_at, received_at, expires_at, body)
                   select conversation, id, sender, sent_at, received_at, null, body
                   from bk.messages where length(body) <= 65536;",
            )?;
            tx.commit()?;
            Ok(())
        })();
        conn.execute_batch("detach database bk;")?;
        drop(conn);
        drop(scratch);
        if let Err(e) = res {
            remove_store(path);
            return Err(e);
        }
        Self::open(path, key)
    }
}

fn remove_store(path: &Path) {
    for suffix in ["", "-journal", "-wal", "-shm"] {
        let mut p = path.as_os_str().to_owned();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

fn write_private(path: &Path, data: &[u8]) -> Result<(), StoreError> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

fn header() -> [u8; HEADER] {
    let mut h = [0u8; HEADER];
    h[..4].copy_from_slice(MAGIC);
    h[4] = FORMAT;
    h
}

fn seal(recovery: &RecoveryKey, inner: &[u8]) -> Result<Vec<u8>, StoreError> {
    if inner.len() + HEADER + NONCE + TAG > MAX_BACKUP {
        return Err(StoreError::BackupTooLarge);
    }
    let mut nonce = [0u8; NONCE];
    getrandom::fill(&mut nonce).map_err(|_| StoreError::Random)?;
    let cipher =
        Aes256Gcm::new_from_slice(recovery.seal_key().as_ref()).map_err(|_| StoreError::Random)?;
    let h = header();
    let ct = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: inner,
                aad: &h,
            },
        )
        .map_err(|_| StoreError::BackupTooLarge)?;
    let mut out = Vec::with_capacity(HEADER + NONCE + ct.len());
    out.extend_from_slice(&h);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open_sealed(recovery: &RecoveryKey, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    if blob.len() > MAX_BACKUP {
        return Err(StoreError::BackupTooLarge);
    }
    if blob.len() < HEADER + NONCE + TAG || blob[..4] != *MAGIC {
        return Err(StoreError::BackupWrongKeyOrCorrupt);
    }
    if blob[4] != FORMAT {
        return Err(StoreError::Version(i32::from(blob[4])));
    }
    let (h, rest) = blob.split_at(HEADER);
    let (nonce, ct) = rest.split_at(NONCE);
    let nonce: [u8; NONCE] = nonce
        .try_into()
        .map_err(|_| StoreError::BackupWrongKeyOrCorrupt)?;
    let cipher = Aes256Gcm::new_from_slice(recovery.seal_key().as_ref())
        .map_err(|_| StoreError::BackupWrongKeyOrCorrupt)?;
    cipher
        .decrypt(&Nonce::from(nonce), Payload { msg: ct, aad: h })
        .map(Zeroizing::new)
        .map_err(|_| StoreError::BackupWrongKeyOrCorrupt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_parse_round_trip() -> Result<(), StoreError> {
        for _ in 0..200 {
            let k = RecoveryKey::generate()?;
            let s = k.display();
            assert_eq!(s.len(), 52 + 12);
            assert_eq!(RecoveryKey::parse(&s)?.as_bytes(), k.as_bytes());
            let typed = s.to_lowercase().replace(' ', "-");
            assert_eq!(RecoveryKey::parse(&typed)?.as_bytes(), k.as_bytes());
        }
        Ok(())
    }

    #[test]
    fn parse_rejects_bad_input() -> Result<(), StoreError> {
        let s = RecoveryKey::from_bytes([0xff; 32])
            .display()
            .replace(' ', "");
        assert!(RecoveryKey::parse(&s).is_ok());
        assert!(RecoveryKey::parse(&s[..51]).is_err(), "too short");
        assert!(RecoveryKey::parse(&format!("{s}0")).is_err(), "too long");
        assert!(
            RecoveryKey::parse(&format!("{}U", &s[..51])).is_err(),
            "U not in alphabet"
        );
        // Last character carries 4 padding bits, which must be zero.
        assert!(RecoveryKey::parse(&format!("{}Z", &s[..51])).is_err());
        assert_eq!(RecoveryKey::parse(&"0".repeat(52))?.as_bytes(), &[0u8; 32],);
        assert_eq!(
            RecoveryKey::parse(&"o".repeat(52))?.as_bytes(),
            &[0u8; 32],
            "O is read as 0"
        );
        Ok(())
    }

    #[test]
    fn debug_is_redacted() {
        let k = RecoveryKey::from_bytes([7; 32]);
        assert_eq!(format!("{k:?}"), "RecoveryKey(<redacted>)");
    }
}
