//! The encrypted store keeps libsignal state across restarts and protects
//! it at rest. Each test uses real libsignal sessions and a real SQLCipher
//! file in a temporary directory.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::Path;
use std::time::SystemTime;

use libsignal_protocol::*;
use rand::rngs::OsRng;
use rand::TryRngCore as _;
use velochat_client_store::{EncryptedStore, StoreError, StoreKey};

struct Dev {
    addr: ProtocolAddress,
    store: EncryptedStore,
}

fn new_dev(dir: &Path, name: &str, key: &StoreKey) -> (Dev, IdentityKeyPair) {
    let mut r = OsRng.unwrap_err();
    let ik = IdentityKeyPair::generate(&mut r);
    let store =
        EncryptedStore::create(&dir.join(format!("{name}.db")), key, &ik, 4242).expect("create");
    (
        Dev {
            addr: ProtocolAddress::new(name.to_owned(), DeviceId::new(1).expect("id")),
            store,
        },
        ik,
    )
}

fn reopen(dir: &Path, d: Dev, key: &StoreKey) -> Dev {
    let name = d.addr.name().to_owned();
    let addr = d.addr.clone();
    drop(d);
    Dev {
        addr,
        store: EncryptedStore::open(&dir.join(format!("{name}.db")), key).expect("reopen"),
    }
}

/// Bob's prekeys, saved in his store; returns the bundle Alice would fetch.
async fn publish(bob: &mut Dev, with_one_time: bool) -> PreKeyBundle {
    let mut r = OsRng.unwrap_err();
    let ik = bob
        .store
        .identity_store
        .get_identity_key_pair()
        .await
        .expect("ik");
    let spk = KeyPair::generate(&mut r);
    let spk_sig = ik
        .private_key()
        .calculate_signature(&spk.public_key.serialize(), &mut r)
        .expect("sig");
    bob.store
        .signed_pre_key_store
        .save_signed_pre_key(
            7.into(),
            &SignedPreKeyRecord::new(7.into(), Timestamp::from_epoch_millis(1), &spk, &spk_sig),
        )
        .await
        .expect("spk");
    let kem = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut r);
    let kem_sig = ik
        .private_key()
        .calculate_signature(&kem.public_key.serialize(), &mut r)
        .expect("sig");
    let kem_rec = KyberPreKeyRecord::new(9.into(), Timestamp::from_epoch_millis(1), &kem, &kem_sig);
    let otp = if with_one_time {
        bob.store
            .kyber_pre_key_store
            .save_kyber_pre_key(9.into(), &kem_rec)
            .await
            .expect("kyber");
        let ec = KeyPair::generate(&mut r);
        bob.store
            .pre_key_store
            .save_pre_key(3.into(), &PreKeyRecord::new(3.into(), &ec))
            .await
            .expect("ec");
        Some((PreKeyId::from(3), ec.public_key))
    } else {
        bob.store
            .save_last_resort_kyber_pre_key(9.into(), &kem_rec)
            .expect("kyber lr");
        None
    };
    PreKeyBundle::new(
        4242,
        DeviceId::new(1).expect("id"),
        otp,
        7.into(),
        spk.public_key,
        spk_sig.to_vec(),
        9.into(),
        kem.public_key,
        kem_sig.to_vec(),
        *ik.identity_key(),
    )
    .expect("bundle")
}

async fn encrypt(from: &mut Dev, to: &ProtocolAddress, text: &str) -> CiphertextMessage {
    message_encrypt(
        text.as_bytes(),
        to,
        &from.addr,
        &mut from.store.session_store,
        &mut from.store.identity_store,
        SystemTime::now(),
        &mut OsRng.unwrap_err(),
    )
    .await
    .expect("encrypt")
}

async fn decrypt(
    to: &mut Dev,
    from: &ProtocolAddress,
    m: &CiphertextMessage,
) -> Result<String, SignalProtocolError> {
    let s = &mut to.store;
    let pt = message_decrypt(
        m,
        from,
        &to.addr,
        &mut s.session_store,
        &mut s.identity_store,
        &mut s.pre_key_store,
        &s.signed_pre_key_store,
        &mut s.kyber_pre_key_store,
        &mut OsRng.unwrap_err(),
    )
    .await?;
    Ok(String::from_utf8(pt).expect("utf8"))
}

async fn start(alice: &mut Dev, bob_addr: &ProtocolAddress, bundle: &PreKeyBundle) {
    process_prekey_bundle(
        bob_addr,
        &alice.addr,
        &mut alice.store.session_store,
        &mut alice.store.identity_store,
        bundle,
        SystemTime::now(),
        &mut OsRng.unwrap_err(),
    )
    .await
    .expect("bundle");
}

#[tokio::test]
async fn st01_sessions_survive_restarts() {
    let dir = tempfile::tempdir().expect("dir");
    let (ka, kb) = (
        StoreKey::generate().expect("k"),
        StoreKey::generate().expect("k"),
    );
    let (mut alice, _) = new_dev(dir.path(), "alice", &ka);
    let (mut bob, bob_ik) = new_dev(dir.path(), "bob", &kb);
    let bundle = publish(&mut bob, true).await;
    start(&mut alice, &bob.addr.clone(), &bundle).await;
    let first = encrypt(&mut alice, &bob.addr.clone(), "hello").await;

    // Both apps are killed and restarted before Bob reads the first message.
    let mut alice = reopen(dir.path(), alice, &ka);
    let mut bob = reopen(dir.path(), bob, &kb);
    assert_eq!(
        bob.store
            .identity_store
            .get_identity_key_pair()
            .await
            .expect("ik")
            .serialize(),
        bob_ik.serialize()
    );
    assert_eq!(
        bob.store
            .identity_store
            .get_local_registration_id()
            .await
            .expect("reg"),
        4242
    );
    assert_eq!(
        decrypt(&mut bob, &alice.addr.clone(), &first)
            .await
            .expect("decrypt"),
        "hello"
    );
    assert_eq!(
        bob.store
            .pre_key_store
            .get_pre_key(3.into())
            .await
            .unwrap_err()
            .to_string(),
        SignalProtocolError::InvalidPreKeyId.to_string(),
        "one-time EC prekey consumed"
    );
    assert_eq!(
        bob.store.kyber_one_time_count().expect("n"),
        0,
        "one-time Kyber prekey consumed"
    );

    // The ratchet keeps going across further restarts, in both directions,
    // including a message delivered out of order.
    for round in 0..5 {
        let a_addr = alice.addr.clone();
        let b_addr = bob.addr.clone();
        let m1 = encrypt(&mut bob, &a_addr, &format!("b{round}a")).await;
        let m2 = encrypt(&mut bob, &a_addr, &format!("b{round}b")).await;
        alice = reopen(dir.path(), alice, &ka);
        assert_eq!(
            decrypt(&mut alice, &b_addr, &m2).await.expect("m2"),
            format!("b{round}b")
        );
        assert_eq!(
            decrypt(&mut alice, &b_addr, &m1).await.expect("m1"),
            format!("b{round}a")
        );
        let m3 = encrypt(&mut alice, &b_addr, &format!("a{round}")).await;
        bob = reopen(dir.path(), bob, &kb);
        assert_eq!(
            decrypt(&mut bob, &a_addr, &m3).await.expect("m3"),
            format!("a{round}")
        );
    }

    // Replaying the first message after a restart fails: the state that
    // makes it single-use was persisted.
    let mut bob = reopen(dir.path(), bob, &kb);
    assert!(
        decrypt(&mut bob, &alice.addr.clone(), &first)
            .await
            .is_err(),
        "replay after restart"
    );
}

#[tokio::test]
async fn st02_last_resort_kyber_key_is_kept_but_never_reused_by_a_base_key() {
    let dir = tempfile::tempdir().expect("dir");
    let (ka, kb) = (
        StoreKey::generate().expect("k"),
        StoreKey::generate().expect("k"),
    );
    let (mut alice, _) = new_dev(dir.path(), "alice", &ka);
    let (mut bob, _) = new_dev(dir.path(), "bob", &kb);
    let bundle = publish(&mut bob, false).await;
    start(&mut alice, &bob.addr.clone(), &bundle).await;
    let first = encrypt(&mut alice, &bob.addr.clone(), "via last resort").await;
    assert_eq!(
        decrypt(&mut bob, &alice.addr.clone(), &first)
            .await
            .expect("decrypt"),
        "via last resort"
    );
    let mut bob = reopen(dir.path(), bob, &kb);
    assert!(
        bob.store
            .kyber_pre_key_store
            .get_kyber_pre_key(9.into())
            .await
            .is_ok(),
        "last resort kept"
    );
    // The base-key rule, checked directly against the persisted table.
    let err = bob
        .store
        .kyber_pre_key_store
        .mark_kyber_pre_key_used(
            9.into(),
            7.into(),
            &KeyPair::generate(&mut OsRng.unwrap_err()).public_key,
        )
        .await;
    assert!(err.is_ok(), "a new base key may use the last-resort key");
    let pk = PreKeySignalMessage::try_from(first.serialize()).expect("prekey message");
    let again = bob
        .store
        .kyber_pre_key_store
        .mark_kyber_pre_key_used(9.into(), 7.into(), pk.base_key())
        .await;
    assert!(
        again.is_err(),
        "the same base key twice is refused, even after a restart"
    );
}

#[tokio::test]
async fn st03_file_reveals_nothing_and_needs_the_key() {
    let dir = tempfile::tempdir().expect("dir");
    let (ka, kb) = (
        StoreKey::generate().expect("k"),
        StoreKey::generate().expect("k"),
    );
    let (mut alice, alice_ik) = new_dev(dir.path(), "alice", &ka);
    let (mut bob, _) = new_dev(dir.path(), "bob", &kb);
    let bundle = publish(&mut bob, true).await;
    start(&mut alice, &bob.addr.clone(), &bundle).await;
    encrypt(&mut alice, &bob.addr.clone(), "secret").await;
    let session = alice
        .store
        .session_store
        .load_session(&bob.addr)
        .await
        .expect("load")
        .expect("session")
        .serialize()
        .expect("ser");
    drop(alice);
    drop(bob);

    let path = dir.path().join("alice.db");
    let mut raw = std::fs::read(&path).expect("read");
    for extra in ["alice.db-wal", "alice.db-shm"] {
        if let Ok(b) = std::fs::read(dir.path().join(extra)) {
            raw.extend(b);
        }
    }
    let contains = |needle: &[u8]| raw.windows(needle.len()).any(|w| w == needle);
    assert!(!contains(b"SQLite format 3"), "plain SQLite header");
    assert!(!contains(b"sessions"), "schema is readable");
    assert!(!contains(b"bob.1"), "contact address is readable");
    assert!(
        !contains(&alice_ik.private_key().serialize()),
        "identity private key in clear"
    );
    assert!(
        !contains(&alice_ik.public_key().serialize()),
        "identity public key in clear"
    );
    assert!(!contains(&session[..32]), "session record in clear");

    // Wrong key and missing key are refused, never read as an empty store.
    let wrong = StoreKey::generate().expect("k");
    assert!(matches!(
        EncryptedStore::open(&path, &wrong),
        Err(StoreError::WrongKeyOrCorrupt)
    ));
    assert!(
        matches!(
            EncryptedStore::open(&path, &kb),
            Err(StoreError::WrongKeyOrCorrupt)
        ),
        "another device's key"
    );
    assert!(EncryptedStore::open(&path, &ka).is_ok());

    // Creating over an existing store with another identity is refused.
    let other = IdentityKeyPair::generate(&mut OsRng.unwrap_err());
    assert!(matches!(
        EncryptedStore::create(&path, &ka, &other, 1),
        Err(StoreError::IdentityMismatch)
    ));
}

#[tokio::test]
async fn st04_modified_file_is_refused() {
    let dir = tempfile::tempdir().expect("dir");
    let key = StoreKey::generate().expect("k");
    let (alice, _) = new_dev(dir.path(), "alice", &key);
    drop(alice);
    // Fold the WAL into the main file so the edit hits real data pages.
    {
        let s = EncryptedStore::open(&dir.path().join("alice.db"), &key).expect("open");
        drop(s);
    }
    let path = dir.path().join("alice.db");
    assert!(rusqlite_checkpoint(&path, &key));
    assert!(
        EncryptedStore::open(&path, &key)
            .expect("open")
            .integrity_check()
            .is_ok(),
        "clean file passes"
    );
    // Every page carries an HMAC. Flip one bit in each page in turn:
    // either opening fails or the full check finds the modified page.
    let raw = std::fs::read(&path).expect("read");
    let pages = raw.len() / 4096;
    assert!(pages > 5, "store has data pages");
    for pg in 0..pages {
        let mut t = raw.clone();
        t[pg * 4096 + 2048] ^= 0x01;
        std::fs::write(&path, &t).expect("write");
        let refused = match EncryptedStore::open(&path, &key) {
            Err(_) => true,
            Ok(s) => s.integrity_check().is_err(),
        };
        assert!(refused, "flipped bit in page {} was accepted", pg + 1);
    }
}

/// Checkpoint the WAL with the store's own key (the app does this on close).
fn rusqlite_checkpoint(path: &Path, key: &StoreKey) -> bool {
    EncryptedStore::open(path, key)
        .and_then(|s| s.checkpoint())
        .is_ok()
}

#[tokio::test]
async fn st05_changed_identity_is_not_trusted_after_restart() {
    let dir = tempfile::tempdir().expect("dir");
    let key = StoreKey::generate().expect("k");
    let (mut alice, _) = new_dev(dir.path(), "alice", &key);
    let bob = ProtocolAddress::new("bob".into(), DeviceId::new(1).expect("id"));
    let mut r = OsRng.unwrap_err();
    let real = *IdentityKeyPair::generate(&mut r).identity_key();
    let swapped = *IdentityKeyPair::generate(&mut r).identity_key();
    let ids = &mut alice.store.identity_store;
    assert!(
        ids.is_trusted_identity(&bob, &real, Direction::Sending)
            .await
            .expect("t"),
        "trust on first use"
    );
    assert_eq!(
        ids.save_identity(&bob, &real).await.expect("save"),
        IdentityChange::NewOrUnchanged
    );
    let mut alice = reopen(dir.path(), alice, &key);
    let ids = &mut alice.store.identity_store;
    assert_eq!(ids.get_identity(&bob).await.expect("get"), Some(real));
    assert!(
        !ids.is_trusted_identity(&bob, &swapped, Direction::Sending)
            .await
            .expect("t"),
        "a server-swapped key is not trusted after a restart"
    );
    assert_eq!(
        ids.save_identity(&bob, &swapped).await.expect("save"),
        IdentityChange::ReplacedExisting
    );
}

#[tokio::test]
async fn st06_engine_is_sqlcipher_on_openssl_with_a_patched_sqlite() {
    let dir = tempfile::tempdir().expect("dir");
    let key = StoreKey::generate().expect("k");
    let (alice, _) = new_dev(dir.path(), "alice", &key);
    let (sqlite, cipher, provider) = alice.store.engine().expect("engine");
    let v: Vec<u32> = sqlite.split('.').map(|p| p.parse().expect("num")).collect();
    // SQLite before 3.54.0 has RUSTSEC-2026-0459 (stale page-cache bytes).
    assert!(v >= vec![3, 54, 0], "SQLite {sqlite}");
    assert!(cipher.starts_with('4'), "SQLCipher {cipher}");
    assert_eq!(provider, "openssl");
    assert_eq!(
        format!("{key:?}"),
        "StoreKey(<redacted>)",
        "key never printed"
    );
}
