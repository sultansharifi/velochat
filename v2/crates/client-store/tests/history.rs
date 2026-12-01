//! Message history in the encrypted store: ordering, paging, duplicates,
//! deletion and disappearing messages, across restarts.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::Path;

use aes::cipher::{BlockCipherDecrypt, KeyInit};
use libsignal_protocol::IdentityKeyPair;
use rand::rngs::OsRng;
use rand::TryRngCore as _;
use velochat_client_store::{EncryptedStore, StoreError, StoreKey, StoredMessage, MAX_BODY};

const ALICE: &[u8] = b"conversation-with-alice";
const GROUP: &[u8] = b"mls-group-0001";
const NOW: i64 = 1_800_000_000_000;

fn create(dir: &Path, key: &StoreKey) -> EncryptedStore {
    let ik = IdentityKeyPair::generate(&mut OsRng.unwrap_err());
    EncryptedStore::create(&dir.join("me.db"), key, &ik, 1).expect("create")
}

fn msg(conv: &[u8], n: u8, sent_at: i64, body: &str) -> StoredMessage {
    StoredMessage {
        conversation: conv.to_vec(),
        id: [n; 16],
        sender: "alice.1".into(),
        sent_at,
        received_at: sent_at + 5,
        expires_at: None,
        body: body.as_bytes().to_vec(),
    }
}

fn bodies(v: &[StoredMessage]) -> Vec<String> {
    v.iter()
        .map(|m| String::from_utf8(m.body.clone()).unwrap())
        .collect()
}

#[test]
fn h01_history_survives_restart_newest_first_with_paging() {
    let dir = tempfile::tempdir().unwrap();
    let key = StoreKey::generate().unwrap();
    let store = create(dir.path(), &key);
    // Inserted out of order; two share a timestamp (ordered by id).
    for (n, t) in [(3u8, 300), (1, 100), (5, 300), (2, 200), (4, 400)] {
        assert!(store
            .insert_message(&msg(ALICE, n, t, &format!("m{n}")))
            .unwrap());
    }
    store.insert_message(&msg(GROUP, 9, 250, "group")).unwrap();
    drop(store);

    let store = EncryptedStore::open(&dir.path().join("me.db"), &key).unwrap();
    let p1 = store.messages(ALICE, None, 2, NOW).unwrap();
    assert_eq!(bodies(&p1), ["m4", "m5"]);
    let p2 = store.messages(ALICE, Some(p1[1].cursor()), 2, NOW).unwrap();
    assert_eq!(bodies(&p2), ["m3", "m2"]);
    let p3 = store.messages(ALICE, Some(p2[1].cursor()), 2, NOW).unwrap();
    assert_eq!(bodies(&p3), ["m1"]);
    assert!(store
        .messages(ALICE, Some(p3[0].cursor()), 2, NOW)
        .unwrap()
        .is_empty());
    assert_eq!(
        bodies(&store.messages(GROUP, None, 10, NOW).unwrap()),
        ["group"]
    );
    let m = store.message(ALICE, &[2; 16], NOW).unwrap().unwrap();
    assert_eq!(m, msg(ALICE, 2, 200, "m2"));
}

#[test]
fn h02_duplicate_delivery_does_not_overwrite_and_size_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(dir.path(), &StoreKey::generate().unwrap());
    assert!(store
        .insert_message(&msg(ALICE, 1, 100, "original"))
        .unwrap());
    assert!(!store
        .insert_message(&msg(ALICE, 1, 999, "replayed"))
        .unwrap());
    assert_eq!(
        bodies(&store.messages(ALICE, None, 10, NOW).unwrap()),
        ["original"]
    );
    // The same id in another conversation is another message.
    assert!(store.insert_message(&msg(GROUP, 1, 100, "other")).unwrap());

    let mut big = msg(ALICE, 2, 100, "");
    big.body = vec![0; MAX_BODY + 1];
    assert!(matches!(
        store.insert_message(&big),
        Err(StoreError::TooLarge)
    ));
    big.body.truncate(MAX_BODY);
    assert!(store.insert_message(&big).unwrap());
    // Debug output never shows content or sender.
    let dbg = format!("{:?}", msg(ALICE, 3, 1, "private words"));
    assert!(!dbg.contains("private") && !dbg.contains("alice"), "{dbg}");
}

#[test]
fn h03_disappearing_messages_vanish_on_time_and_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let key = StoreKey::generate().unwrap();
    let store = create(dir.path(), &key);
    let mut soon = msg(ALICE, 1, 100, "soon");
    soon.expires_at = Some(NOW + 60_000);
    let mut past = msg(ALICE, 2, 200, "already expired");
    // Expired a moment ago by the real clock: removed on the next open.
    past.expires_at = Some(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
            - 1,
    );
    store.insert_message(&soon).unwrap();
    store.insert_message(&past).unwrap();
    store.insert_message(&msg(ALICE, 3, 300, "kept")).unwrap();

    assert_eq!(store.next_expiry().unwrap(), past.expires_at);
    // Not returned once its time has passed, even before any purge.
    assert_eq!(
        bodies(&store.messages(ALICE, None, 10, NOW + 60_000).unwrap()),
        ["kept"]
    );
    assert!(store
        .message(ALICE, &[1; 16], NOW + 60_000)
        .unwrap()
        .is_none());
    assert!(store
        .message(ALICE, &[1; 16], NOW + 59_999)
        .unwrap()
        .is_some());
    drop(store);

    // App was killed before its timer fired: opening deletes the expired one.
    let store = EncryptedStore::open(&dir.path().join("me.db"), &key).unwrap();
    assert!(store.message(ALICE, &[2; 16], 0).unwrap().is_none());
    assert_eq!(store.next_expiry().unwrap(), soon.expires_at);
    assert_eq!(store.purge_expired(NOW + 60_000).unwrap(), 1);
    assert!(store.message(ALICE, &[1; 16], 0).unwrap().is_none());
    assert_eq!(store.next_expiry().unwrap(), None);
    assert_eq!(
        bodies(&store.messages(ALICE, None, 10, 0).unwrap()),
        ["kept"]
    );
}

#[test]
fn h04_delete_message_and_conversation() {
    let dir = tempfile::tempdir().unwrap();
    let key = StoreKey::generate().unwrap();
    let store = create(dir.path(), &key);
    for n in 1..=3 {
        store
            .insert_message(&msg(ALICE, n, i64::from(n), "a"))
            .unwrap();
    }
    store.insert_message(&msg(GROUP, 1, 1, "g")).unwrap();
    assert!(store.delete_message(ALICE, &[2; 16]).unwrap());
    assert!(!store.delete_message(ALICE, &[2; 16]).unwrap());
    assert_eq!(store.delete_conversation(ALICE).unwrap(), 2);
    drop(store);
    let store = EncryptedStore::open(&dir.path().join("me.db"), &key).unwrap();
    assert!(store.messages(ALICE, None, 10, NOW).unwrap().is_empty());
    assert_eq!(store.messages(GROUP, None, 10, NOW).unwrap().len(), 1);
}

/// Decrypt every page of a SQLCipher 4 file opened with a raw key
/// (AES-256-CBC, 16-byte IV + 64-byte HMAC reserved at the end of each
/// page, the file's 16-byte salt in place of page 1's header). The HMAC is
/// not checked: this only reads what a thief with the key would see in the
/// file, including free pages that SQL can no longer reach.
fn decrypt_pages(path: &Path, key: &StoreKey) -> Vec<u8> {
    const PAGE: usize = 4096;
    const RESERVE: usize = 80;
    let raw = std::fs::read(path).unwrap();
    assert_eq!(raw.len() % PAGE, 0);
    let aes = aes::Aes256::new_from_slice(key.as_bytes()).unwrap();
    let mut out = Vec::with_capacity(raw.len());
    for (i, page) in raw.chunks(PAGE).enumerate() {
        let start = if i == 0 { 16 } else { 0 };
        let data = &page[start..PAGE - RESERVE];
        let mut prev: [u8; 16] = page[PAGE - RESERVE..PAGE - RESERVE + 16]
            .try_into()
            .unwrap();
        for block in data.chunks(16) {
            let c: [u8; 16] = block.try_into().unwrap();
            let mut b = aes::Block::from(c);
            aes.decrypt_block(&mut b);
            out.extend(b.iter().zip(prev).map(|(x, p)| x ^ p));
            prev = c;
        }
    }
    out
}

#[test]
fn h05_deleted_and_expired_text_is_gone_from_the_decrypted_file() {
    let dir = tempfile::tempdir().unwrap();
    let key = StoreKey::generate().unwrap();
    let path = dir.path().join("me.db");
    let store = create(dir.path(), &key);
    let deleted = "DELETED-MARKER-".repeat(40);
    let expired = "EXPIRED-MARKER-".repeat(40);
    let kept = "KEPT-MARKER-".repeat(40);
    store.insert_message(&msg(ALICE, 1, 1, &deleted)).unwrap();
    let mut e = msg(ALICE, 2, 2, &expired);
    e.expires_at = Some(NOW);
    store.insert_message(&e).unwrap();
    store.insert_message(&msg(ALICE, 3, 3, &kept)).unwrap();
    store.checkpoint().unwrap();

    let has = |plain: &[u8], s: &str| plain.windows(s.len()).any(|w| w == s.as_bytes());
    // Control: the decryption is right, the messages are visible with the key...
    let plain = decrypt_pages(&path, &key);
    assert!(
        has(&plain, "SQLite format") || has(&plain, "messages"),
        "decryption is wrong"
    );
    assert!(has(&plain, &deleted) && has(&plain, &expired) && has(&plain, &kept));
    // ...and not without it.
    let raw = std::fs::read(&path).unwrap();
    assert!(!has(&raw, "MARKER"));

    assert!(store.delete_message(ALICE, &[1; 16]).unwrap());
    assert_eq!(store.purge_expired(NOW).unwrap(), 1);
    store.checkpoint().unwrap();
    let plain = decrypt_pages(&path, &key);
    assert!(has(&plain, &kept), "decryption broke");
    // secure_delete: even someone holding the key and reading free pages
    // finds nothing of the deleted messages.
    assert!(
        !has(&plain, "DELETED-MARKER"),
        "deleted text left in the file"
    );
    assert!(
        !has(&plain, "EXPIRED-MARKER"),
        "expired text left in the file"
    );
}
