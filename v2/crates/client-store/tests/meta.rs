#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Schema v6: core key-value state and in-place message updates.

use libsignal_protocol::IdentityKeyPair;
use rand::rngs::OsRng;
use rand::TryRngCore as _;
use velochat_client_store::*;

fn store(dir: &tempfile::TempDir) -> EncryptedStore {
    let id = IdentityKeyPair::generate(&mut OsRng.unwrap_err());
    EncryptedStore::create(
        &dir.path().join("s.db"),
        &StoreKey::from_bytes([3; 32]),
        &id,
        7,
    )
    .expect("create")
}

#[test]
fn meta_round_trip_survives_reopen_and_is_encrypted() {
    let dir = tempfile::tempdir().expect("tmp");
    let s = store(&dir);
    assert_eq!(s.meta_get("account").expect("get"), None);
    s.meta_put("account", b"acct-uuid-marker").expect("put");
    s.meta_put("account", b"acct-uuid-marker-2")
        .expect("overwrite");
    assert!(s.meta_put("big", &vec![0; MAX_META + 1]).is_err());
    s.checkpoint().expect("checkpoint");
    drop(s);
    let raw = std::fs::read(dir.path().join("s.db")).expect("read");
    assert!(
        !raw.windows(16).any(|w| w == b"acct-uuid-marker"),
        "meta in plaintext"
    );
    let s = EncryptedStore::open(&dir.path().join("s.db"), &StoreKey::from_bytes([3; 32]))
        .expect("open");
    assert_eq!(
        s.meta_get("account").expect("get").as_deref(),
        Some(&b"acct-uuid-marker-2"[..])
    );
    s.meta_delete("account").expect("delete");
    assert_eq!(s.meta_get("account").expect("get"), None);
}

#[test]
fn update_body_and_conversation_list() {
    let dir = tempfile::tempdir().expect("tmp");
    let s = store(&dir);
    let m = |conv: &[u8], id: u8, t: i64| StoredMessage {
        conversation: conv.to_vec(),
        id: [id; 16],
        sender: "a.1".into(),
        sent_at: t,
        received_at: t,
        expires_at: None,
        body: b"v1".to_vec(),
    };
    s.accept(b"c1").expect("accept");
    s.accept(b"c2").expect("accept");
    assert!(s.insert_message(&m(b"c1", 1, 10)).expect("ins"));
    assert!(s.insert_message(&m(b"c2", 2, 20)).expect("ins"));
    assert!(s.update_message_body(b"c1", &[1; 16], b"v2").expect("upd"));
    assert!(!s
        .update_message_body(b"c1", &[9; 16], b"v2")
        .expect("missing"));
    assert_eq!(
        s.message(b"c1", &[1; 16], 0)
            .expect("get")
            .expect("some")
            .body,
        b"v2"
    );
    let convs = s.conversations(10).expect("list");
    assert_eq!(convs, vec![(b"c2".to_vec(), 20), (b"c1".to_vec(), 10)]);
}
