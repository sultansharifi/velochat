//! Message requests and blocking, across restarts and backups.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::Path;

use libsignal_protocol::IdentityKeyPair;
use rand::rngs::OsRng;
use rand::TryRngCore as _;
use velochat_client_store::{
    ConversationState, EncryptedStore, RecoveryKey, StoreKey, StoredMessage,
};

const STRANGER: &[u8] = b"conversation-with-stranger";
const FRIEND: &[u8] = b"conversation-with-friend";
const SPAMMER: &[u8] = b"conversation-with-spammer";

fn create(dir: &Path, key: &StoreKey) -> EncryptedStore {
    let ik = IdentityKeyPair::generate(&mut OsRng.unwrap_err());
    EncryptedStore::create(&dir.join("me.db"), key, &ik, 1).expect("create")
}

fn msg(conv: &[u8], n: u8, sent_at: i64) -> StoredMessage {
    StoredMessage {
        conversation: conv.to_vec(),
        id: [n; 16],
        sender: "someone.1".into(),
        sent_at,
        received_at: sent_at + 1,
        expires_at: None,
        body: format!("message {n}").into_bytes(),
    }
}

#[test]
fn r01_unknown_senders_are_requests_until_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let s = create(dir.path(), &StoreKey::generate().unwrap());
    assert_eq!(
        s.conversation_state(STRANGER).unwrap(),
        ConversationState::Request
    );
    assert!(
        s.message_requests(10).unwrap().is_empty(),
        "no messages, no request"
    );

    s.accept(FRIEND).unwrap(); // the user started this one
    s.insert_message(&msg(FRIEND, 1, 100)).unwrap();
    s.insert_message(&msg(STRANGER, 2, 200)).unwrap();
    s.insert_message(&msg(SPAMMER, 3, 300)).unwrap();
    assert_eq!(
        s.message_requests(10).unwrap(),
        vec![SPAMMER.to_vec(), STRANGER.to_vec()]
    );
    assert_eq!(s.message_requests(1).unwrap(), vec![SPAMMER.to_vec()]);

    s.accept(STRANGER).unwrap();
    assert_eq!(
        s.conversation_state(STRANGER).unwrap(),
        ConversationState::Accepted
    );
    assert_eq!(s.message_requests(10).unwrap(), vec![SPAMMER.to_vec()]);
    assert_eq!(
        s.messages(STRANGER, None, 10, 0).unwrap().len(),
        1,
        "history kept on accept"
    );
}

#[test]
fn r02_blocking_deletes_history_and_drops_later_messages_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let key = StoreKey::generate().unwrap();
    let s = create(dir.path(), &key);
    s.insert_message(&msg(SPAMMER, 1, 100)).unwrap();
    s.insert_message(&msg(SPAMMER, 2, 110)).unwrap();
    s.block(SPAMMER).unwrap();
    assert!(s.messages(SPAMMER, None, 10, 0).unwrap().is_empty());
    assert!(s.message_requests(10).unwrap().is_empty());
    drop(s);

    let s = EncryptedStore::open(&dir.path().join("me.db"), &key).unwrap();
    assert_eq!(
        s.conversation_state(SPAMMER).unwrap(),
        ConversationState::Blocked
    );
    assert!(
        !s.insert_message(&msg(SPAMMER, 3, 120)).unwrap(),
        "dropped on arrival"
    );
    assert!(s.messages(SPAMMER, None, 10, 0).unwrap().is_empty());

    s.unblock(SPAMMER).unwrap();
    assert_eq!(
        s.conversation_state(SPAMMER).unwrap(),
        ConversationState::Accepted
    );
    assert!(s.insert_message(&msg(SPAMMER, 4, 130)).unwrap());
    assert_eq!(
        s.messages(SPAMMER, None, 10, 0).unwrap().len(),
        1,
        "old history stays gone"
    );
}

#[test]
fn r03_deleting_a_request_lets_a_new_one_arrive_and_never_touches_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let s = create(dir.path(), &StoreKey::generate().unwrap());
    s.insert_message(&msg(STRANGER, 1, 100)).unwrap();
    s.delete_request(STRANGER).unwrap();
    assert!(s.messages(STRANGER, None, 10, 0).unwrap().is_empty());
    assert!(s.message_requests(10).unwrap().is_empty());
    s.insert_message(&msg(STRANGER, 2, 200)).unwrap();
    assert_eq!(s.message_requests(10).unwrap(), vec![STRANGER.to_vec()]);

    s.accept(FRIEND).unwrap();
    s.insert_message(&msg(FRIEND, 3, 300)).unwrap();
    s.delete_request(FRIEND).unwrap();
    assert_eq!(
        s.messages(FRIEND, None, 10, 0).unwrap().len(),
        1,
        "not a request: untouched"
    );
}

#[test]
fn r04_states_survive_backup_and_restore() {
    let dir = tempfile::tempdir().unwrap();
    let s = create(dir.path(), &StoreKey::generate().unwrap());
    s.accept(FRIEND).unwrap();
    s.insert_message(&msg(FRIEND, 1, 100)).unwrap();
    s.insert_message(&msg(STRANGER, 2, 200)).unwrap();
    s.block(SPAMMER).unwrap();
    let rk = RecoveryKey::generate().unwrap();
    let blob = s.export_backup(&rk, dir.path()).unwrap();
    let r = EncryptedStore::restore_backup(
        &blob,
        &rk,
        dir.path(),
        &dir.path().join("restored.db"),
        &StoreKey::generate().unwrap(),
        2,
    )
    .unwrap();
    assert_eq!(
        r.conversation_state(FRIEND).unwrap(),
        ConversationState::Accepted
    );
    assert_eq!(
        r.conversation_state(SPAMMER).unwrap(),
        ConversationState::Blocked
    );
    assert_eq!(r.message_requests(10).unwrap(), vec![STRANGER.to_vec()]);
    assert!(
        !r.insert_message(&msg(SPAMMER, 9, 900)).unwrap(),
        "still blocked after restore"
    );
}
