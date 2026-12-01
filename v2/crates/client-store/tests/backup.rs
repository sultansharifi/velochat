//! Encrypted backups: what is kept, what is left out, and that the blob is
//! unreadable and tamper-evident without the recovery key.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::Path;
use std::time::SystemTime;

use libsignal_protocol::*;
use rand::rngs::OsRng;
use rand::TryRngCore as _;
use velochat_client_store::{
    EncryptedStore, RecoveryKey, StoreError, StoreKey, StoredMessage, Verification,
};

const CONV: &[u8] = b"conversation-with-bob";
const SECRET: &str = "meet at the north gate at nine";
const VANISHING: &str = "this one disappears";
const FAR: i64 = 4_000_000_000_000;

fn bob_addr() -> ProtocolAddress {
    ProtocolAddress::new("bob".into(), DeviceId::new(1).unwrap())
}

fn msg(n: u8, body: &str, expires_at: Option<i64>) -> StoredMessage {
    StoredMessage {
        conversation: CONV.to_vec(),
        id: [n; 16],
        sender: "bob.1".into(),
        sent_at: 1_000 + i64::from(n),
        received_at: 2_000 + i64::from(n),
        expires_at,
        body: body.as_bytes().to_vec(),
    }
}

/// A prekey bundle signed by `ik`, as the server would return it.
fn bundle(ik: &IdentityKeyPair) -> PreKeyBundle {
    let mut r = OsRng.unwrap_err();
    let spk = KeyPair::generate(&mut r);
    let spk_sig = ik
        .private_key()
        .calculate_signature(&spk.public_key.serialize(), &mut r)
        .unwrap();
    let kem = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut r);
    let kem_sig = ik
        .private_key()
        .calculate_signature(&kem.public_key.serialize(), &mut r)
        .unwrap();
    PreKeyBundle::new(
        7,
        DeviceId::new(1).unwrap(),
        None,
        1.into(),
        spk.public_key,
        spk_sig.to_vec(),
        2.into(),
        kem.public_key,
        kem_sig.to_vec(),
        *ik.identity_key(),
    )
    .unwrap()
}

/// Alice's store with a session to Bob, Bob verified, a prekey, one normal
/// and one disappearing message.
async fn alice(dir: &Path, key: &StoreKey) -> (EncryptedStore, IdentityKeyPair, IdentityKeyPair) {
    let mut r = OsRng.unwrap_err();
    let ik = IdentityKeyPair::generate(&mut r);
    let bob = IdentityKeyPair::generate(&mut r);
    let mut s = EncryptedStore::create(&dir.join("alice.db"), key, &ik, 11).unwrap();
    let me = ProtocolAddress::new("alice".into(), DeviceId::new(1).unwrap());
    process_prekey_bundle(
        &bob_addr(),
        &me,
        &mut s.session_store,
        &mut s.identity_store,
        &bundle(&bob),
        SystemTime::now(),
        &mut r,
    )
    .await
    .unwrap();
    s.mark_verified(&bob_addr(), bob.identity_key()).unwrap();
    let pk = KeyPair::generate(&mut r);
    s.pre_key_store
        .save_pre_key(5.into(), &PreKeyRecord::new(5.into(), &pk))
        .await
        .unwrap();
    s.insert_message(&msg(1, SECRET, None)).unwrap();
    s.insert_message(&msg(2, VANISHING, Some(FAR))).unwrap();
    (s, ik, bob)
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn dir_is_empty(p: &Path) -> bool {
    std::fs::read_dir(p).unwrap().next().is_none()
}

#[tokio::test]
async fn b01_restore_keeps_identity_contacts_and_history_but_no_ratchet_state() {
    let dir = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let (s, ik, bob) = alice(dir.path(), &StoreKey::generate().unwrap()).await;
    let rk = RecoveryKey::generate().unwrap();
    let blob = s.export_backup(&rk, scratch.path()).unwrap();
    assert!(dir_is_empty(scratch.path()), "export leaves nothing behind");

    // A new phone: new store key, new registration id; the user types the key.
    let new_dir = tempfile::tempdir().unwrap();
    let typed = RecoveryKey::parse(&rk.display().to_lowercase()).unwrap();
    let mut r = EncryptedStore::restore_backup(
        &blob,
        &typed,
        scratch.path(),
        &new_dir.path().join("alice.db"),
        &StoreKey::generate().unwrap(),
        22,
    )
    .unwrap();
    assert!(
        dir_is_empty(scratch.path()),
        "restore leaves nothing behind"
    );

    let id = &mut r.identity_store;
    assert_eq!(
        id.get_identity_key_pair().await.unwrap().serialize(),
        ik.serialize(),
        "same identity, so contacts' safety numbers do not change"
    );
    assert_eq!(id.get_local_registration_id().await.unwrap(), 22);
    assert_eq!(
        id.get_identity(&bob_addr()).await.unwrap(),
        Some(*bob.identity_key())
    );
    assert_eq!(r.verification(&bob_addr()).unwrap(), Verification::Verified);

    let got = r.messages(CONV, None, 10, 0).unwrap();
    assert_eq!(got.len(), 1, "disappearing message is not in the backup");
    assert_eq!(got[0].body, SECRET.as_bytes());
    assert_eq!(got[0].id, [1; 16]);
    assert_eq!(got[0].sender, "bob.1");
    assert_eq!((got[0].sent_at, got[0].received_at), (1_001, 2_001));

    assert!(
        r.session_store
            .load_session(&bob_addr())
            .await
            .unwrap()
            .is_none(),
        "ratchet state is never restored"
    );
    assert_eq!(r.pre_key_count().unwrap(), 0, "prekeys are never restored");
    r.integrity_check().unwrap();
}

#[tokio::test]
async fn b02_wrong_recovery_key_is_refused_and_leaves_no_store() {
    let dir = tempfile::tempdir().unwrap();
    let (s, _, _) = alice(dir.path(), &StoreKey::generate().unwrap()).await;
    let blob = s
        .export_backup(&RecoveryKey::generate().unwrap(), dir.path())
        .unwrap();
    let target = dir.path().join("restored.db");
    let res = EncryptedStore::restore_backup(
        &blob,
        &RecoveryKey::generate().unwrap(),
        dir.path(),
        &target,
        &StoreKey::generate().unwrap(),
        2,
    );
    assert!(matches!(res, Err(StoreError::BackupWrongKeyOrCorrupt)));
    assert!(!target.exists());
}

#[tokio::test]
async fn b03_any_change_to_the_blob_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (s, _, _) = alice(dir.path(), &StoreKey::generate().unwrap()).await;
    let rk = RecoveryKey::generate().unwrap();
    let blob = s.export_backup(&rk, dir.path()).unwrap();
    let restore = |b: &[u8], name: &str| {
        EncryptedStore::restore_backup(
            b,
            &rk,
            dir.path(),
            &dir.path().join(name),
            &StoreKey::generate().unwrap(),
            2,
        )
    };
    // Flip one bit at sampled positions across the whole file.
    let step = (blob.len() / 64).max(1);
    for (n, i) in (0..blob.len())
        .step_by(step)
        .chain([blob.len() - 1])
        .enumerate()
    {
        let mut t = blob.clone();
        t[i] ^= 0x01;
        let res = restore(&t, &format!("t{n}.db"));
        assert!(
            matches!(
                res,
                Err(StoreError::BackupWrongKeyOrCorrupt | StoreError::Version(_))
            ),
            "flip at byte {i} was accepted"
        );
    }
    for cut in [0, 4, 20, blob.len() / 2, blob.len() - 1] {
        assert!(
            restore(&blob[..cut], "cut.db").is_err(),
            "truncated to {cut}"
        );
    }
    let mut longer = blob.clone();
    longer.push(0);
    assert!(restore(&longer, "long.db").is_err());
    // The untouched blob still restores.
    restore(&blob, "ok.db").unwrap();
}

#[tokio::test]
async fn b04_blob_reveals_no_plaintext_and_differs_each_time() {
    let dir = tempfile::tempdir().unwrap();
    let (s, ik, bob) = alice(dir.path(), &StoreKey::generate().unwrap()).await;
    let rk = RecoveryKey::generate().unwrap();
    let a = s.export_backup(&rk, dir.path()).unwrap();
    let b = s.export_backup(&rk, dir.path()).unwrap();
    assert_ne!(a, b, "fresh nonce and SQLCipher salt each time");
    for blob in [&a, &b] {
        for needle in [
            SECRET.as_bytes(),
            VANISHING.as_bytes(),
            b"bob.1".as_slice(),
            CONV,
            b"SQLite format 3".as_slice(),
            b"CREATE TABLE".as_slice(),
            &ik.public_key().serialize(),
            &ik.private_key().serialize(),
            &bob.public_key().serialize(),
            &rk.as_bytes()[..],
        ] {
            assert!(!find(blob, needle), "plaintext found in backup");
        }
        assert_eq!(&blob[..5], b"VCBK\x01");
    }
}

#[tokio::test]
async fn b05_restore_never_overwrites_an_existing_store() {
    let dir = tempfile::tempdir().unwrap();
    let key = StoreKey::generate().unwrap();
    let (s, ik, _) = alice(dir.path(), &key).await;
    let rk = RecoveryKey::generate().unwrap();
    let blob = s.export_backup(&rk, dir.path()).unwrap();
    drop(s);
    let res = EncryptedStore::restore_backup(
        &blob,
        &rk,
        dir.path(),
        &dir.path().join("alice.db"),
        &key,
        2,
    );
    assert!(matches!(res, Err(StoreError::AlreadyExists)));
    let s = EncryptedStore::open(&dir.path().join("alice.db"), &key).unwrap();
    assert_eq!(
        s.identity_store
            .get_identity_key_pair()
            .await
            .unwrap()
            .serialize(),
        ik.serialize()
    );
    assert_eq!(s.messages(CONV, None, 10, 0).unwrap().len(), 2);
}
