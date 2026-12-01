//! Safety numbers, verification state and key-swap detection.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::Path;
use std::time::SystemTime;

use libsignal_protocol::*;
use rand::rngs::OsRng;
use rand::TryRngCore as _;
use velochat_client_store::{
    compare_scanned, safety_number, EncryptedStore, StoreError, StoreKey, Verification,
};

const ALICE_ID: [u8; 16] = [0xa1; 16];
const BOB_ID: [u8; 16] = [0xb0; 16];

fn bob_addr() -> ProtocolAddress {
    ProtocolAddress::new("bob".into(), DeviceId::new(1).unwrap())
}

fn store(dir: &Path, key: &StoreKey) -> (EncryptedStore, IdentityKeyPair) {
    let ik = IdentityKeyPair::generate(&mut OsRng.unwrap_err());
    (
        EncryptedStore::create(&dir.join("alice.db"), key, &ik, 1).unwrap(),
        ik,
    )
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

async fn process(s: &mut EncryptedStore, b: &PreKeyBundle) -> Result<(), SignalProtocolError> {
    let me = ProtocolAddress::new("alice".into(), DeviceId::new(1).unwrap());
    process_prekey_bundle(
        &bob_addr(),
        &me,
        &mut s.session_store,
        &mut s.identity_store,
        b,
        SystemTime::now(),
        &mut OsRng.unwrap_err(),
    )
    .await
}

#[test]
fn sf01_both_phones_show_the_same_number_and_the_qr_matches() {
    let mut r = OsRng.unwrap_err();
    let a = IdentityKeyPair::generate(&mut r);
    let b = IdentityKeyPair::generate(&mut r);
    let on_alice = safety_number(&ALICE_ID, a.identity_key(), &BOB_ID, b.identity_key()).unwrap();
    let on_bob = safety_number(&BOB_ID, b.identity_key(), &ALICE_ID, a.identity_key()).unwrap();
    assert_eq!(on_alice.digits, on_bob.digits);
    assert_eq!(on_alice.digits.len(), 60);
    assert!(on_alice.digits.bytes().all(|c| c.is_ascii_digit()));
    assert!(compare_scanned(&on_alice, &on_bob.qr));
    assert!(compare_scanned(&on_bob, &on_alice.qr));
    // Scanning your own code, garbage or nothing never matches.
    assert!(!compare_scanned(&on_alice, &on_alice.qr));
    assert!(!compare_scanned(&on_alice, b"not a qr payload"));
    assert!(!compare_scanned(&on_alice, &[]));
    assert_eq!(format!("{on_alice:?}"), "SafetyNumber(..)");
}

#[test]
fn sf02_libsignal_test_vector() {
    // libsignal's fingerprint test vector (version 2 scannable encoding;
    // the 60 digits do not depend on the version).
    let alice = IdentityKey::decode(
        &hex::decode("0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868").unwrap(),
    )
    .unwrap();
    let bob = IdentityKey::decode(
        &hex::decode("05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b").unwrap(),
    )
    .unwrap();
    let n = safety_number(b"+14152222222", &alice, b"+14153333333", &bob).unwrap();
    assert_eq!(
        n.digits,
        "300354477692869396892869876765458257569162576843440918079131"
    );
    assert_eq!(
        hex::encode(&n.qr),
        "080212220a201e301a0353dce3dbe7684cb8336e85136cdc0ee96219494ada305d62a7bd61df1a220a20d62cbf73a11592015b6b9f1682ac306fea3aaf3885b84d12bca631e9d4fb3a4d"
    );
}

#[tokio::test]
async fn sf03_server_key_swap_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let key = StoreKey::generate().unwrap();
    let (mut alice, alice_ik) = store(dir.path(), &key);
    let mut r = OsRng.unwrap_err();
    let bob = IdentityKeyPair::generate(&mut r);
    let mallory = IdentityKeyPair::generate(&mut r);

    // First contact: Bob's real key is saved (trust on first use).
    process(&mut alice, &bundle(&bob)).await.unwrap();

    // Later the server answers with a bundle carrying Mallory's key for Bob,
    // validly signed by Mallory. The store refuses it, also after a restart.
    drop(alice);
    let mut alice = EncryptedStore::open(&dir.path().join("alice.db"), &key).unwrap();
    let res = process(&mut alice, &bundle(&mallory)).await;
    assert!(
        matches!(res, Err(SignalProtocolError::UntrustedIdentity(_))),
        "{res:?}"
    );

    // And if a swap happened before first contact, the safety numbers the
    // two people compare differ (Alice sees Mallory's key as Bob's).
    let alice_view = safety_number(
        &ALICE_ID,
        alice_ik.identity_key(),
        &BOB_ID,
        mallory.identity_key(),
    )
    .unwrap();
    let bob_view = safety_number(
        &BOB_ID,
        bob.identity_key(),
        &ALICE_ID,
        alice_ik.identity_key(),
    )
    .unwrap();
    assert_ne!(alice_view.digits, bob_view.digits);
    assert!(!compare_scanned(&alice_view, &bob_view.qr));
    assert!(!compare_scanned(&bob_view, &alice_view.qr));
}

#[tokio::test]
async fn sf04_verification_survives_restart_and_a_key_change_shows() {
    let dir = tempfile::tempdir().unwrap();
    let key = StoreKey::generate().unwrap();
    let (mut alice, _) = store(dir.path(), &key);
    let mut r = OsRng.unwrap_err();
    let bob = IdentityKeyPair::generate(&mut r);
    let bob_new = IdentityKeyPair::generate(&mut r);
    let addr = bob_addr();

    assert_eq!(alice.verification(&addr).unwrap(), Verification::Unverified);
    // Cannot verify a contact never seen, or a key that is not the saved one.
    assert!(matches!(
        alice.mark_verified(&addr, bob.identity_key()),
        Err(StoreError::NotCurrentIdentity)
    ));
    process(&mut alice, &bundle(&bob)).await.unwrap();
    assert!(matches!(
        alice.mark_verified(&addr, bob_new.identity_key()),
        Err(StoreError::NotCurrentIdentity)
    ));
    alice.mark_verified(&addr, bob.identity_key()).unwrap();
    assert_eq!(alice.verification(&addr).unwrap(), Verification::Verified);

    drop(alice);
    let mut alice = EncryptedStore::open(&dir.path().join("alice.db"), &key).unwrap();
    assert_eq!(alice.verification(&addr).unwrap(), Verification::Verified);

    // Bob reinstalls: new key. Refused until the user accepts it; then the
    // contact shows as changed since verified, not as verified.
    assert!(process(&mut alice, &bundle(&bob_new)).await.is_err());
    alice
        .accept_new_identity(&addr, bob_new.identity_key())
        .unwrap();
    process(&mut alice, &bundle(&bob_new)).await.unwrap();
    assert_eq!(
        alice.verification(&addr).unwrap(),
        Verification::ChangedSinceVerified
    );
    drop(alice);
    let alice = EncryptedStore::open(&dir.path().join("alice.db"), &key).unwrap();
    assert_eq!(
        alice.verification(&addr).unwrap(),
        Verification::ChangedSinceVerified
    );
    // Verifying the new number makes it verified again; clearing resets.
    alice.mark_verified(&addr, bob_new.identity_key()).unwrap();
    assert_eq!(alice.verification(&addr).unwrap(), Verification::Verified);
    alice.clear_verified(&addr).unwrap();
    assert_eq!(alice.verification(&addr).unwrap(), Verification::Unverified);
}
