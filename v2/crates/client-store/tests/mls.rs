//! OpenMLS group state survives restarts in the encrypted store.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::Path;

use libsignal_protocol::IdentityKeyPair;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use rand::rngs::OsRng;
use rand::TryRngCore as _;
use velochat_client_store::{EncryptedStore, StoreKey};

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// One app instance: its encrypted store plus an OpenMLS provider whose
/// in-memory storage is loaded from, and saved to, that store.
struct App {
    store: EncryptedStore,
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
}

fn path(dir: &Path, name: &str) -> std::path::PathBuf {
    dir.join(format!("{name}.db"))
}

fn first_start(dir: &Path, name: &str, key: &StoreKey) -> App {
    let ik = IdentityKeyPair::generate(&mut OsRng.unwrap_err());
    let store = EncryptedStore::create(&path(dir, name), key, &ik, 1).expect("create");
    let provider = OpenMlsRustCrypto::default();
    let signer = SignatureKeyPair::new(SignatureScheme::ED25519).expect("signer");
    signer.store(provider.storage()).expect("store signer");
    let credential = CredentialWithKey {
        credential: BasicCredential::new(name.as_bytes().to_vec()).into(),
        signature_key: signer.public().into(),
    };
    store.save_mls(provider.storage()).expect("save");
    App {
        store,
        provider,
        signer,
        credential,
    }
}

/// Kill the app and start it again: only the database file survives.
fn restart(dir: &Path, name: &str, key: &StoreKey, old: App) -> App {
    let public = old.signer.public().to_vec();
    let credential = old.credential.clone();
    drop(old);
    let store = EncryptedStore::open(&path(dir, name), key).expect("open");
    let provider = OpenMlsRustCrypto::default();
    assert!(store.load_mls(provider.storage()).expect("load") > 0);
    let signer = SignatureKeyPair::read(provider.storage(), &public, SignatureScheme::ED25519)
        .expect("signer persisted");
    App {
        store,
        provider,
        signer,
        credential,
    }
}

fn group(app: &App, gid: &GroupId) -> MlsGroup {
    MlsGroup::load(app.provider.storage(), gid)
        .expect("load")
        .expect("group persisted")
}

fn receive(app: &App, g: &mut MlsGroup, bytes: &[u8]) -> Option<Vec<u8>> {
    let msg = MlsMessageIn::tls_deserialize_exact(bytes).expect("de");
    let pm = msg.try_into_protocol_message().expect("protocol");
    let p = g.process_message(&app.provider, pm).expect("process");
    match p.into_content() {
        ProcessedMessageContent::ApplicationMessage(a) => Some(a.into_bytes()),
        ProcessedMessageContent::StagedCommitMessage(c) => {
            g.merge_staged_commit(&app.provider, *c).expect("merge");
            None
        }
        _ => None,
    }
}

fn send(app: &App, g: &mut MlsGroup, text: &[u8]) -> Vec<u8> {
    g.create_message(&app.provider, &app.signer, text)
        .expect("msg")
        .tls_serialize_detached()
        .expect("ser")
}

#[test]
fn st07_mls_groups_survive_restarts() {
    let dir = tempfile::tempdir().expect("dir");
    let (ka, kb) = (
        StoreKey::generate().expect("k"),
        StoreKey::generate().expect("k"),
    );
    let alice = first_start(dir.path(), "alice", &ka);
    let bob = first_start(dir.path(), "bob", &kb);

    // Bob publishes a KeyPackage; its private keys must survive a restart
    // before the Welcome arrives.
    let kp = KeyPackage::builder()
        .build(SUITE, &bob.provider, &bob.signer, bob.credential.clone())
        .expect("kp")
        .key_package()
        .clone();
    bob.store.save_mls(bob.provider.storage()).expect("save");
    let bob = restart(dir.path(), "bob", &kb, bob);

    let cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build();
    let mut ga = MlsGroup::new(
        &alice.provider,
        &alice.signer,
        &cfg,
        alice.credential.clone(),
    )
    .expect("group");
    let gid = ga.group_id().clone();
    let (_, welcome, _) = ga
        .add_members(&alice.provider, &alice.signer, &[kp])
        .expect("add");
    ga.merge_pending_commit(&alice.provider).expect("merge");
    alice
        .store
        .save_mls(alice.provider.storage())
        .expect("save");
    let welcome = welcome.tls_serialize_detached().expect("ser");

    let join = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build();
    let MlsMessageBodyIn::Welcome(w) = MlsMessageIn::tls_deserialize_exact(welcome.as_slice())
        .expect("de")
        .extract()
    else {
        panic!("welcome")
    };
    StagedWelcome::new_from_welcome(&bob.provider, &join, w, None)
        .expect("staged (KeyPackage keys survived the restart)")
        .into_group(&bob.provider)
        .expect("join");
    bob.store.save_mls(bob.provider.storage()).expect("save");

    // Both restart; groups come back from the encrypted store and work.
    let alice = restart(dir.path(), "alice", &ka, alice);
    let mut bob = restart(dir.path(), "bob", &kb, bob);
    let mut ga = group(&alice, &gid);
    let mut gb = group(&bob, &gid);
    assert_eq!(ga.epoch(), gb.epoch());
    let m = send(&alice, &mut ga, b"after restart");
    alice
        .store
        .save_mls(alice.provider.storage())
        .expect("save");
    assert_eq!(receive(&bob, &mut gb, &m), Some(b"after restart".to_vec()));
    bob.store.save_mls(bob.provider.storage()).expect("save");

    // Bob rotates his keys (post-compromise security); the new epoch is
    // persisted on both sides.
    let commit = gb
        .self_update(&bob.provider, &bob.signer, LeafNodeParameters::default())
        .expect("update")
        .commit()
        .tls_serialize_detached()
        .expect("ser");
    gb.merge_pending_commit(&bob.provider).expect("merge");
    bob.store.save_mls(bob.provider.storage()).expect("save");
    assert_eq!(receive(&alice, &mut ga, &commit), None);
    alice
        .store
        .save_mls(alice.provider.storage())
        .expect("save");
    let epoch = ga.epoch();
    let alice = restart(dir.path(), "alice", &ka, alice);
    bob = restart(dir.path(), "bob", &kb, bob);
    let mut ga = group(&alice, &gid);
    let mut gb = group(&bob, &gid);
    assert_eq!(
        (ga.epoch(), gb.epoch()),
        (epoch, epoch),
        "new epoch persisted"
    );
    let m = send(&bob, &mut gb, b"new epoch");
    assert_eq!(receive(&alice, &mut ga, &m), Some(b"new epoch".to_vec()));

    // Work that was not saved is gone after a crash: the store holds the
    // last saved state, not half of an operation.
    let lost = gb
        .self_update(&bob.provider, &bob.signer, LeafNodeParameters::default())
        .expect("update");
    drop(lost);
    gb.merge_pending_commit(&bob.provider).expect("merge");
    let bob = restart(dir.path(), "bob", &kb, bob);
    assert_eq!(
        group(&bob, &gid).epoch(),
        epoch,
        "unsaved commit rolled back"
    );
}

#[test]
fn st08_mls_state_is_not_in_the_file_in_clear() {
    let dir = tempfile::tempdir().expect("dir");
    let key = StoreKey::generate().expect("k");
    let alice = first_start(dir.path(), "alice", &key);
    let mut ga = MlsGroup::new(
        &alice.provider,
        &alice.signer,
        &MlsGroupCreateConfig::builder().ciphersuite(SUITE).build(),
        alice.credential.clone(),
    )
    .expect("group");
    let gid = ga.group_id().as_slice().to_vec();
    let secret = ga
        .export_secret(alice.provider.crypto(), "probe", &[], 32)
        .expect("export")
        .as_slice()
        .to_vec();
    send(&alice, &mut ga, b"x");
    assert!(
        alice
            .store
            .save_mls(alice.provider.storage())
            .expect("save")
            > 0
    );
    alice.store.checkpoint().expect("checkpoint");
    // Exactly what OpenMLS asked to store (serialized keys and values),
    // including the signature private key and the epoch secrets.
    let saved: Vec<Vec<u8>> = alice
        .provider
        .storage()
        .values
        .read()
        .expect("lock")
        .iter()
        .flat_map(|(k, v)| [k.clone(), v.clone()])
        .filter(|b| b.len() >= 24)
        .collect();
    assert!(saved.len() > 10, "there is state to protect");
    drop(alice);

    let mut raw = std::fs::read(path(dir.path(), "alice")).expect("read");
    for extra in ["alice.db-wal", "alice.db-shm"] {
        if let Ok(b) = std::fs::read(dir.path().join(extra)) {
            raw.extend(b);
        }
    }
    let contains = |needle: &[u8]| raw.windows(needle.len()).any(|w| w == needle);
    for b in &saved {
        // A 24-byte run of any stored key or value would show it in clear.
        for chunk in b.as_chunks::<24>().0 {
            assert!(!contains(chunk), "stored OpenMLS bytes in clear");
        }
    }
    assert!(!contains(&gid), "group id in clear");
    assert!(!contains(&secret[..16]), "exported group secret in clear");
    assert!(!contains(b"mls_kv"), "schema in clear");
    assert!(!contains(b"alice"), "credential in clear");
}
