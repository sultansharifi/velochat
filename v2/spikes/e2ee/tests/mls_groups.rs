//! Spike: group messaging with OpenMLS (RFC 9420).
//!
//! Every message crosses a relay as serialized bytes, as it would through
//! the Velochat server. The tests check membership changes and the security
//! properties groups need: removed members are locked out, new members
//! cannot read the past, tampering and forged senders are rejected.

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::types::SignatureScheme;

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// Minimal Ed25519 signer (ed25519-dalek). Replaces
/// `openmls_basic_credential`, which pulls in p256/p384 and through them a
/// crypto-bigint version with an open RustSec advisory (RUSTSEC-2026-0387).
struct SignatureKeyPair(ed25519_dalek::SigningKey);

impl SignatureKeyPair {
    fn generate() -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(&rand::random()))
    }
    fn to_public_vec(&self) -> Vec<u8> {
        self.0.verifying_key().to_bytes().to_vec()
    }
}

impl Signer for SignatureKeyPair {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        use ed25519_dalek::Signer as _;
        Ok(self.0.sign(payload).to_bytes().to_vec())
    }
    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

struct Member {
    name: &'static str,
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    group: Option<MlsGroup>,
}

/// The relay sees only these bytes.
fn wire(m: &MlsMessageOut) -> Vec<u8> {
    m.tls_serialize_detached().expect("serialize")
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build()
}

impl Member {
    fn new(name: &'static str) -> Self {
        let provider = OpenMlsRustCrypto::default();
        assert_eq!(SUITE.signature_algorithm(), SignatureScheme::ED25519);
        let signer = SignatureKeyPair::generate();
        let credential = CredentialWithKey {
            credential: BasicCredential::new(name.as_bytes().to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Self {
            name,
            provider,
            signer,
            credential,
            group: None,
        }
    }

    /// Published to the server's key directory (public material only).
    fn key_package(&self) -> KeyPackage {
        KeyPackage::builder()
            .build(SUITE, &self.provider, &self.signer, self.credential.clone())
            .expect("key package")
            .key_package()
            .clone()
    }

    fn create_group(&mut self) {
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .use_ratchet_tree_extension(true)
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .build();
        self.group = Some(
            MlsGroup::new(&self.provider, &self.signer, &cfg, self.credential.clone())
                .expect("group"),
        );
    }

    fn g(&mut self) -> &mut MlsGroup {
        self.group.as_mut().expect("in group")
    }

    /// Add members; returns (commit bytes for existing members, welcome bytes).
    fn add(&mut self, kps: &[KeyPackage]) -> (Vec<u8>, Vec<u8>) {
        let (provider, signer) = (&self.provider, &self.signer);
        let group = self.group.as_mut().expect("in group");
        let (commit, welcome, _) = group.add_members(provider, signer, kps).expect("add");
        group.merge_pending_commit(provider).expect("merge");
        (wire(&commit), wire(&welcome))
    }

    fn remove(&mut self, name: &str) -> Vec<u8> {
        let (provider, signer) = (&self.provider, &self.signer);
        let group = self.group.as_mut().expect("in group");
        let idx = group
            .members()
            .find(|m| m.credential.serialized_content() == name.as_bytes())
            .expect("member")
            .index;
        let (commit, _, _) = group
            .remove_members(provider, signer, &[idx])
            .expect("remove");
        group.merge_pending_commit(provider).expect("merge");
        wire(&commit)
    }

    fn join(&mut self, welcome: &[u8]) {
        let msg = MlsMessageIn::tls_deserialize_exact(welcome).expect("deser");
        let MlsMessageBodyIn::Welcome(w) = msg.extract() else {
            panic!("expected a welcome")
        };
        let staged = StagedWelcome::new_from_welcome(&self.provider, &join_config(), w, None)
            .expect("staged");
        self.group = Some(staged.into_group(&self.provider).expect("join"));
    }

    fn send(&mut self, text: &str) -> Vec<u8> {
        let (provider, signer) = (&self.provider, &self.signer);
        let m = self
            .group
            .as_mut()
            .expect("in group")
            .create_message(provider, signer, text.as_bytes())
            .expect("msg");
        wire(&m)
    }

    /// Process any incoming bytes. Returns Some(text) for application
    /// messages, None for merged commits.
    fn receive(&mut self, bytes: &[u8]) -> Result<Option<String>, String> {
        let provider = &self.provider;
        let group = self.group.as_mut().ok_or("not in group")?;
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(|e| format!("{e:?}"))?;
        let pm = msg
            .try_into_protocol_message()
            .map_err(|e| format!("{e:?}"))?;
        let processed = group
            .process_message(provider, pm)
            .map_err(|e| format!("{e:?}"))?;
        let sender = processed.credential().serialized_content().to_vec();
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(a) => {
                let text = String::from_utf8(a.into_bytes()).map_err(|e| e.to_string())?;
                Ok(Some(format!(
                    "{}: {text}",
                    String::from_utf8_lossy(&sender)
                )))
            }
            ProcessedMessageContent::StagedCommitMessage(c) => {
                group
                    .merge_staged_commit(provider, *c)
                    .map_err(|e| format!("{e:?}"))?;
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}

/// Alice creates a group and adds Bob and Carol.
fn trio() -> (Member, Member, Member) {
    let mut alice = Member::new("alice");
    let mut bob = Member::new("bob");
    let mut carol = Member::new("carol");
    alice.create_group();
    let (_commit, welcome) = alice.add(&[bob.key_package(), carol.key_package()]);
    bob.join(&welcome);
    carol.join(&welcome);
    (alice, bob, carol)
}

#[test]
fn g01_group_messages_reach_all_members_and_relay_sees_ciphertext() {
    let (mut alice, mut bob, mut carol) = trio();
    let secret = "group secret: vault 9931";
    let bytes = alice.send(secret);
    assert!(
        !bytes.windows(4).any(|w| w == b"9931"),
        "plaintext visible to relay"
    );
    assert!(
        !bytes.windows(5).any(|w| w == b"alice"),
        "sender name visible to relay"
    );
    assert_eq!(
        bob.receive(&bytes).unwrap().as_deref(),
        Some("alice: group secret: vault 9931")
    );
    assert_eq!(
        carol.receive(&bytes).unwrap().as_deref(),
        Some("alice: group secret: vault 9931")
    );
    let reply = carol.send("ok");
    assert_eq!(alice.receive(&reply).unwrap().as_deref(), Some("carol: ok"));
    assert_eq!(bob.receive(&reply).unwrap().as_deref(), Some("carol: ok"));
    assert_eq!(alice.g().epoch(), bob.g().epoch());
    assert_eq!(
        alice.g().epoch_authenticator().as_slice(),
        carol.g().epoch_authenticator().as_slice()
    );
}

#[test]
fn g02_removed_member_cannot_read_new_messages() {
    let (mut alice, mut bob, mut carol) = trio();
    let commit = alice.remove("carol");
    bob.receive(&commit).unwrap();
    carol.receive(&commit).unwrap(); // Carol learns she was removed
    assert!(!carol.g().is_active(), "carol's group should be inactive");
    let after = alice.send("carol must not see this");
    assert!(bob.receive(&after).unwrap().is_some());
    assert!(
        carol.receive(&after).is_err(),
        "removed member decrypted a new message"
    );
}

#[test]
fn g03_removed_member_who_ignores_the_commit_still_cannot_read() {
    let (mut alice, mut bob, mut carol) = trio();
    let commit = alice.remove("carol");
    bob.receive(&commit).unwrap();
    // A malicious client never processes its removal and keeps old keys.
    let after = alice.send("new epoch secret");
    assert!(bob.receive(&after).unwrap().is_some());
    assert!(
        carol.receive(&after).is_err(),
        "stale keys decrypted a post-removal message"
    );
}

#[test]
fn g04_new_member_cannot_read_messages_from_before_joining() {
    let (mut alice, mut bob, _carol) = trio();
    let old = alice.send("before dave joined");
    assert!(bob.receive(&old).unwrap().is_some());
    let mut dave = Member::new("dave");
    let (commit, welcome) = alice.add(&[dave.key_package()]);
    bob.receive(&commit).unwrap();
    dave.join(&welcome);
    assert!(dave.receive(&old).is_err(), "new member read history");
    let new = alice.send("welcome dave");
    assert_eq!(
        dave.receive(&new).unwrap().as_deref(),
        Some("alice: welcome dave")
    );
}

#[test]
fn g05_tampered_group_message_is_rejected() {
    let (mut alice, mut bob, _carol) = trio();
    let mut bytes = alice.send("integrity matters");
    let n = bytes.len();
    bytes[n - 5] ^= 0x01;
    assert!(bob.receive(&bytes).is_err());
}

#[test]
fn g06_outsider_cannot_read_or_inject() {
    let (mut alice, mut bob, _carol) = trio();
    // Eve runs her own group with the same members' names; her messages are
    // not accepted into Alice's group.
    let mut eve = Member::new("eve");
    eve.create_group();
    let forged = eve.send("alice: transfer the money");
    assert!(
        bob.receive(&forged).is_err(),
        "message from a different group accepted"
    );
    // And Eve cannot read Alice's group traffic.
    let real = alice.send("for members only");
    assert!(eve.receive(&real).is_err());
}

#[test]
fn g07_replayed_group_message_is_rejected() {
    let (mut alice, mut bob, _carol) = trio();
    let bytes = alice.send("only once");
    assert!(bob.receive(&bytes).unwrap().is_some());
    assert!(bob.receive(&bytes).is_err(), "replay accepted");
}

#[test]
fn g08_key_update_changes_epoch_for_post_compromise_security() {
    let (mut alice, mut bob, mut carol) = trio();
    let before = bob.g().epoch_authenticator().as_slice().to_vec();
    let (provider, signer) = (&bob.provider, &bob.signer);
    let group = bob.group.as_mut().expect("g");
    let bundle = group
        .self_update(provider, signer, LeafNodeParameters::default())
        .expect("update");
    group.merge_pending_commit(provider).expect("merge");
    let commit = wire(bundle.commit());
    alice.receive(&commit).unwrap();
    carol.receive(&commit).unwrap();
    assert_ne!(before, bob.g().epoch_authenticator().as_slice());
    assert_eq!(
        alice.g().epoch_authenticator().as_slice(),
        bob.g().epoch_authenticator().as_slice()
    );
    let m = bob.send("fresh keys");
    assert_eq!(
        carol.receive(&m).unwrap().as_deref(),
        Some("bob: fresh keys")
    );
    let _ = alice.name;
}

impl Member {
    /// This member's call root for the group's current epoch.
    fn call_root(&mut self) -> velochat_call_keys::CallRoot {
        let crypto = self.provider.crypto();
        let group = self.group.as_ref().expect("in group");
        let s = group
            .export_secret(crypto, velochat_call_keys::MLS_EXPORTER_LABEL, &[], 32)
            .expect("export");
        velochat_call_keys::CallRoot::from_bytes(s.as_slice()).expect("32 bytes")
    }
}

#[test]
fn g09_call_keys_agree_for_members_and_rotate_when_a_member_is_removed() {
    let (mut alice, mut bob, mut carol) = trio();
    let (ra, rb, rc) = (alice.call_root(), bob.call_root(), carol.call_root());
    // Every member derives the same room secret and frame key.
    assert_eq!(*ra.join_secret(), *rb.join_secret());
    assert_eq!(*ra.join_secret(), *rc.join_secret());
    assert_eq!(*ra.frame_key(), *rb.frame_key());
    assert_eq!(*ra.frame_key(), *rc.frame_key());
    // What the server receives is not the frame key.
    assert_ne!(*ra.join_secret(), *ra.frame_key());
    let carol_old_frame = *rc.frame_key();

    // Carol is removed; Bob and Alice move to the next epoch's key.
    let commit = alice.remove("carol");
    bob.receive(&commit).unwrap();
    let (na, nb) = (alice.call_root(), bob.call_root());
    assert_eq!(*na.frame_key(), *nb.frame_key());
    assert_ne!(*na.frame_key(), carol_old_frame, "frame key did not rotate");
    assert_eq!(
        velochat_call_keys::key_index(alice.g().epoch().as_u64()),
        velochat_call_keys::key_index(bob.g().epoch().as_u64())
    );

    // Carol, whether she processes her removal or not, cannot export the
    // new epoch's secret: her stale state still yields only the old key.
    assert_eq!(*carol.call_root().frame_key(), carol_old_frame);
    carol.receive(&commit).unwrap();
    let crypto = carol.provider.crypto();
    assert!(
        carol
            .group
            .as_ref()
            .expect("group")
            .export_secret(crypto, velochat_call_keys::MLS_EXPORTER_LABEL, &[], 32)
            .is_err(),
        "a removed member can still export call secrets"
    );
}

#[test]
fn g10_one_to_one_call_root_travels_in_the_offer_only() {
    // 1:1: the caller makes a random root and sends it inside the
    // libsignal-encrypted call offer; the callee rebuilds the same keys.
    let caller = velochat_call_keys::CallRoot::random().expect("rng");
    let offer = caller.to_offer_bytes();
    let callee = velochat_call_keys::CallRoot::from_bytes(offer.as_ref()).expect("offer");
    assert_eq!(*caller.frame_key(), *callee.frame_key());
    assert_eq!(*caller.join_secret(), *callee.join_secret());
    // The server sees only the join secret; it differs from the root and
    // from the frame key, and another call gets unrelated keys.
    assert_ne!(*caller.join_secret(), *offer);
    assert_ne!(*caller.join_secret(), *caller.frame_key());
    let other = velochat_call_keys::CallRoot::random().expect("rng");
    assert_ne!(*other.frame_key(), *caller.frame_key());
}

#[test]
fn g11_late_joiner_finds_the_room_but_not_earlier_frame_keys() {
    // A voice room (or a group call) keeps the room it started in. Its
    // join secret travels to everyone, late joiners included, as an MLS
    // application message; frame keys always come from the current epoch.
    let (mut alice, mut bob, _carol) = trio();
    let start = alice.call_root();
    let room_secret = hex(&start.join_secret()[..]);
    let before_frame = *start.frame_key();

    // Dave is added while the room is open.
    let mut dave = Member::new("dave");
    let (commit, welcome) = alice.add(&[dave.key_package()]);
    bob.receive(&commit).unwrap();
    dave.join(&welcome);

    // Dave cannot derive the starting epoch's root, so he learns the room
    // from the announcement, sent in the new epoch.
    let announce = alice.send(&format!("call-room {room_secret}"));
    assert_eq!(
        dave.receive(&announce).unwrap(),
        Some(format!("alice: call-room {room_secret}"))
    );
    assert_eq!(
        bob.receive(&announce).unwrap(),
        Some(format!("alice: call-room {room_secret}"))
    );

    // Everyone now encrypts with the new epoch's frame key, which Dave has.
    let (na, nb, nd) = (alice.call_root(), bob.call_root(), dave.call_root());
    assert_eq!(*na.frame_key(), *nd.frame_key());
    assert_eq!(*nb.frame_key(), *nd.frame_key());
    // Dave has no key for frames sent before he joined.
    assert_ne!(*nd.frame_key(), before_frame);
    // The new epoch's own join secret differs, so the room is named only
    // by the announcement, not by anything Dave could derive himself.
    assert_ne!(hex(&nd.join_secret()[..]), room_secret);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
