//! Spike: 1:1 messaging with libsignal (PQXDH + Double Ratchet).
//!
//! `Relay` stands in for the Velochat server: it only stores and forwards
//! opaque bytes, exactly like `delivery.envelopes`. Each test checks a
//! property the real app depends on.

use std::time::SystemTime;

use libsignal_protocol::*;
use rand::rngs::OsRng;
use rand::{Rng, TryRngCore as _};

struct Device {
    addr: ProtocolAddress,
    store: InMemSignalProtocolStore,
}

impl Device {
    fn new(name: &str) -> Self {
        let mut r = OsRng.unwrap_err();
        let identity = IdentityKeyPair::generate(&mut r);
        let reg_id: u32 = r.random_range(1..16380);
        Self {
            addr: ProtocolAddress::new(name.to_owned(), DeviceId::new(1).expect("valid")),
            store: InMemSignalProtocolStore::new(identity, reg_id).expect("store"),
        }
    }

    /// What the device uploads to the server's key directory: public keys
    /// only (identity, signed EC prekey, signed Kyber prekey, one-time prekey).
    async fn publish_bundle(&mut self) -> PreKeyBundle {
        let mut r = OsRng.unwrap_err();
        let identity = self.store.get_identity_key_pair().await.expect("id");
        let pre = KeyPair::generate(&mut r);
        let signed = KeyPair::generate(&mut r);
        let kyber = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut r);
        let signed_sig = identity
            .private_key()
            .calculate_signature(&signed.public_key.serialize(), &mut r)
            .expect("sig");
        let kyber_sig = identity
            .private_key()
            .calculate_signature(&kyber.public_key.serialize(), &mut r)
            .expect("sig");
        let (pre_id, signed_id, kyber_id): (u32, u32, u32) = (r.random(), r.random(), r.random());
        self.store
            .save_pre_key(pre_id.into(), &PreKeyRecord::new(pre_id.into(), &pre))
            .await
            .expect("save");
        self.store
            .save_signed_pre_key(
                signed_id.into(),
                &SignedPreKeyRecord::new(
                    signed_id.into(),
                    Timestamp::from_epoch_millis(1),
                    &signed,
                    &signed_sig,
                ),
            )
            .await
            .expect("save");
        self.store
            .save_kyber_pre_key(
                kyber_id.into(),
                &KyberPreKeyRecord::new(
                    kyber_id.into(),
                    Timestamp::from_epoch_millis(1),
                    &kyber,
                    &kyber_sig,
                ),
            )
            .await
            .expect("save");
        PreKeyBundle::new(
            self.store.get_local_registration_id().await.expect("reg"),
            self.addr.device_id(),
            Some((pre_id.into(), pre.public_key)),
            signed_id.into(),
            signed.public_key,
            signed_sig.to_vec(),
            kyber_id.into(),
            kyber.public_key.clone(),
            kyber_sig.to_vec(),
            *identity.identity_key(),
        )
        .expect("bundle")
    }

    async fn start_session(
        &mut self,
        to: &ProtocolAddress,
        bundle: &PreKeyBundle,
    ) -> Result<(), SignalProtocolError> {
        let mut r = OsRng.unwrap_err();
        initiate_session(
            to,
            &self.addr,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            bundle,
            SystemTime::now(),
            &mut r,
        )
        .await
    }

    /// Encrypt and return what goes over the wire: (type, bytes).
    async fn send(&mut self, to: &ProtocolAddress, text: &str) -> (CiphertextMessageType, Vec<u8>) {
        let mut r = OsRng.unwrap_err();
        let m = message_encrypt(
            text.as_bytes(),
            to,
            &self.addr,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            SystemTime::now(),
            &mut r,
        )
        .await
        .expect("encrypt");
        (m.message_type(), m.serialize().to_vec())
    }

    async fn receive(
        &mut self,
        from: &ProtocolAddress,
        wire: &(CiphertextMessageType, Vec<u8>),
    ) -> Result<String, SignalProtocolError> {
        let mut r = OsRng.unwrap_err();
        let msg = match wire.0 {
            CiphertextMessageType::PreKey => {
                CiphertextMessage::PreKeySignalMessage(PreKeySignalMessage::try_from(&wire.1[..])?)
            }
            CiphertextMessageType::Whisper => {
                CiphertextMessage::SignalMessage(SignalMessage::try_from(&wire.1[..])?)
            }
            _ => panic!("unexpected type"),
        };
        let pt = message_decrypt(
            &msg,
            from,
            &self.addr,
            &mut self.store.session_store,
            &mut self.store.identity_store,
            &mut self.store.pre_key_store,
            &self.store.signed_pre_key_store,
            &mut self.store.kyber_pre_key_store,
            &mut r,
        )
        .await?;
        Ok(String::from_utf8(pt).expect("utf8"))
    }
}

/// Alice and Bob with an established, acknowledged session.
async fn pair() -> (Device, Device) {
    let mut alice = Device::new("alice");
    let mut bob = Device::new("bob");
    let bundle = bob.publish_bundle().await;
    alice
        .start_session(&bob.addr, &bundle)
        .await
        .expect("session");
    let first = alice.send(&bob.addr, "hi").await;
    assert_eq!(bob.receive(&alice.addr, &first).await.expect("dec"), "hi");
    let reply = bob.send(&alice.addr, "hello").await;
    assert_eq!(
        alice.receive(&bob.addr, &reply).await.expect("dec"),
        "hello"
    );
    (alice, bob)
}

#[tokio::test]
async fn t01_first_message_uses_pqxdh_and_server_sees_only_ciphertext() {
    let mut alice = Device::new("alice");
    let mut bob = Device::new("bob");
    let bundle = bob.publish_bundle().await;
    assert!(
        bundle.kyber_pre_key_public().is_ok(),
        "bundle carries a Kyber (post-quantum) prekey"
    );
    alice
        .start_session(&bob.addr, &bundle)
        .await
        .expect("session");
    let secret = "meet at 7, the code is 4417";
    let wire = alice.send(&bob.addr, secret).await;
    assert_eq!(wire.0, CiphertextMessageType::PreKey);
    // What the relay stores never contains the plaintext.
    assert!(!wire.1.windows(secret.len()).any(|w| w == secret.as_bytes()));
    assert!(!wire.1.windows(4).any(|w| w == b"4417"));
    assert_eq!(bob.receive(&alice.addr, &wire).await.expect("dec"), secret);
}

#[tokio::test]
async fn t02_ratchet_reply_and_many_messages() {
    let (mut alice, mut bob) = pair().await;
    for i in 0..50 {
        let w = alice.send(&bob.addr, &format!("a{i}")).await;
        assert_eq!(w.0, CiphertextMessageType::Whisper);
        assert_eq!(
            bob.receive(&alice.addr, &w).await.expect("dec"),
            format!("a{i}")
        );
        let w = bob.send(&alice.addr, &format!("b{i}")).await;
        assert_eq!(
            alice.receive(&bob.addr, &w).await.expect("dec"),
            format!("b{i}")
        );
    }
}

#[tokio::test]
async fn t03_out_of_order_delivery_works() {
    let (mut alice, mut bob) = pair().await;
    let mut wires = Vec::new();
    for i in 0..5 {
        wires.push(alice.send(&bob.addr, &format!("m{i}")).await);
    }
    for i in [4, 2, 0, 1, 3] {
        assert_eq!(
            bob.receive(&alice.addr, &wires[i]).await.expect("dec"),
            format!("m{i}")
        );
    }
}

#[tokio::test]
async fn t04_replayed_message_is_rejected() {
    let (mut alice, mut bob) = pair().await;
    let w = alice.send(&bob.addr, "once").await;
    assert_eq!(bob.receive(&alice.addr, &w).await.expect("dec"), "once");
    let again = bob.receive(&alice.addr, &w).await;
    assert!(
        matches!(again, Err(SignalProtocolError::DuplicatedMessage(_, _))),
        "{again:?}"
    );
}

#[tokio::test]
async fn t05_tampered_ciphertext_is_rejected() {
    let (mut alice, mut bob) = pair().await;
    let mut w = alice.send(&bob.addr, "do not change me").await;
    let n = w.1.len();
    w.1[n / 2] ^= 0x01; // flip one bit in the body
    assert!(bob.receive(&alice.addr, &w).await.is_err());
    let mut w2 = alice.send(&bob.addr, "nor me").await;
    let n2 = w2.1.len();
    w2.1[n2 - 1] ^= 0x80; // flip a bit in the MAC
    assert!(bob.receive(&alice.addr, &w2).await.is_err());
}

#[tokio::test]
async fn t06_message_cannot_be_read_by_another_device() {
    let (mut alice, bob) = pair().await;
    let mut eve = Device::new("eve");
    let w = alice.send(&bob.addr, "for bob only").await;
    // Eve has no session; claiming to be Bob does not help.
    assert!(eve.receive(&alice.addr, &w).await.is_err());
}

#[tokio::test]
async fn t07_changed_identity_key_is_not_silently_trusted() {
    let (mut alice, _bob) = pair().await;
    // A server (or attacker) swaps in a bundle with a different identity key
    // for "bob". Alice must refuse instead of silently encrypting to it.
    let mut fake_bob = Device::new("bob");
    let bundle = fake_bob.publish_bundle().await;
    let r = alice.start_session(&fake_bob.addr, &bundle).await;
    assert!(
        matches!(r, Err(SignalProtocolError::UntrustedIdentity(_))),
        "{r:?}"
    );
}

#[tokio::test]
async fn t08_bundle_with_forged_prekey_signature_is_rejected() {
    let mut alice = Device::new("alice");
    let mut bob = Device::new("bob");
    let good = bob.publish_bundle().await;
    let mut r = OsRng.unwrap_err();
    let other = KeyPair::generate(&mut r);
    // Server substitutes its own signed prekey but cannot sign it with Bob's identity.
    let forged = PreKeyBundle::new(
        good.registration_id().expect("r"),
        good.device_id().expect("d"),
        None,
        good.signed_pre_key_id().expect("s"),
        other.public_key,
        good.signed_pre_key_signature().expect("sig").to_vec(),
        good.kyber_pre_key_id().expect("k"),
        good.kyber_pre_key_public().expect("kp").clone(),
        good.kyber_pre_key_signature().expect("ks").to_vec(),
        *good.identity_key().expect("ik"),
    )
    .expect("bundle");
    let res = alice.start_session(&bob.addr, &forged).await;
    assert!(
        matches!(res, Err(SignalProtocolError::SignatureValidationFailed)),
        "{res:?}"
    );
}

#[tokio::test]
async fn t09_safety_numbers_match_only_for_the_real_keys() {
    let (alice, bob) = pair().await;
    let a_id = *alice
        .store
        .get_identity_key_pair()
        .await
        .expect("id")
        .identity_key();
    let b_id = *bob
        .store
        .get_identity_key_pair()
        .await
        .expect("id")
        .identity_key();
    let a_view = Fingerprint::new(2, 5200, b"alice", &a_id, b"bob", &b_id).expect("fp");
    let b_view = Fingerprint::new(2, 5200, b"bob", &b_id, b"alice", &a_id).expect("fp");
    assert_eq!(a_view.display.to_string(), b_view.display.to_string());
    assert!(a_view
        .scannable
        .compare(&b_view.scannable.serialize().expect("s"))
        .expect("cmp"));
    let mallory = Device::new("bob");
    let m_id = *mallory
        .store
        .get_identity_key_pair()
        .await
        .expect("id")
        .identity_key();
    let m_view = Fingerprint::new(2, 5200, b"bob", &m_id, b"alice", &a_id).expect("fp");
    assert_ne!(a_view.display.to_string(), m_view.display.to_string());
    assert!(!a_view
        .scannable
        .compare(&m_view.scannable.serialize().expect("s"))
        .expect("cmp"));
}

#[tokio::test]
async fn t10_one_time_prekey_is_consumed() {
    let mut alice = Device::new("alice");
    let mut carol = Device::new("carol");
    let mut bob = Device::new("bob");
    let bundle = bob.publish_bundle().await;
    alice.start_session(&bob.addr, &bundle).await.expect("s");
    carol.start_session(&bob.addr, &bundle).await.expect("s"); // same bundle served twice (server bug)
    let wa = alice.send(&bob.addr, "from alice").await;
    let wc = carol.send(&bob.addr, "from carol").await;
    assert_eq!(
        bob.receive(&alice.addr, &wa).await.expect("dec"),
        "from alice"
    );
    // The one-time prekey was deleted after first use; the second session fails.
    assert!(bob.receive(&carol.addr, &wc).await.is_err());
}
