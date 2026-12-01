//! Two (then three) client cores against the real v2 server: passkey sign-up,
//! sealed-sender 1:1 messages, reply/edit/delete/reactions, a second device,
//! persistence across restart, and what the server can see.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod common;

use common::{psql_scalar, Env, SoftPasskey};
use velochat_client_core::event::Kind;
use velochat_client_core::{Core, Error, Update};
use velochat_client_store::{ConversationState, StoreKey};

struct Phone {
    core: Core,
    _dir: tempfile::TempDir,
}

async fn register(env: &Env, name: &str, pk: &mut SoftPasskey) -> Phone {
    let dir = tempfile::tempdir().expect("tmp");
    let core = Core::register(
        &dir.path().join("v.db"),
        &StoreKey::from_bytes([1; 32]),
        &env.config(),
        name,
        pk,
    )
    .await
    .expect("register");
    Phone { core, _dir: dir }
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL and VELOCHAT_SERVER_BIN"]
async fn c01_sign_up_send_reply_and_server_sees_no_content() {
    let env = Env::start().await;
    let mut ak = SoftPasskey::new();
    let mut bk = SoftPasskey::new();
    let mut alice = register(&env, "alice_c01", &mut ak).await;
    let mut bob = register(&env, "bob_c01", &mut bk).await;
    let (a, b) = (alice.core.account(), bob.core.account());

    let hello = alice
        .core
        .send_text(b, "hello bob, code 4417", None)
        .await
        .expect("send");
    // Before Bob reads it, the server holds only padded sealed ciphertext.
    let n = psql_scalar(&env.db_url, "select count(*) from delivery.envelopes");
    assert_eq!(n, "1");
    let hex = psql_scalar(
        &env.db_url,
        "select encode(payload, 'hex') from delivery.envelopes",
    );
    let raw = hex::decode(hex).expect("hex");
    let has = |needle: &[u8]| raw.windows(needle.len()).any(|w| w == needle);
    assert!(!has(b"4417"), "plaintext on server");
    assert!(!has(a.to_string().as_bytes()), "sender account on server");

    let ups = bob.core.receive().await.expect("receive");
    assert_eq!(
        ups,
        vec![Update::Message {
            conversation: a,
            id: hello
        }]
    );
    assert_eq!(
        psql_scalar(&env.db_url, "select count(*) from delivery.envelopes"),
        "0",
        "acked"
    );
    let msgs = bob.core.messages(a, None, 10).expect("messages");
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].text, "hello bob, code 4417");
    assert_eq!(msgs[0].sender_account, Some(a));
    assert!(!msgs[0].from_me);
    // A first message from a stranger is a request until Bob answers.
    assert_eq!(
        bob.core.conversations(10).expect("c")[0].2,
        ConversationState::Request
    );

    let reply = bob
        .core
        .send_text(a, "hi alice", Some(hello))
        .await
        .expect("reply");
    assert_eq!(
        bob.core.conversations(10).expect("c")[0].2,
        ConversationState::Accepted
    );
    alice.core.receive().await.expect("receive");
    let am = alice.core.messages(b, None, 10).expect("messages");
    assert_eq!(am.len(), 2);
    assert_eq!(am[0].id, reply);
    assert_eq!(am[0].reply_to, Some(hello));
    assert!(am[1].from_me);
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL and VELOCHAT_SERVER_BIN"]
async fn c02_edit_delete_reactions_and_forgery_is_ignored() {
    let env = Env::start().await;
    let (mut ak, mut bk) = (SoftPasskey::new(), SoftPasskey::new());
    let mut alice = register(&env, "alice_c02", &mut ak).await;
    let mut bob = register(&env, "bob_c02", &mut bk).await;
    let (a, b) = (alice.core.account(), bob.core.account());

    let m = alice
        .core
        .send_text(b, "typo heer", None)
        .await
        .expect("send");
    bob.core.receive().await.expect("recv");
    alice.core.edit(b, m, "typo here").await.expect("edit");
    bob.core.react(a, m, "👍").await.expect("react");
    bob.core
        .react(a, m, "❤️")
        .await
        .expect("react again replaces");
    // Bob may not edit or delete Alice's message: refused locally...
    assert!(matches!(
        bob.core.edit(a, m, "hacked").await,
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        bob.core.delete_for_everyone(a, m).await,
        Err(Error::Invalid(_))
    ));

    let ups = bob.core.receive().await.expect("recv");
    assert_eq!(
        ups,
        vec![Update::Changed {
            conversation: a,
            id: m
        }]
    );
    let v = &bob.core.messages(a, None, 10).expect("m")[0];
    assert_eq!((v.text.as_str(), v.edited), ("typo here", true));

    alice.core.receive().await.expect("recv");
    let v = &alice.core.messages(b, None, 10).expect("m")[0];
    assert_eq!(v.reactions, vec![(b, "❤️".to_string())]);
    assert_eq!(v.text, "typo here");

    alice.core.delete_for_everyone(b, m).await.expect("delete");
    bob.core.receive().await.expect("recv");
    let v = &bob.core.messages(a, None, 10).expect("m")[0];
    assert!(v.deleted && v.text.is_empty() && v.reactions.is_empty());
    // A deleted message cannot be edited back.
    assert!(alice.core.edit(b, m, "back").await.is_ok());
    bob.core.receive().await.expect("recv");
    assert!(bob.core.messages(a, None, 10).expect("m")[0].deleted);

    // ...and if a modified client sends it anyway, Alice's core ignores it.
    let m2 = alice
        .core
        .send_text(b, "original", None)
        .await
        .expect("send");
    bob.core.receive().await.expect("recv");
    bob.core
        .send_unchecked(
            a,
            Kind::Edit {
                target: m2,
                body: "forged".into(),
            },
        )
        .await
        .expect("forged edit sent");
    bob.core
        .send_unchecked(a, Kind::Delete { target: m2 })
        .await
        .expect("forged delete sent");
    assert!(alice.core.receive().await.expect("recv").is_empty());
    let v = &alice.core.messages(b, None, 10).expect("m")[0];
    assert_eq!(
        (v.id, v.text.as_str(), v.edited, v.deleted),
        (m2, "original", false, false)
    );

    // Delete for me only touches this device.
    assert!(alice.core.delete_for_me(b, m).expect("del"));
    assert_eq!(alice.core.messages(b, None, 10).expect("m").len(), 1);
    assert_eq!(bob.core.messages(a, None, 10).expect("m").len(), 2);
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL and VELOCHAT_SERVER_BIN"]
async fn c03_second_device_restart_and_blocking() {
    let env = Env::start().await;
    let (mut ak, mut bk) = (SoftPasskey::new(), SoftPasskey::new());
    let mut alice = register(&env, "alice_c03", &mut ak).await;
    let mut bob = register(&env, "bob_c03", &mut bk).await;
    let (a, b) = (alice.core.account(), bob.core.account());
    alice.core.send_text(b, "first", None).await.expect("send");
    bob.core.receive().await.expect("recv");

    // Bob signs in on a laptop with the same passkey: a new device.
    let laptop_dir = tempfile::tempdir().expect("tmp");
    let mut laptop = Core::sign_in(
        &laptop_dir.path().join("v.db"),
        &StoreKey::from_bytes([2; 32]),
        &env.config(),
        "bob_c03",
        &mut bk,
    )
    .await
    .expect("sign in");
    assert_eq!(laptop.account(), b);
    assert_ne!(laptop.device(), bob.core.device());

    // Alice's device list is stale; the core repairs it and both get it.
    let m = alice
        .core
        .send_text(b, "to both devices", None)
        .await
        .expect("send");
    for core in [&mut bob.core, &mut laptop] {
        core.receive().await.expect("recv");
        assert_eq!(core.messages(a, None, 1).expect("m")[0].id, m);
    }

    // Restart: everything comes back from the encrypted store.
    let path = bob._dir.path().join("v.db");
    drop(bob.core);
    let mut reopened = Core::open(&path, &StoreKey::from_bytes([1; 32]))
        .await
        .expect("open");
    assert_eq!(reopened.messages(a, None, 10).expect("m").len(), 2);
    assert!(matches!(
        Core::open(&path, &StoreKey::from_bytes([9; 32])).await,
        Err(Error::Store(_))
    ));
    reopened
        .send_text(a, "still here", None)
        .await
        .expect("send after restart");

    // Blocking deletes the history here and drops Alice's later messages.
    reopened.block(a).expect("block");
    assert!(reopened.messages(a, None, 10).expect("m").is_empty());
    alice
        .core
        .send_text(b, "are you there?", None)
        .await
        .expect("send");
    reopened.receive().await.expect("recv");
    assert!(reopened.messages(a, None, 10).expect("m").is_empty());
    // Sending to a blocked contact is refused rather than silently unblocking.
    assert!(matches!(
        reopened.send_text(a, "oops", None).await,
        Err(Error::Invalid(_))
    ));

    // Sign-out ends the session on the server.
    laptop.sign_out().await.expect("logout");
    assert!(matches!(
        laptop.receive().await,
        Err(Error::Net(velochat_client_net::Error::SignedOut))
    ));
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL and VELOCHAT_SERVER_BIN"]
async fn c04_two_step_enrolment_and_username_lookup() {
    use velochat_client_core::{Enrolment, Passkey as _};
    let env = Env::start().await;
    let mut ak = SoftPasskey::new();
    let mut alice = register(&env, "alice_c04", &mut ak).await;

    // What the app does: get options, run the platform prompt, finish.
    let dir = tempfile::tempdir().expect("tmp");
    let mut bk = SoftPasskey::new();
    let (pending, options) = Enrolment::begin(&env.config(), "bob_c04", true)
        .await
        .expect("begin");
    let cred = bk.create(&options).expect("passkey");
    let bob = pending
        .finish(
            &dir.path().join("v.db"),
            &StoreKey::from_bytes([2; 32]),
            cred,
        )
        .await
        .expect("finish");
    // A wrong passkey answer for a second sign-in fails and leaves no store.
    let (pending, _) = Enrolment::begin(&env.config(), "bob_c04", false)
        .await
        .expect("login begin");
    let db2 = dir.path().join("second.db");
    let bad = pending
        .finish(&db2, &StoreKey::from_bytes([3; 32]), serde_json::json!({}))
        .await;
    assert!(bad.is_err());
    assert!(!db2.exists());

    let found = alice.core.find_user("Bob_C04").await.expect("lookup");
    assert_eq!(found, Some(bob.account()));
    assert_eq!(
        alice
            .core
            .contact_name(bob.account())
            .expect("name")
            .as_deref(),
        Some("bob_c04")
    );
    assert_eq!(
        alice.core.find_user("nobody_c04").await.expect("miss"),
        None
    );
    assert!(matches!(
        alice.core.find_user("x").await,
        Err(Error::Net(_))
    ));
    alice
        .core
        .send_text(bob.account(), "found you", None)
        .await
        .expect("send");
}
