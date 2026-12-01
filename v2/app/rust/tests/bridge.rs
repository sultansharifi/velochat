//! The Dart-facing API end to end: this process is Alice's app (through the
//! actor thread, as Dart would call it); Bob is a plain client core. Needs
//! VELOCHAT_TEST_DATABASE_URL and VELOCHAT_SERVER_BIN, like client-core.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, dead_code)]

#[path = "../../../crates/client-core/tests/common/mod.rs"]
mod common;

use base64::Engine as _;
use common::{Env, SoftPasskey};
use rust_lib_velochat::api::core as api;
use velochat_client_core::{Core, Passkey as _, Update};
use velochat_client_store::StoreKey;

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL and VELOCHAT_SERVER_BIN"]
async fn b01_app_api_sign_up_chat_and_wipe() {
    let env = Env::start().await;
    let cfg = env.config();
    let bob_dir = tempfile::tempdir().expect("tmp");
    let mut bk = SoftPasskey::new();
    let mut bob = Core::register(
        &bob_dir.path().join("b.db"),
        &StoreKey::from_bytes([9; 32]),
        &cfg,
        "bob_bridge",
        &mut bk,
    )
    .await
    .expect("bob");
    let b = bob.account().to_string();

    // Alice signs up the way the app does.
    let tmp = tempfile::tempdir().expect("tmp");
    let dir = tmp.path().join("account").display().to_string();
    let key = api::new_store_key().expect("key");
    assert!(!api::has_account(dir.clone()));
    let root = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&cfg.trust_root);
    let options = api::begin_enrolment(
        dir.clone(),
        cfg.url.clone(),
        root.clone(),
        "alice_bridge".into(),
        true,
    )
    .await
    .expect("begin");
    let mut ak = SoftPasskey::new();
    let cred = ak
        .create(&serde_json::from_str(&options).expect("json"))
        .expect("passkey");
    let me = api::finish_enrolment(dir.clone(), key.clone(), cred.to_string())
        .await
        .expect("finish");
    assert!(api::has_account(dir.clone()));
    // One account per device.
    let again = api::begin_enrolment(dir.clone(), cfg.url.clone(), root, "x_bridge".into(), true)
        .await
        .expect_err("second account");
    assert_eq!(again.code, "exists");

    // Find Bob, write, get an answer.
    assert_eq!(
        api::find_user("Bob_Bridge".into()).await.expect("find"),
        Some(b.clone())
    );
    assert_eq!(
        api::find_user("nobody_bridge".into()).await.expect("miss"),
        None
    );
    let hi = api::send_text(b.clone(), "hi bob".into(), None)
        .await
        .expect("send");
    let ups = bob.receive().await.expect("bob receive");
    let alice = me.account.parse().expect("uuid");
    assert!(matches!(ups[..], [Update::Message { conversation, .. }] if conversation == alice));
    let hi_id: [u8; 16] = hex::decode(&hi).expect("hex").try_into().expect("16");
    bob.send_text(alice, "hi alice", Some(hi_id))
        .await
        .expect("reply");

    let r = api::receive().await.expect("receive");
    assert_eq!(r.changed, vec![b.clone()]);
    assert_eq!(r.undecryptable, 0);
    let msgs = api::messages(b.clone(), None, None, 10)
        .await
        .expect("msgs");
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].text, "hi alice");
    assert!(!msgs[0].from_me);
    assert_eq!(msgs[0].reply_to.as_deref(), Some(hi.as_str()));
    // Paging continues after the newest one.
    let older = api::messages(
        b.clone(),
        Some(msgs[0].sent_at),
        Some(msgs[0].id.clone()),
        10,
    )
    .await
    .expect("older");
    assert_eq!(older.len(), 1);
    assert_eq!(older[0].id, hi);

    let convs = api::conversations(10).await.expect("convs");
    assert_eq!(convs.len(), 1);
    assert_eq!(convs[0].name.as_deref(), Some("bob_bridge"));
    assert_eq!(convs[0].state, "accepted");
    assert_eq!(convs[0].preview.as_deref(), Some("hi alice"));

    // Edit, react and delete reach Bob.
    api::edit_message(b.clone(), hi.clone(), "hi bob!".into())
        .await
        .expect("edit");
    api::react(b.clone(), msgs[0].id.clone(), "👍".into())
        .await
        .expect("react");
    api::delete_for_everyone(b.clone(), hi.clone())
        .await
        .expect("delete");
    bob.receive().await.expect("bob receive 2");
    let seen = bob.messages(alice, None, 10).expect("bob msgs");
    let first = seen.iter().find(|m| hex::encode(m.id) == hi).expect("hi");
    assert!(first.deleted);
    let second = seen.iter().find(|m| !m.from_me || m.text == "hi alice");
    assert!(second
        .expect("reply")
        .reactions
        .iter()
        .any(|(_, e)| e == "👍"));

    // Bad input is refused before reaching the core.
    let e = api::send_text("nope".into(), "x".into(), None)
        .await
        .expect_err("bad id");
    assert_eq!(e.code, "invalid");

    // Sign out wipes the database; the API then reports no account.
    api::sign_out_and_wipe(dir.clone()).await.expect("wipe");
    assert!(!api::has_account(dir));
    assert_eq!(
        api::conversations(10).await.expect_err("gone").code,
        "no_account"
    );
}
