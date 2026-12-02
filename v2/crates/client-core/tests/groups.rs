//! MLS groups through client cores and the real v2 server: create, join,
//! name, send/edit/react, a member's second device, removal, restart and
//! what the server can see.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod common;

use common::{psql_scalar, Env, SoftPasskey};
use velochat_client_core::{Core, Error, Update};
use velochat_client_store::{ConversationState, StoreKey};

struct Phone {
    core: Core,
    dir: tempfile::TempDir,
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
    Phone { core, dir }
}

/// No pending envelope on the server contains `needle`.
fn server_blind(env: &Env, needle: &str) {
    let rows = psql_scalar(
        &env.db_url,
        "select encode(payload, 'hex') from delivery.envelopes",
    );
    assert!(!rows.is_empty(), "nothing pending to check");
    let hex: String = needle.bytes().map(|x| format!("{x:02x}")).collect();
    assert!(!rows.contains(&hex), "{needle} visible to the server");
}

fn texts(core: &Core, conv: uuid::Uuid) -> Vec<String> {
    let mut t: Vec<String> = core
        .messages(conv, None, 50)
        .expect("messages")
        .into_iter()
        .map(|m| m.text)
        .collect();
    t.reverse();
    t
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL and VELOCHAT_SERVER_BIN"]
async fn g01_group_lifecycle_through_the_server() {
    let env = Env::start().await;
    let (mut ak, mut bk, mut ck) = (SoftPasskey::new(), SoftPasskey::new(), SoftPasskey::new());
    let mut alice = register(&env, "alice_g01", &mut ak).await;
    let mut bob = register(&env, "bob_g01", &mut bk).await;
    let mut carol = register(&env, "carol_g01", &mut ck).await;
    let (a, b, c) = (
        alice.core.account(),
        bob.core.account(),
        carol.core.account(),
    );

    // Carol also has a laptop: both her devices join.
    let laptop_dir = tempfile::tempdir().expect("tmp");
    let mut laptop = Core::sign_in(
        &laptop_dir.path().join("v.db"),
        &StoreKey::from_bytes([2; 32]),
        &env.config(),
        "carol_g01",
        &mut ck,
    )
    .await
    .expect("sign in");

    // Bad input is refused before anything is sent.
    assert!(matches!(
        alice.core.create_group("  ", &[b]).await,
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        alice.core.create_group("x", &[a]).await,
        Err(Error::Invalid(_))
    ));

    let g = alice
        .core
        .create_group("Kabul friends 7731", &[b, c])
        .await
        .expect("create");
    server_blind(&env, "Kabul friends 7731");
    let v = alice.core.group(g).expect("group").expect("exists");
    assert_eq!(v.name, "Kabul friends 7731");
    assert!(v.active);
    let mut want = vec![a, b, c];
    want.sort();
    assert_eq!(v.members, want);

    // Joining: the group shows up with its name, as a request.
    for core in [&mut bob.core, &mut carol.core, &mut laptop] {
        let u = core.receive().await.expect("recv");
        assert!(u.contains(&Update::Group { conversation: g }), "{u:?}");
        let gv = core.group(g).expect("group").expect("joined");
        assert_eq!(gv.name, "Kabul friends 7731");
        assert_eq!(gv.members, want);
        assert!(!u.contains(&Update::Undecryptable), "{u:?}");
    }
    assert_eq!(
        bob.core
            .conversations(10)
            .expect("c")
            .iter()
            .find(|x| x.0 == g)
            .map(|x| x.2),
        None,
        "no messages yet"
    );

    // Messages reach every member device, with the sender's account.
    let m1 = bob
        .core
        .send_text(g, "hello group 5521", None)
        .await
        .expect("send");
    server_blind(&env, "hello group 5521");
    for core in [&mut alice.core, &mut carol.core, &mut laptop] {
        let u = core.receive().await.expect("recv");
        assert!(
            u.contains(&Update::Message {
                conversation: g,
                id: m1
            }),
            "{u:?}"
        );
        let m = &core.messages(g, None, 1).expect("m")[0];
        assert_eq!(m.text, "hello group 5521");
        assert_eq!(m.sender_account, Some(b));
        assert!(!m.from_me);
    }
    // Bob's own copy is stored once; his echo is skipped.
    assert_eq!(texts(&bob.core, g), vec!["hello group 5521"]);
    assert!(bob.core.receive().await.expect("recv").is_empty());
    // Writing accepted the group for Bob; Carol has not answered yet.
    assert_eq!(
        bob.core
            .conversations(10)
            .expect("c")
            .iter()
            .find(|x| x.0 == g)
            .map(|x| x.2),
        Some(ConversationState::Accepted)
    );
    assert_eq!(
        carol
            .core
            .conversations(10)
            .expect("c")
            .iter()
            .find(|x| x.0 == g)
            .map(|x| x.2),
        Some(ConversationState::Request)
    );

    // Edit and reaction; editing someone else's message is refused.
    alice.core.react(g, m1, "👍").await.expect("react");
    assert!(matches!(
        alice.core.edit(g, m1, "forged").await,
        Err(Error::Invalid(_))
    ));
    bob.core
        .edit(g, m1, "hello group, edited")
        .await
        .expect("edit");
    for core in [&mut carol.core, &mut laptop] {
        core.receive().await.expect("recv");
        let m = &core.messages(g, None, 1).expect("m")[0];
        assert_eq!(m.text, "hello group, edited");
        assert!(m.edited);
        assert_eq!(m.reactions, vec![(a, "👍".to_string())]);
    }
    bob.core.receive().await.expect("recv");
    alice.core.receive().await.expect("recv");

    // Rename reaches everyone.
    bob.core.rename_group(g, "Friends 2").await.expect("rename");
    for core in [&mut alice.core, &mut carol.core, &mut laptop] {
        core.receive().await.expect("recv");
        assert_eq!(core.group(g).expect("g").expect("g").name, "Friends 2");
    }

    // Alice removes Carol (both devices). Carol knows, and cannot write.
    alice.core.remove_group_member(g, c).await.expect("remove");
    for core in [&mut carol.core, &mut laptop] {
        core.receive().await.expect("recv");
        assert!(!core.group(g).expect("g").expect("g").active);
    }
    assert!(carol.core.send_text(g, "still here?", None).await.is_err());
    bob.core.receive().await.expect("recv");
    assert_eq!(bob.core.group(g).expect("g").expect("g").members, {
        let mut m = vec![a, b];
        m.sort();
        m
    });

    // Bob restarts; the group survives and still works both ways.
    let path = bob.dir.path().join("v.db");
    drop(bob.core);
    let mut bob2 = Core::open(&path, &StoreKey::from_bytes([1; 32]))
        .await
        .expect("open");
    assert_eq!(bob2.groups().expect("groups").len(), 1);
    bob2.send_text(g, "after restart", None)
        .await
        .expect("send");
    alice.core.receive().await.expect("recv");
    assert_eq!(
        texts(&alice.core, g),
        vec!["hello group, edited", "after restart"]
    );
    let n = carol.core.messages(g, None, 50).expect("m").len();
    carol.core.receive().await.expect("recv");
    assert_eq!(
        carol.core.messages(g, None, 50).expect("m").len(),
        n,
        "removed member gets nothing new"
    );

    // Concurrent commits: both Alice and Bob add Carol back at once. One
    // wins; the other catches up and finds nothing left to do.
    let (r1, r2) = (
        alice.core.add_group_members(g, &[c]).await,
        bob2.add_group_members(g, &[c]).await,
    );
    r1.expect("alice add");
    r2.expect("bob add (after catching up)");
    let gv = bob2.group(g).expect("g").expect("g");
    assert_eq!(gv.members.len(), 3);
    assert_eq!(alice.core.group(g).expect("g").expect("g").members.len(), 3);

    // Carol's devices are back in, with fresh group state.
    for core in [&mut carol.core, &mut laptop] {
        core.receive().await.expect("recv");
        assert!(core.group(g).expect("g").expect("g").active);
    }
    bob2.send_text(g, "welcome back", None).await.expect("send");
    for core in [&mut carol.core, &mut laptop] {
        core.receive().await.expect("recv");
        assert_eq!(
            core.messages(g, None, 1).expect("m")[0].text,
            "welcome back"
        );
    }
}
