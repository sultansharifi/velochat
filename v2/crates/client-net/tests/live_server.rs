//! client-net against the real v2 server and a throwaway PostgreSQL database
//! (sessions as `auth_svc`, keys as `keys_svc`, delivery as `delivery_svc`),
//! over real TCP.
//!
//!   VELOCHAT_TEST_DATABASE_URL=postgresql://postgres@host:port/postgres \
//!     cargo test -p velochat-client-net -- --ignored

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::net::SocketAddr;

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use libsignal_protocol::*;
use rand::rngs::OsRng;
use rand::TryRngCore as _;
use sqlx::{Connection, PgConnection};
use uuid::Uuid;
use velochat_client_net::*;
use velochat_server::app::{router, AppState};
use velochat_server::config::{Config, Secret};
use velochat_server::sessions::SessionStore;

struct TestDb {
    admin_url: String,
    name: String,
    url: String,
}

impl TestDb {
    async fn new() -> Self {
        let admin_url =
            std::env::var("VELOCHAT_TEST_DATABASE_URL").expect("set VELOCHAT_TEST_DATABASE_URL");
        let name = format!("velochat_net_{}", Uuid::new_v4().simple());
        let mut admin = PgConnection::connect(&admin_url).await.expect("connect");
        sqlx::raw_sql(&format!("create database {name}"))
            .execute(&mut admin)
            .await
            .expect("create");
        let (base, _) = admin_url.rsplit_once('/').expect("url");
        let url = format!("{base}/{name}");
        let mut conn = PgConnection::connect(&url).await.expect("connect");
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../db/migrations");
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .expect("dir")
            .map(|e| e.expect("e").path())
            .filter(|p| p.extension().is_some_and(|x| x == "sql"))
            .collect();
        files.sort();
        for f in files {
            sqlx::raw_sql(&std::fs::read_to_string(&f).expect("read"))
                .execute(&mut conn)
                .await
                .expect("migrate");
        }
        Self {
            admin_url,
            name,
            url,
        }
    }

    async fn drop_db(self) {
        let mut admin = PgConnection::connect(&self.admin_url)
            .await
            .expect("connect");
        sqlx::raw_sql(&format!(
            "drop database if exists {} with (force)",
            self.name
        ))
        .execute(&mut admin)
        .await
        .expect("drop");
    }
}

struct Dev {
    account: Uuid,
    device: Uuid,
    identity: IdentityKeyPair,
    seed: [u8; 32],
    client: Client,
}

async fn serve(db: &TestDb, attachments: &std::path::Path) -> String {
    let cfg = Config {
        database_url: Some(Secret::new(db.url.clone())),
        db_role: Some("auth_svc".into()),
        keys_db_role: Some("keys_svc".into()),
        delivery_db_role: Some("delivery_svc".into()),
        attachment_dir: Some(attachments.to_path_buf()),
        ..Config::default()
    };
    let app = router(AppState::new(cfg).expect("state"));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .expect("serve")
    });
    format!("http://{addr}/")
}

/// Account + device created the way passkey registration would leave them
/// (identity key, registration id, Ed25519 auth key), then a session.
async fn device(db: &TestDb, base: &str, account: Option<Uuid>) -> Dev {
    let mut c = PgConnection::connect(&db.url).await.expect("connect");
    let account = match account {
        Some(a) => a,
        None => {
            let a = Uuid::new_v4();
            sqlx::query("insert into identity.accounts (id, username) values ($1, $2)")
                .bind(a)
                .bind(format!("u{}", &a.simple().to_string()[..12]))
                .execute(&mut c)
                .await
                .expect("account");
            a
        }
    };
    let mut r = OsRng.unwrap_err();
    let identity = IdentityKeyPair::generate(&mut r);
    let mut seed = [0u8; 32];
    getrandom(&mut seed);
    let auth = ed25519_dalek::SigningKey::from_bytes(&seed);
    let device = Uuid::new_v4();
    sqlx::query("insert into devices.devices (id, account_id, identity_key, registration_id, auth_key) values ($1, $2, $3, $4, $5)")
        .bind(device)
        .bind(account)
        .bind(identity.identity_key().serialize().to_vec())
        .bind(4242i32)
        .bind(auth.verifying_key().as_bytes().to_vec())
        .execute(&mut c)
        .await
        .expect("device");
    let sessions = SessionStore::connect_lazy(&db.url, Some("auth_svc".into())).expect("pool");
    let pair = sessions.start(account, device).await.expect("session");
    let client = Client::new(base).expect("client");
    client
        .restore(Session::new(pair.access.value, pair.refresh.value), &seed)
        .await;
    Dev {
        account,
        device,
        identity,
        seed,
        client,
    }
}

fn getrandom(buf: &mut [u8]) {
    use rand::RngCore;
    OsRng.unwrap_err().fill_bytes(buf);
}

/// Keys with ids starting at `base`, signed by `identity`.
fn prekeys(identity: &IdentityKeyPair, base: u32) -> KeyUpload {
    let mut r = OsRng.unwrap_err();
    let sign = |b: &[u8], r: &mut _| {
        B64.encode(
            identity
                .private_key()
                .calculate_signature(b, r)
                .expect("sig"),
        )
    };
    let spk = KeyPair::generate(&mut r);
    let kyber = |id: u32, r: &mut _| {
        let k = kem::KeyPair::generate(kem::KeyType::Kyber1024, r);
        let pk = k.public_key.serialize();
        SignedKey {
            key_id: id,
            public_key: B64.encode(&pk),
            signature: sign(&pk, r),
        }
    };
    let spk_pub = spk.public_key.serialize();
    KeyUpload {
        signed_prekey: Some(SignedKey {
            key_id: base + 1,
            public_key: B64.encode(&spk_pub),
            signature: sign(&spk_pub, &mut r),
        }),
        kyber_last_resort: Some(kyber(base + 2, &mut r)),
        one_time_prekeys: (base + 10..base + 13)
            .map(|id| OneTimeKey {
                key_id: id,
                public_key: B64.encode(KeyPair::generate(&mut r).public_key.serialize()),
            })
            .collect(),
        kyber_one_time_prekeys: (base + 20..base + 22).map(|id| kyber(id, &mut r)).collect(),
    }
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn n01_session_refresh_rotation_and_reuse_detection() {
    let db = TestDb::new().await;
    let tmp = tempfile::tempdir().expect("tmp");
    let base = serve(&db, tmp.path()).await;
    let a = device(&db, &base, None).await;

    let me = a.client.whoami().await.expect("whoami");
    assert_eq!((me.account_id, me.device_id), (a.account, a.device));

    // Refresh is signed with the device auth key and rotates both tokens.
    let before = a.client.session().await.expect("session");
    a.client.refresh().await.expect("refresh");
    let after = a.client.session().await.expect("session");
    assert_ne!(before, after);
    a.client.whoami().await.expect("new access token works");

    // Replaying the old refresh token (a stolen copy) is reuse: the server
    // revokes the whole session family, so the legitimate client is out too.
    let thief = Client::new(&base).expect("client");
    thief.restore(before, &a.seed).await;
    assert!(matches!(thief.refresh().await, Err(Error::SignedOut)));
    assert!(matches!(a.client.whoami().await, Err(Error::SignedOut)));

    // A refresh signed by another key is refused.
    let b = device(&db, &base, None).await;
    let wrong = Client::new(&base).expect("client");
    wrong
        .restore(b.client.session().await.expect("s"), &[9; 32])
        .await;
    assert!(matches!(wrong.refresh().await, Err(Error::SignedOut)));

    // Logout ends the session on the server.
    let c = device(&db, &base, None).await;
    let copy = c.client.session().await.expect("s");
    c.client.logout().await.expect("logout");
    let again = Client::new(&base).expect("client");
    again.restore(copy, &c.seed).await;
    assert!(matches!(again.whoami().await, Err(Error::SignedOut)));
    db.drop_db().await;
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn n02_keys_bundles_and_sender_certificate_errors() {
    let db = TestDb::new().await;
    let tmp = tempfile::tempdir().expect("tmp");
    let base = serve(&db, tmp.path()).await;
    let alice = device(&db, &base, None).await;
    let bob = device(&db, &base, None).await;

    bob.client
        .upload_keys(&prekeys(&bob.identity, 0))
        .await
        .expect("upload");
    let n = bob.client.key_counts().await.expect("counts");
    assert_eq!((n.one_time_prekeys, n.kyber_one_time_prekeys), (3, 2));

    let bundles = alice.client.bundles(bob.account).await.expect("bundles");
    assert_eq!(bundles.account_id, bob.account);
    assert_eq!(bundles.devices.len(), 1);
    let d = &bundles.devices[0];
    assert_eq!(d.device_id, bob.device);
    assert_eq!(
        B64.decode(&d.identity_key).expect("b64"),
        bob.identity.identity_key().serialize().to_vec()
    );
    assert!(d.one_time_prekey.is_some());
    assert_eq!(
        bob.client
            .key_counts()
            .await
            .expect("counts")
            .one_time_prekeys,
        2
    );

    // Re-using a key id is reported as a conflict.
    let dup = bob.client.upload_keys(&prekeys(&bob.identity, 0)).await;
    assert!(
        matches!(dup, Err(Error::Api { status: 409, ref code }) if code == "duplicate_key_id"),
        "{dup:?}"
    );

    // Unknown account: not found, no detail leaked.
    assert!(matches!(
        alice.client.bundles(Uuid::new_v4()).await,
        Err(Error::Api { status: 404, .. })
    ));

    // Sealed sender is not configured on this server: a clean error, not a panic.
    assert!(alice.client.sender_certificate().await.is_err());
    db.drop_db().await;
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn n03_send_fetch_ack_and_device_mismatch() {
    let db = TestDb::new().await;
    let tmp = tempfile::tempdir().expect("tmp");
    let base = serve(&db, tmp.path()).await;
    let alice = device(&db, &base, None).await;
    let bob = device(&db, &base, None).await;

    let key = [1u8; 16];
    let out = [Outgoing {
        device_id: bob.device,
        payload: b"ciphertext-1".to_vec(),
    }];
    alice
        .client
        .send(bob.account, &key, &out)
        .await
        .expect("send");
    // Same idempotency key again (a retry after a lost response): stored once.
    alice
        .client
        .send(bob.account, &key, &out)
        .await
        .expect("resend");

    let got = bob.client.fetch().await.expect("fetch");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].payload, b"ciphertext-1");

    // Bob links a second device: Alice's old device list is now stale.
    let bob2 = device(&db, &base, Some(bob.account)).await;
    let r = alice
        .client
        .send(
            bob.account,
            &[2u8; 16],
            &[Outgoing {
                device_id: bob.device,
                payload: b"x".to_vec(),
            }],
        )
        .await;
    match r {
        Err(Error::DeviceMismatch { missing, extra }) => {
            assert_eq!(missing, vec![bob2.device]);
            assert!(extra.is_empty());
        }
        other => panic!("expected mismatch, got {other:?}"),
    }

    // Ack removes only what was acknowledged, only for this device.
    assert_eq!(
        alice.client.ack(&[got[0].id]).await.expect("ack by other"),
        0
    );
    assert_eq!(bob.client.ack(&[got[0].id]).await.expect("ack"), 1);
    assert!(bob.client.fetch().await.expect("fetch").is_empty());
    db.drop_db().await;
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn n04_encrypted_attachment_round_trip() {
    let db = TestDb::new().await;
    let tmp = tempfile::tempdir().expect("tmp");
    let base = serve(&db, tmp.path()).await;
    let alice = device(&db, &base, None).await;
    let bob = device(&db, &base, None).await;

    let (blob, secret) = velochat_attachment::encrypt(b"holiday photo bytes").expect("encrypt");
    let up = alice.client.upload_attachment(blob).await.expect("upload");
    assert!(up.ttl_secs > 0);
    let down = bob
        .client
        .download_attachment(&up.id)
        .await
        .expect("download");
    assert_eq!(
        velochat_attachment::decrypt(&down, &secret).expect("decrypt"),
        b"holiday photo bytes"
    );
    assert!(matches!(
        bob.client
            .download_attachment("AAAAAAAAAAAAAAAAAAAAAA")
            .await,
        Err(Error::Api { status: 404, .. })
    ));
    db.drop_db().await;
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn n05_username_lookup() {
    let db = TestDb::new().await;
    let tmp = tempfile::tempdir().expect("tmp");
    let base = serve(&db, tmp.path()).await;
    let alice = device(&db, &base, None).await;
    let bob = device(&db, &base, None).await;
    let name = format!("u{}", &bob.account.simple().to_string()[..12]);

    // Any case is accepted; the answer is only the account id.
    let found = alice
        .client
        .lookup_username(&name.to_ascii_uppercase())
        .await
        .expect("lookup");
    assert_eq!(found, Some(bob.account));
    assert_eq!(
        alice
            .client
            .lookup_username("nobody_here")
            .await
            .expect("miss"),
        None
    );
    // Malformed names never leave the device.
    for bad in ["abc", "1abcde", "ab cde", "../etc"] {
        assert!(matches!(
            alice.client.lookup_username(bad).await,
            Err(Error::Invalid(_))
        ));
    }
    db.drop_db().await;
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn n06_mls_key_packages_upload_count_and_claim() {
    let db = TestDb::new().await;
    let tmp = tempfile::tempdir().expect("tmp");
    let base = serve(&db, tmp.path()).await;
    let alice = device(&db, &base, None).await;
    let bob = device(&db, &base, None).await;
    let bob2 = device(&db, &base, Some(bob.account)).await;
    let kp = |tag: u8| B64.encode(vec![tag; 300]);
    let sig_key = B64.encode([7u8; 32]);
    let sig = B64.encode([9u8; 64]);

    // KeyPackages before the signature key: refused.
    let early = bob
        .client
        .upload_mls(&MlsUpload {
            key_packages: vec![kp(1)],
            ..Default::default()
        })
        .await;
    assert!(
        matches!(early, Err(Error::Api { status: 400, .. })),
        "{early:?}"
    );
    // Half an identity (key without signature): refused.
    let half = bob
        .client
        .upload_mls(&MlsUpload {
            signature_key: Some(sig_key.clone()),
            ..Default::default()
        })
        .await;
    assert!(
        matches!(half, Err(Error::Api { status: 400, .. })),
        "{half:?}"
    );

    for (d, tag) in [(&bob, 1u8), (&bob2, 10)] {
        d.client
            .upload_mls(&MlsUpload {
                signature_key: Some(sig_key.clone()),
                signature: Some(sig.clone()),
                last_resort: Some(kp(tag + 5)),
                key_packages: vec![kp(tag), kp(tag + 1)],
            })
            .await
            .expect("upload");
    }
    assert_eq!(bob.client.mls_key_package_count().await.expect("count"), 2);

    let m = alice
        .client
        .claim_key_packages(bob.account)
        .await
        .expect("claim");
    assert_eq!(m.account_id, bob.account);
    let mut devices: Vec<Uuid> = m.devices.iter().map(|d| d.device_id).collect();
    devices.sort();
    let mut want = vec![bob.device, bob2.device];
    want.sort();
    assert_eq!(devices, want, "one KeyPackage per device");
    let mine = m
        .devices
        .iter()
        .find(|d| d.device_id == bob.device)
        .expect("bob's phone");
    assert_eq!(mine.signature_key, sig_key);
    assert_eq!(mine.signature, sig);
    assert_eq!(
        B64.decode(&mine.identity_key).expect("b64"),
        bob.identity.identity_key().serialize().to_vec()
    );
    assert!(
        [kp(1), kp(2)].contains(&mine.key_package),
        "a one-time KeyPackage, not the last resort"
    );
    assert_eq!(bob.client.mls_key_package_count().await.expect("count"), 1);

    // When one-time KeyPackages run out, the last resort is handed out.
    alice
        .client
        .claim_key_packages(bob.account)
        .await
        .expect("2nd");
    let third = alice
        .client
        .claim_key_packages(bob.account)
        .await
        .expect("3rd");
    let lr = third
        .devices
        .iter()
        .find(|d| d.device_id == bob.device)
        .expect("bob");
    assert_eq!(lr.key_package, kp(6));
    assert_eq!(bob.client.mls_key_package_count().await.expect("count"), 0);

    // Unknown account: not found.
    assert!(matches!(
        alice.client.claim_key_packages(Uuid::new_v4()).await,
        Err(Error::Api { status: 404, .. })
    ));
    db.drop_db().await;
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn n07_group_create_send_commit_stale_and_mismatch() {
    use sha2::{Digest, Sha256};
    let db = TestDb::new().await;
    let tmp = tempfile::tempdir().expect("tmp");
    let base = serve(&db, tmp.path()).await;
    let alice = device(&db, &base, None).await;
    let bob = device(&db, &base, None).await;
    let hash = |t: &[u8; 32]| -> [u8; 32] { Sha256::digest(t).into() };
    let mut gid = [0u8; 16];
    getrandom(&mut gid);
    let mut t0 = [0u8; 32];
    let mut t1 = [0u8; 32];
    getrandom(&mut t0);
    getrandom(&mut t1);

    alice
        .client
        .create_group(&gid, &hash(&t0))
        .await
        .expect("create");
    let again = bob.client.create_group(&gid, &hash(&t1)).await;
    assert!(
        matches!(&again, Err(Error::Api { status: 409, code }) if code == "group_exists"),
        "{again:?}"
    );

    let to_both = |extra: &[Uuid]| {
        vec![
            GroupRecipient {
                account: alice.account,
                devices: vec![alice.device],
            },
            GroupRecipient {
                account: bob.account,
                devices: [&[bob.device][..], extra].concat(),
            },
        ]
    };

    // Plain message in epoch 0; repeating it (lost response) stores it once.
    let r = to_both(&[]);
    for _ in 0..2 {
        let e = alice
            .client
            .group_send(&gid, &t0, None, b"app-0", &[1u8; 16], &r)
            .await
            .expect("send");
        assert_eq!(e, 0);
    }
    let got = bob.client.fetch().await.expect("fetch");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].payload, b"app-0");
    assert_eq!(alice.client.fetch().await.expect("own copy").len(), 1);

    // Commit made in epoch 0 moves the group to epoch 1.
    let commit = GroupCommit {
        epoch: 0,
        next_token_hash: hash(&t1),
    };
    let e = bob
        .client
        .group_send(&gid, &t0, Some(commit), b"commit-0", &[2u8; 16], &r)
        .await
        .expect("commit");
    assert_eq!(e, 1);

    // A competing commit from epoch 0 with the new token is stale.
    let stale = alice
        .client
        .group_send(&gid, &t1, Some(commit), b"commit-x", &[3u8; 16], &r)
        .await;
    assert!(
        matches!(stale, Err(Error::StaleEpoch { epoch: 1 })),
        "{stale:?}"
    );
    // The previous epoch's token is told "stale" (so a member who missed
    // the commit syncs); a token the group never had is refused.
    let late = alice
        .client
        .group_send(&gid, &t0, None, b"late", &[4u8; 16], &r)
        .await;
    assert!(
        matches!(late, Err(Error::StaleEpoch { epoch: 1 })),
        "{late:?}"
    );
    let forged = alice
        .client
        .group_send(&gid, &[9u8; 32], None, b"forged", &[4u8; 16], &r)
        .await;
    assert!(
        matches!(forged, Err(Error::Api { status: 401, .. })),
        "{forged:?}"
    );

    // Bob links a second device: a send naming only the first is refused
    // and delivers nothing, then succeeds with the corrected list.
    let bob2 = device(&db, &base, Some(bob.account)).await;
    let before = bob.client.fetch().await.expect("fetch").len();
    let mm = alice
        .client
        .group_send(&gid, &t1, None, b"app-1", &[5u8; 16], &r)
        .await;
    match mm {
        Err(Error::GroupMismatch { accounts }) => {
            assert_eq!(accounts.len(), 1);
            assert_eq!(accounts[0].account, bob.account);
            assert_eq!(accounts[0].missing_devices, vec![bob2.device]);
            assert!(accounts[0].extra_devices.is_empty());
            assert!(!accounts[0].gone);
        }
        other => panic!("expected group mismatch, got {other:?}"),
    }
    assert_eq!(bob.client.fetch().await.expect("fetch").len(), before);
    let e = alice
        .client
        .group_send(
            &gid,
            &t1,
            None,
            b"app-1",
            &[6u8; 16],
            &to_both(&[bob2.device]),
        )
        .await
        .expect("send fixed");
    assert_eq!(e, 1);
    let got2 = bob2.client.fetch().await.expect("fetch bob2");
    assert_eq!(got2.len(), 1);
    assert_eq!(got2[0].payload, b"app-1");

    // Checked before sending.
    for bad in [
        alice
            .client
            .group_send(&gid[..8], &t1, None, b"x", &[7u8; 16], &r)
            .await,
        alice
            .client
            .group_send(&gid, &t1, None, b"x", &[7u8; 8], &r)
            .await,
        alice
            .client
            .group_send(&gid, &t1, None, b"", &[7u8; 16], &r)
            .await,
        alice
            .client
            .group_send(&gid, &t1, None, b"x", &[7u8; 16], &[])
            .await,
    ] {
        assert!(matches!(bad, Err(Error::Invalid(_))), "{bad:?}");
    }
    db.drop_db().await;
}
