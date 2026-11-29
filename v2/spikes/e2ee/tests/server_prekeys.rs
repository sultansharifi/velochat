//! End to end through the real v2 server: Bob uploads real libsignal
//! prekeys with `PUT /v1/keys`, Alice fetches his bundle with
//! `GET /v1/keys/bundles/{account}`, starts a PQXDH session and Bob reads
//! her message. The server runs in-process against a throwaway PostgreSQL
//! database, with sessions as `auth_svc` and the prekey directory as
//! `keys_svc`.
//!
//! Needs a disposable PostgreSQL 16:
//!   VELOCHAT_TEST_DATABASE_URL=postgresql://postgres@host:port/postgres \
//!     cargo test -- --ignored

use std::net::SocketAddr;
use std::time::SystemTime;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use http_body_util::BodyExt;
use libsignal_protocol::*;
use rand::rngs::OsRng;
use rand::{Rng, TryRngCore as _};
use serde_json::{json, Value};
use sqlx::{Connection, PgConnection};
use tower::ServiceExt;
use uuid::Uuid;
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
        let name = format!("velochat_spike_{}", Uuid::new_v4().simple());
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
            .collect();
        files.retain(|p| p.extension().is_some_and(|x| x == "sql"));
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

struct User {
    account: Uuid,
    token: String,
    addr: ProtocolAddress,
    store: InMemSignalProtocolStore,
}

async fn user(db: &TestDb, name: &str) -> User {
    let mut r = OsRng.unwrap_err();
    let identity = IdentityKeyPair::generate(&mut r);
    let reg_id: u32 = r.random_range(1..16380);
    let (account, device) = (Uuid::new_v4(), Uuid::new_v4());
    let mut c = PgConnection::connect(&db.url).await.expect("connect");
    sqlx::query("insert into identity.accounts (id, username) values ($1, $2)")
        .bind(account)
        .bind(format!("{name}_user"))
        .execute(&mut c)
        .await
        .expect("account");
    sqlx::query("insert into devices.devices (id, account_id, identity_key, registration_id) values ($1, $2, $3, $4)")
        .bind(device)
        .bind(account)
        .bind(identity.identity_key().serialize().to_vec())
        .bind(reg_id as i32)
        .execute(&mut c)
        .await
        .expect("device");
    let sessions = SessionStore::connect_lazy(&db.url, Some("auth_svc".into())).expect("pool");
    let pair = sessions.start(account, device).await.expect("session");
    User {
        account,
        token: pair.access.value,
        addr: ProtocolAddress::new(account.to_string(), DeviceId::new(1).expect("id")),
        store: InMemSignalProtocolStore::new(identity, reg_id).expect("store"),
    }
}

fn app(db: &TestDb) -> axum::Router {
    let cfg = Config {
        database_url: Some(Secret::new(db.url.clone())),
        db_role: Some("auth_svc".into()),
        keys_db_role: Some("keys_svc".into()),
        ..Config::default()
    };
    router(AppState::new(cfg).expect("state"))
}

async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    let body = match body {
        Some(v) => {
            b = b.header("content-type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let mut req = b.body(body).expect("req");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([10, 1, 1, 1], 5000))));
    let res = app.clone().oneshot(req).await.expect("call");
    let status = res.status();
    let bytes = res.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn id31(r: &mut impl Rng) -> u32 {
    r.random_range(1..i32::MAX as u32)
}

/// Bob makes real prekeys, keeps the private halves, returns the upload body.
async fn make_prekeys(bob: &mut User, n_ec: usize, n_kem: usize) -> Value {
    let mut r = OsRng.unwrap_err();
    let ik = bob.store.get_identity_key_pair().await.expect("ik");
    let sign =
        |bytes: &[u8], r: &mut _| ik.private_key().calculate_signature(bytes, r).expect("sig");
    let spk = KeyPair::generate(&mut r);
    let spk_id = id31(&mut r);
    let spk_sig = sign(&spk.public_key.serialize(), &mut r);
    bob.store
        .save_signed_pre_key(
            spk_id.into(),
            &SignedPreKeyRecord::new(
                spk_id.into(),
                Timestamp::from_epoch_millis(1),
                &spk,
                &spk_sig,
            ),
        )
        .await
        .expect("save");
    let kyber = |r: &mut _| {
        let k = kem::KeyPair::generate(kem::KeyType::Kyber1024, r);
        let id = id31(r);
        let sig = sign(&k.public_key.serialize(), r);
        (id, k, sig)
    };
    let (lr_id, lr, lr_sig) = kyber(&mut r);
    bob.store
        .save_kyber_pre_key(
            lr_id.into(),
            &KyberPreKeyRecord::new(lr_id.into(), Timestamp::from_epoch_millis(1), &lr, &lr_sig),
        )
        .await
        .expect("save");
    let mut ec = Vec::new();
    for _ in 0..n_ec {
        let k = KeyPair::generate(&mut r);
        let id = id31(&mut r);
        bob.store
            .save_pre_key(id.into(), &PreKeyRecord::new(id.into(), &k))
            .await
            .expect("save");
        ec.push(json!({"key_id": id, "public_key": B64.encode(k.public_key.serialize())}));
    }
    let mut kems = Vec::new();
    for _ in 0..n_kem {
        let (id, k, sig) = kyber(&mut r);
        bob.store
            .save_kyber_pre_key(
                id.into(),
                &KyberPreKeyRecord::new(id.into(), Timestamp::from_epoch_millis(1), &k, &sig),
            )
            .await
            .expect("save");
        kems.push(json!({"key_id": id, "public_key": B64.encode(k.public_key.serialize()), "signature": B64.encode(&sig)}));
    }
    json!({
        "signed_prekey": {"key_id": spk_id, "public_key": B64.encode(spk.public_key.serialize()), "signature": B64.encode(&spk_sig)},
        "kyber_last_resort": {"key_id": lr_id, "public_key": B64.encode(lr.public_key.serialize()), "signature": B64.encode(&lr_sig)},
        "one_time_prekeys": ec,
        "kyber_one_time_prekeys": kems,
    })
}

fn d(v: &Value) -> Vec<u8> {
    B64.decode(v.as_str().expect("str")).expect("b64")
}

/// Turn the server's JSON into a libsignal bundle (what the app will do).
fn bundle_from(dev: &Value) -> PreKeyBundle {
    let otp = dev
        .get("one_time_prekey")
        .filter(|v| !v.is_null())
        .map(|o| {
            (
                PreKeyId::from(o["key_id"].as_u64().expect("id") as u32),
                PublicKey::deserialize(&d(&o["public_key"])).expect("pk"),
            )
        });
    let spk = &dev["signed_prekey"];
    let kem = &dev["kyber_prekey"];
    PreKeyBundle::new(
        dev["registration_id"].as_u64().expect("reg") as u32,
        DeviceId::new(1).expect("id"),
        otp,
        SignedPreKeyId::from(spk["key_id"].as_u64().expect("id") as u32),
        PublicKey::deserialize(&d(&spk["public_key"])).expect("spk"),
        d(&spk["signature"]),
        KyberPreKeyId::from(kem["key_id"].as_u64().expect("id") as u32),
        kem::PublicKey::deserialize(&d(&kem["public_key"])).expect("kem"),
        d(&kem["signature"]),
        IdentityKey::decode(&d(&dev["identity_key"])).expect("ik"),
    )
    .expect("bundle")
}

async fn send(alice: &mut User, to: &ProtocolAddress, text: &str) -> CiphertextMessage {
    let mut r = OsRng.unwrap_err();
    message_encrypt(
        text.as_bytes(),
        to,
        &alice.addr,
        &mut alice.store.session_store,
        &mut alice.store.identity_store,
        SystemTime::now(),
        &mut r,
    )
    .await
    .expect("encrypt")
}

async fn receive(
    bob: &mut User,
    from: &ProtocolAddress,
    wire: &[u8],
) -> Result<String, SignalProtocolError> {
    let mut r = OsRng.unwrap_err();
    let msg = CiphertextMessage::PreKeySignalMessage(PreKeySignalMessage::try_from(wire)?);
    let pt = message_decrypt(
        &msg,
        from,
        &bob.addr,
        &mut bob.store.session_store,
        &mut bob.store.identity_store,
        &mut bob.store.pre_key_store,
        &bob.store.signed_pre_key_store,
        &mut bob.store.kyber_pre_key_store,
        &mut r,
    )
    .await?;
    Ok(String::from_utf8(pt).expect("utf8"))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn s01_session_from_server_bundle_end_to_end() {
    let db = TestDb::new().await;
    let app = app(&db);
    let mut alice = user(&db, "alice").await;
    let mut bob = user(&db, "bob").await;

    let upload = make_prekeys(&mut bob, 3, 2).await;
    let (st, _) = call(&app, "PUT", "/v1/keys", Some(&bob.token), Some(upload)).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, counts) = call(&app, "GET", "/v1/keys/count", Some(&bob.token), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        counts,
        json!({"one_time_prekeys": 3, "kyber_one_time_prekeys": 2})
    );

    // Alice fetches Bob's bundle and opens a PQXDH session from it.
    let (st, b) = call(
        &app,
        "GET",
        &format!("/v1/keys/bundles/{}", bob.account),
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let devs = b["devices"].as_array().expect("devices");
    assert_eq!(devs.len(), 1);
    assert!(!devs[0]["one_time_prekey"].is_null());
    let bundle = bundle_from(&devs[0]);
    let mut r = OsRng.unwrap_err();
    initiate_session(
        &bob.addr,
        &alice.addr,
        &mut alice.store.session_store,
        &mut alice.store.identity_store,
        &bundle,
        SystemTime::now(),
        &mut r,
    )
    .await
    .expect("session from server bundle");
    let msg = send(
        &mut alice,
        &bob.addr,
        "first message via the v2 key directory",
    )
    .await;
    assert_eq!(
        receive(&mut bob, &alice.addr, msg.serialize())
            .await
            .expect("decrypt"),
        "first message via the v2 key directory"
    );

    // The fetch consumed one EC and one Kyber one-time key.
    let (_, counts) = call(&app, "GET", "/v1/keys/count", Some(&bob.token), None).await;
    assert_eq!(
        counts,
        json!({"one_time_prekeys": 2, "kyber_one_time_prekeys": 1})
    );

    // A server that swaps in its own signed prekey is caught by the client.
    let (_, b2) = call(
        &app,
        "GET",
        &format!("/v1/keys/bundles/{}", bob.account),
        Some(&alice.token),
        None,
    )
    .await;
    let mut forged = b2["devices"][0].clone();
    let fake = KeyPair::generate(&mut r);
    forged["signed_prekey"]["public_key"] = json!(B64.encode(fake.public_key.serialize()));
    let mut carol = user(&db, "carol").await;
    let res = initiate_session(
        &bob.addr,
        &carol.addr,
        &mut carol.store.session_store,
        &mut carol.store.identity_store,
        &bundle_from(&forged),
        SystemTime::now(),
        &mut r,
    )
    .await;
    assert!(
        matches!(res, Err(SignalProtocolError::SignatureValidationFailed)),
        "{res:?}"
    );
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn s02_directory_rules() {
    let db = TestDb::new().await;
    let app = app(&db);
    let alice = user(&db, "alice").await;
    let mut bob = user(&db, "bob").await;
    let upload = make_prekeys(&mut bob, 1, 0).await;

    let (st, _) = call(&app, "PUT", "/v1/keys", None, Some(upload.clone())).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "upload needs a token");
    let (st, _) = call(
        &app,
        "GET",
        &format!("/v1/keys/bundles/{}", bob.account),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "fetch needs a token");

    let (st, _) = call(
        &app,
        "PUT",
        "/v1/keys",
        Some(&bob.token),
        Some(upload.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, e) = call(
        &app,
        "PUT",
        "/v1/keys",
        Some(&bob.token),
        Some(json!({"one_time_prekeys": upload["one_time_prekeys"]})),
    )
    .await;
    assert_eq!(
        (st, e["error"].as_str()),
        (StatusCode::CONFLICT, Some("duplicate_key_id"))
    );

    let too_many: Vec<Value> = (1..=101)
        .map(|i| json!({"key_id": i, "public_key": B64.encode([5u8; 33])}))
        .collect();
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/keys",
        Some(&bob.token),
        Some(json!({"one_time_prekeys": too_many})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(&app, "PUT", "/v1/keys", Some(&bob.token), Some(json!({"one_time_prekeys": [{"key_id": 3_000_000_000u32, "public_key": B64.encode([5u8; 33])}]}))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "key ids must fit the database");
    let (st, _) = call(&app, "PUT", "/v1/keys", Some(&bob.token), Some(json!({"signed_prekey": {"key_id": 9, "public_key": B64.encode([1u8; 33]), "signature": B64.encode([2u8; 10])}}))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "bad signature length");

    let (st, _) = call(
        &app,
        "GET",
        &format!("/v1/keys/bundles/{}", Uuid::new_v4()),
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, b) = call(
        &app,
        "GET",
        &format!("/v1/keys/bundles/{}", bob.account),
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Bundles carry public keys only.
    let text = b.to_string();
    assert!(!text.contains("private"), "{text}");
    db.drop_db().await;
}
