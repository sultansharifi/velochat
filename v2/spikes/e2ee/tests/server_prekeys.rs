//! End to end through the real v2 server: Bob uploads real libsignal
//! prekeys with `PUT /v1/keys`, Alice fetches his bundle with
//! `GET /v1/keys/bundles/{account}`, starts a PQXDH session and Bob reads
//! her message. The server runs in-process against a throwaway PostgreSQL
//! database, with sessions as `auth_svc` and the prekey directory as
//! `keys_svc`, and delivery as `delivery_svc`.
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
use velochat_server::config::{Config, Secret, SenderCertConfig};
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
    device: Uuid,
    token: String,
    addr: ProtocolAddress,
    store: InMemSignalProtocolStore,
}

async fn user(db: &TestDb, name: &str) -> User {
    let account = Uuid::new_v4();
    let mut c = PgConnection::connect(&db.url).await.expect("connect");
    sqlx::query("insert into identity.accounts (id, username) values ($1, $2)")
        .bind(account)
        .bind(format!("{name}_user"))
        .execute(&mut c)
        .await
        .expect("account");
    device(db, account, 1).await
}

/// Another device of `account`, with its own identity key and sessions.
/// `n` is the libsignal device number (1..=127) the app would map the
/// server's device id to.
async fn device(db: &TestDb, account: Uuid, n: u8) -> User {
    let mut r = OsRng.unwrap_err();
    let identity = IdentityKeyPair::generate(&mut r);
    let reg_id: u32 = r.random_range(1..16380);
    let device = Uuid::new_v4();
    let mut c = PgConnection::connect(&db.url).await.expect("connect");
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
        device,
        token: pair.access.value,
        addr: ProtocolAddress::new(account.to_string(), DeviceId::new(n).expect("id")),
        store: InMemSignalProtocolStore::new(identity, reg_id).expect("store"),
    }
}

fn app(db: &TestDb) -> axum::Router {
    app_with(db, None)
}

/// Trust root (kept by the test, as the apps would pin its public half)
/// and the server's sealed-sender configuration signed by it.
fn sealed_sender_material() -> (KeyPair, SenderCertConfig) {
    let mut r = OsRng.unwrap_err();
    let root = KeyPair::generate(&mut r);
    let server = KeyPair::generate(&mut r);
    let cert =
        ServerCertificate::new(7, server.public_key, &root.private_key, &mut r).expect("cert");
    let cfg = SenderCertConfig {
        server_certificate: cert.serialized().expect("ser").to_vec(),
        signing_key: Secret::new(B64.encode(server.private_key.serialize())),
    };
    (root, cfg)
}

fn app_with(db: &TestDb, sender_cert: Option<SenderCertConfig>) -> axum::Router {
    let cfg = Config {
        sender_cert,
        database_url: Some(Secret::new(db.url.clone())),
        db_role: Some("auth_svc".into()),
        keys_db_role: Some("keys_svc".into()),
        delivery_db_role: Some("delivery_svc".into()),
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
    call_h(app, method, uri, token, &[], body).await
}

async fn call_h(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    extra: &[(&str, String)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in extra {
        b = b.header(*k, v);
    }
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
fn bundle_from(dev: &Value, n: u8) -> PreKeyBundle {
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
        DeviceId::new(n).expect("id"),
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
    let bundle = bundle_from(&devs[0], 1);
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
        &bundle_from(&forged, 1),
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

/// Bob has a phone and a laptop. Alice must encrypt to both through the
/// delivery API; each device reads only its own envelope, and the server
/// stores ciphertext without a sender.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn s03_multi_device_delivery_end_to_end() {
    let db = TestDb::new().await;
    let app = app(&db);
    let mut alice = user(&db, "alice").await;
    let mut phone = user(&db, "bob").await;
    let mut laptop = device(&db, phone.account, 2).await;
    for d in [&mut phone, &mut laptop] {
        let up = make_prekeys(d, 1, 1).await;
        let (st, _) = call(&app, "PUT", "/v1/keys", Some(&d.token.clone()), Some(up)).await;
        assert_eq!(st, StatusCode::NO_CONTENT);
    }
    let idem = B64.encode([7u8; 16]);

    // Sending to the phone only: refused, laptop reported missing.
    let (st, e) = call(
        &app,
        "POST",
        "/v1/messages",
        Some(&alice.token),
        Some(json!({
        "recipient": phone.account, "idempotency_key": idem,
        "messages": [{"device_id": phone.device, "payload": B64.encode([1u8; 8])}]})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(e["error"], "device_mismatch");
    assert_eq!(e["missing_devices"], json!([laptop.device]));

    // Alice fetches both bundles and encrypts once per device.
    let (_, b) = call(
        &app,
        "GET",
        &format!("/v1/keys/bundles/{}", phone.account),
        Some(&alice.token),
        None,
    )
    .await;
    let text = "meet at 9931, both devices";
    let mut out = Vec::new();
    let mut r = OsRng.unwrap_err();
    for dev in b["devices"].as_array().expect("devices") {
        let id: Uuid = dev["device_id"]
            .as_str()
            .expect("id")
            .parse()
            .expect("uuid");
        let target = if id == phone.device {
            &phone.addr
        } else {
            &laptop.addr
        };
        let n: u8 = if id == phone.device { 1 } else { 2 };
        initiate_session(
            target,
            &alice.addr,
            &mut alice.store.session_store,
            &mut alice.store.identity_store,
            &bundle_from(dev, n),
            SystemTime::now(),
            &mut r,
        )
        .await
        .expect("session");
        let target = target.clone();
        let c = send(&mut alice, &target, text).await;
        out.push(json!({"device_id": id, "payload": B64.encode(c.serialize())}));
    }
    assert_eq!(out.len(), 2);
    let body = json!({"recipient": phone.account, "idempotency_key": idem, "messages": out});
    let (st, _) = call(
        &app,
        "POST",
        "/v1/messages",
        Some(&alice.token),
        Some(body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(&app, "POST", "/v1/messages", Some(&alice.token), Some(body)).await;
    assert_eq!(st, StatusCode::NO_CONTENT, "retry is idempotent");

    // What the server holds: two opaque envelopes, no plaintext, no sender.
    let mut c = PgConnection::connect(&db.url).await.expect("connect");
    let rows: Vec<(Uuid, Vec<u8>)> =
        sqlx::query_as("select recipient_dev, payload from delivery.envelopes")
            .fetch_all(&mut c)
            .await
            .expect("rows");
    assert_eq!(
        rows.len(),
        2,
        "one envelope per device, retry not duplicated"
    );
    let alice_id = alice.account.to_string();
    for (_, p) in &rows {
        assert!(!p.windows(4).any(|w| w == b"9931"), "plaintext on server");
        assert!(
            !p.windows(alice_id.len()).any(|w| w == alice_id.as_bytes()),
            "sender id on server"
        );
    }
    let cols: Vec<String> = sqlx::query_scalar(
        "select column_name::text from information_schema.columns \
         where table_schema = 'delivery' and table_name = 'envelopes' order by 1",
    )
    .fetch_all(&mut c)
    .await
    .expect("cols");
    assert_eq!(
        cols,
        [
            "created_at",
            "expires_at",
            "id",
            "idempotency",
            "payload",
            "recipient_dev"
        ]
    );

    // Each device fetches, decrypts and acknowledges only its own envelope.
    let mut phone_wire = Vec::new();
    for d in [&mut phone, &mut laptop] {
        let (st, m) = call(&app, "GET", "/v1/messages", Some(&d.token.clone()), None).await;
        assert_eq!(st, StatusCode::OK);
        let msgs = m["messages"].as_array().expect("messages").clone();
        assert_eq!(msgs.len(), 1);
        let wire = B64
            .decode(msgs[0]["payload"].as_str().expect("str"))
            .expect("b64");
        assert_eq!(receive(d, &alice.addr, &wire).await.expect("decrypt"), text);
        if phone_wire.is_empty() {
            phone_wire = wire;
        }
        let (st, a) = call(
            &app,
            "POST",
            "/v1/messages/ack",
            Some(&d.token.clone()),
            Some(json!({"ids": [msgs[0]["id"]]})),
        )
        .await;
        assert_eq!((st, a["acknowledged"].as_i64()), (StatusCode::OK, Some(1)));
        let (_, m) = call(&app, "GET", "/v1/messages", Some(&d.token.clone()), None).await;
        assert_eq!(m["messages"], json!([]));
    }
    // The phone's envelope is useless to the laptop.
    assert!(receive(&mut laptop, &alice.addr, &phone_wire)
        .await
        .is_err());

    // After the laptop is unlinked, a send that still includes it is refused.
    sqlx::query("update devices.devices set revoked_at = now() where id = $1")
        .bind(laptop.device)
        .execute(&mut c)
        .await
        .expect("revoke");
    let (st, e) = call(
        &app,
        "POST",
        "/v1/messages",
        Some(&alice.token),
        Some(json!({
        "recipient": phone.account, "idempotency_key": B64.encode([8u8; 16]),
        "messages": [{"device_id": phone.device, "payload": B64.encode([1u8; 8])},
                     {"device_id": laptop.device, "payload": B64.encode([1u8; 8])}]})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(e["extra_devices"], json!([laptop.device]));
    let (st, _) = call(&app, "GET", "/v1/messages", Some(&laptop.token), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "revoked device cannot fetch");
    db.drop_db().await;
}

/// Request validation and authentication on the delivery API.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn s04_delivery_rules() {
    let db = TestDb::new().await;
    let app = app(&db);
    let alice = user(&db, "alice").await;
    let bob = user(&db, "bob").await;
    let ok = |idem: &[u8]| {
        json!({"recipient": bob.account, "idempotency_key": B64.encode(idem),
        "messages": [{"device_id": bob.device, "payload": B64.encode([1u8; 8])}]})
    };

    let (st, _) = call(&app, "POST", "/v1/messages", None, Some(ok(&[1; 16]))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = call(&app, "GET", "/v1/messages", None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = call(
        &app,
        "POST",
        "/v1/messages/ack",
        None,
        Some(json!({"ids": [Uuid::new_v4()]})),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _) = call(
        &app,
        "POST",
        "/v1/messages",
        Some(&alice.token),
        Some(ok(&[1; 8])),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "short idempotency key");
    let mut empty = ok(&[2; 16]);
    empty["messages"][0]["payload"] = json!("");
    let (st, _) = call(
        &app,
        "POST",
        "/v1/messages",
        Some(&alice.token),
        Some(empty),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "empty payload");
    let mut unknown = ok(&[3; 16]);
    unknown["recipient"] = json!(Uuid::new_v4());
    let (st, _) = call(
        &app,
        "POST",
        "/v1/messages",
        Some(&alice.token),
        Some(unknown),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let mut extra_field = ok(&[4; 16]);
    extra_field["sender"] = json!(alice.account);
    let (st, _) = call(
        &app,
        "POST",
        "/v1/messages",
        Some(&alice.token),
        Some(extra_field),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "unknown fields are refused");
    let many: Vec<Value> = (0..17)
        .map(|_| json!({"device_id": Uuid::new_v4(), "payload": "AQ"}))
        .collect();
    let (st, _) = call(
        &app,
        "POST",
        "/v1/messages",
        Some(&alice.token),
        Some(json!({
        "recipient": bob.account, "idempotency_key": B64.encode([5u8; 16]), "messages": many})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "too many devices");

    let (st, _) = call(
        &app,
        "POST",
        "/v1/messages",
        Some(&alice.token),
        Some(ok(&[6; 16])),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    // Alice cannot read or delete Bob's envelope.
    let (_, m) = call(&app, "GET", "/v1/messages", Some(&alice.token), None).await;
    assert_eq!(m["messages"], json!([]));
    let (_, bm) = call(&app, "GET", "/v1/messages", Some(&bob.token), None).await;
    let id = bm["messages"][0]["id"].clone();
    let (_, a) = call(
        &app,
        "POST",
        "/v1/messages/ack",
        Some(&alice.token),
        Some(json!({"ids": [id]})),
    )
    .await;
    assert_eq!(a["acknowledged"], 0);
    let (_, bm2) = call(&app, "GET", "/v1/messages", Some(&bob.token), None).await;
    assert_eq!(bm2["messages"].as_array().map(Vec::len), Some(1));
    db.drop_db().await;
}

/// Sealed sender through the real server: Alice gets a sender certificate
/// from `GET /v1/certificate/sender`, seals a message to both of Bob's
/// devices, and each device learns it came from Alice (account and device
/// number) only after decrypting. The stored envelope carries neither
/// Alice's account id nor her identity key, which an unsealed libsignal
/// first message does carry in clear.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn s05_sealed_sender_end_to_end() {
    let db = TestDb::new().await;
    let (root, ss) = sealed_sender_material();
    let app = app_with(&db, Some(ss));
    let mut alice = user(&db, "alice").await;
    let mut phone = user(&db, "bob").await;
    let mut laptop = device(&db, phone.account, 2).await;
    let mut eve = user(&db, "eve").await;
    for d in [&mut phone, &mut laptop] {
        let up = make_prekeys(d, 2, 2).await;
        let (st, _) = call(&app, "PUT", "/v1/keys", Some(&d.token.clone()), Some(up)).await;
        assert_eq!(st, StatusCode::NO_CONTENT);
    }
    let now = SystemTime::now();
    let now_ts = Timestamp::from_epoch_millis(
        now.duration_since(SystemTime::UNIX_EPOCH)
            .expect("time")
            .as_millis() as u64,
    );

    // The certificate names Alice's account and device number and is signed
    // through the trust root.
    let (st, _) = call(&app, "GET", "/v1/certificate/sender", None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, c) = call(
        &app,
        "GET",
        "/v1/certificate/sender",
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cert = SenderCertificate::deserialize(&d(&c["certificate"])).expect("cert");
    assert!(cert.validate(&root.public_key, now_ts).expect("validate"));
    assert_eq!(cert.sender_uuid().expect("uuid"), alice.account.to_string());
    assert_eq!(
        cert.sender_device_id().expect("dev"),
        DeviceId::new(1).expect("id")
    );
    assert_eq!(
        cert.key().expect("key").serialize(),
        alice
            .store
            .get_identity_key_pair()
            .await
            .expect("ik")
            .public_key()
            .serialize()
    );
    let expires = c["expires_at"].as_u64().expect("exp");
    assert!(!cert
        .validate(&root.public_key, Timestamp::from_epoch_millis(expires + 1))
        .expect("validate"));

    // Bundles carry the libsignal device numbers the server assigned.
    let (_, b) = call(
        &app,
        "GET",
        &format!("/v1/keys/bundles/{}", phone.account),
        Some(&alice.token),
        None,
    )
    .await;
    let text = "sealed: vault 9931";
    let mut out = Vec::new();
    let mut r = OsRng.unwrap_err();
    for dev in b["devices"].as_array().expect("devices") {
        let n = dev["device_number"].as_u64().expect("n") as u8;
        let id: Uuid = dev["device_id"]
            .as_str()
            .expect("id")
            .parse()
            .expect("uuid");
        assert_eq!(n, if id == phone.device { 1 } else { 2 });
        let to = ProtocolAddress::new(phone.account.to_string(), DeviceId::new(n).expect("id"));
        initiate_session(
            &to,
            &alice.addr,
            &mut alice.store.session_store,
            &mut alice.store.identity_store,
            &bundle_from(dev, n),
            now,
            &mut r,
        )
        .await
        .expect("session");
        let sealed = sealed_sender_encrypt(
            &to,
            &cert,
            text.as_bytes(),
            &mut alice.store.session_store,
            &mut alice.store.identity_store,
            now,
            &mut r,
        )
        .await
        .expect("seal");
        out.push(json!({"device_id": id, "payload": B64.encode(&sealed)}));
    }
    let (st, _) = call(
        &app,
        "POST",
        "/v1/messages",
        Some(&alice.token),
        Some(json!({
        "recipient": phone.account, "idempotency_key": B64.encode([9u8; 16]), "messages": out})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // The server holds no sender: not the account id, not the identity key.
    let alice_ik = alice
        .store
        .get_identity_key_pair()
        .await
        .expect("ik")
        .public_key()
        .serialize();
    let mut c2 = PgConnection::connect(&db.url).await.expect("connect");
    let stored: Vec<Vec<u8>> = sqlx::query_scalar("select payload from delivery.envelopes")
        .fetch_all(&mut c2)
        .await
        .expect("rows");
    assert_eq!(stored.len(), 2);
    let has = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    for p in &stored {
        assert!(!has(p, b"9931"), "plaintext on server");
        assert!(
            !has(p, alice.account.to_string().as_bytes()),
            "sender account on server"
        );
        assert!(!has(p, &alice_ik), "sender identity key on server");
    }
    // For contrast: an unsealed first message exposes the sender's identity key.
    let mut carol = user(&db, "carol").await;
    let to = ProtocolAddress::new(phone.account.to_string(), DeviceId::new(1).expect("id"));
    let (_, b3) = call(
        &app,
        "GET",
        &format!("/v1/keys/bundles/{}", phone.account),
        Some(&carol.token),
        None,
    )
    .await;
    initiate_session(
        &to,
        &carol.addr,
        &mut carol.store.session_store,
        &mut carol.store.identity_store,
        &bundle_from(&b3["devices"][0], 1),
        now,
        &mut r,
    )
    .await
    .expect("session");
    let plain = send(&mut carol, &to, "hi").await;
    let carol_ik = carol
        .store
        .get_identity_key_pair()
        .await
        .expect("ik")
        .public_key()
        .serialize();
    assert!(
        has(plain.serialize(), &carol_ik),
        "unsealed message should expose the sender key"
    );

    // Eve signs her own certificate claiming to be Alice: refused.
    let (fake_root, _) = sealed_sender_material();
    let eve_server = KeyPair::generate(&mut r);
    let eve_scert =
        ServerCertificate::new(7, eve_server.public_key, &fake_root.private_key, &mut r)
            .expect("cert");
    let eve_ik = eve.store.get_identity_key_pair().await.expect("ik");
    let forged = SenderCertificate::new(
        alice.account.to_string(),
        None,
        *eve_ik.public_key(),
        DeviceId::new(1).expect("id"),
        Timestamp::from_epoch_millis(expires),
        eve_scert,
        &eve_server.private_key,
        &mut r,
    )
    .expect("forged");
    let (_, b4) = call(
        &app,
        "GET",
        &format!("/v1/keys/bundles/{}", phone.account),
        Some(&eve.token),
        None,
    )
    .await;
    initiate_session(
        &to,
        &eve.addr,
        &mut eve.store.session_store,
        &mut eve.store.identity_store,
        &bundle_from(&b4["devices"][0], 1),
        now,
        &mut r,
    )
    .await
    .expect("session");
    let eve_msg = sealed_sender_encrypt(
        &to,
        &forged,
        b"from alice, honest",
        &mut eve.store.session_store,
        &mut eve.store.identity_store,
        now,
        &mut r,
    )
    .await
    .expect("seal");

    // Each of Bob's devices opens its envelope and learns the sender.
    for (dv, n) in [(&mut phone, 1u8), (&mut laptop, 2u8)] {
        let (_, m) = call(&app, "GET", "/v1/messages", Some(&dv.token.clone()), None).await;
        let wire = B64
            .decode(m["messages"][0]["payload"].as_str().expect("p"))
            .expect("b64");
        let local = dv.account.to_string();
        let did = DeviceId::new(n).expect("id");
        // Wrong trust root or an expired certificate: refused.
        for (rt, ts) in [
            (&fake_root.public_key, now_ts),
            (&root.public_key, Timestamp::from_epoch_millis(expires + 1)),
        ] {
            let res = sealed_sender_decrypt(
                &wire,
                rt,
                ts,
                None,
                local.clone(),
                did,
                &mut dv.store.identity_store,
                &mut dv.store.session_store,
                &mut dv.store.pre_key_store,
                &dv.store.signed_pre_key_store,
                &mut dv.store.kyber_pre_key_store,
            )
            .await;
            assert!(res.is_err(), "certificate check bypassed");
        }
        let res = sealed_sender_decrypt(
            &wire,
            &root.public_key,
            now_ts,
            None,
            local.clone(),
            did,
            &mut dv.store.identity_store,
            &mut dv.store.session_store,
            &mut dv.store.pre_key_store,
            &dv.store.signed_pre_key_store,
            &mut dv.store.kyber_pre_key_store,
        )
        .await
        .expect("open");
        assert_eq!(res.sender_uuid, alice.account.to_string());
        assert_eq!(res.device_id, DeviceId::new(1).expect("id"));
        assert_eq!(res.message, text.as_bytes());
        if n == 1 {
            let res = sealed_sender_decrypt(
                &eve_msg,
                &root.public_key,
                now_ts,
                None,
                local,
                did,
                &mut dv.store.identity_store,
                &mut dv.store.session_store,
                &mut dv.store.pre_key_store,
                &dv.store.signed_pre_key_store,
                &mut dv.store.kyber_pre_key_store,
            )
            .await;
            assert!(res.is_err(), "forged sender certificate accepted");
        }
    }

    // A server without sealed-sender keys does not issue certificates.
    let plain_app = app_with(&db, None);
    let (st, _) = call(
        &plain_app,
        "GET",
        "/v1/certificate/sender",
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    db.drop_db().await;
}

/// Unidentified delivery: Bob publishes an access key hash; Alice, who
/// learnt the key from Bob (in the apps, from his profile key inside an
/// encrypted message), sends a sealed message with no account credentials.
/// The request carries nothing that names Alice. Without the key nobody can
/// write to Bob this way, and a wrong key looks the same as an unknown
/// account.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn s06_unidentified_delivery_end_to_end() {
    let db = TestDb::new().await;
    let (root, ss) = sealed_sender_material();
    let app = app_with(&db, Some(ss));
    let mut alice = user(&db, "alice").await;
    let mut phone = user(&db, "bob").await;
    let mut laptop = device(&db, phone.account, 2).await;
    let eve = user(&db, "eve").await;
    for d in [&mut phone, &mut laptop] {
        let up = make_prekeys(d, 1, 1).await;
        let (st, _) = call(&app, "PUT", "/v1/keys", Some(&d.token.clone()), Some(up)).await;
        assert_eq!(st, StatusCode::NO_CONTENT);
    }
    let access_key: [u8; 16] = OsRng.unwrap_err().random();
    let ak = B64.encode(access_key);

    // Setting the key needs Bob's own session and exactly 16 bytes.
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/messages/access-key",
        None,
        Some(json!({"key": ak})),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/messages/access-key",
        Some(&phone.token),
        Some(json!({"key": B64.encode([1u8; 8])})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/messages/access-key",
        Some(&phone.token),
        Some(json!({"key": ak})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let mut c = PgConnection::connect(&db.url).await.expect("connect");
    let stored: Vec<u8> =
        sqlx::query_scalar("select key_hash from delivery.access_keys where account_id = $1")
            .bind(phone.account)
            .fetch_one(&mut c)
            .await
            .expect("hash");
    assert_ne!(stored, access_key.to_vec(), "raw access key stored");
    assert_eq!(stored.len(), 32);

    // Alice's certificate is fetched separately (once a day in the app).
    let (_, cj) = call(
        &app,
        "GET",
        "/v1/certificate/sender",
        Some(&alice.token),
        None,
    )
    .await;
    let cert = SenderCertificate::deserialize(&d(&cj["certificate"])).expect("cert");
    let (_, b) = call(
        &app,
        "GET",
        &format!("/v1/keys/bundles/{}", phone.account),
        Some(&alice.token),
        None,
    )
    .await;
    let now = SystemTime::now();
    let now_ts = Timestamp::from_epoch_millis(
        now.duration_since(SystemTime::UNIX_EPOCH)
            .expect("time")
            .as_millis() as u64,
    );
    let mut r = OsRng.unwrap_err();
    let mut out = Vec::new();
    for dev in b["devices"].as_array().expect("devices") {
        let n = dev["device_number"].as_u64().expect("n") as u8;
        let to = ProtocolAddress::new(phone.account.to_string(), DeviceId::new(n).expect("id"));
        initiate_session(
            &to,
            &alice.addr,
            &mut alice.store.session_store,
            &mut alice.store.identity_store,
            &bundle_from(dev, n),
            now,
            &mut r,
        )
        .await
        .expect("session");
        let sealed = sealed_sender_encrypt(
            &to,
            &cert,
            b"no one saw me send this",
            &mut alice.store.session_store,
            &mut alice.store.identity_store,
            now,
            &mut r,
        )
        .await
        .expect("seal");
        out.push(json!({"device_id": dev["device_id"], "payload": B64.encode(&sealed)}));
    }
    let body = json!({"recipient": phone.account, "idempotency_key": B64.encode([3u8; 16]), "messages": out});
    let hdr = |k: &str| vec![("unidentified-access-key", k.to_string())];
    let uri = "/v1/messages/unidentified";

    // Refusals: no key, wrong key, unknown account (same answer), and a
    // bearer token next to the key (would link the sender).
    let (st, _) = call_h(&app, "POST", uri, None, &[], Some(body.clone())).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, e1) = call_h(
        &app,
        "POST",
        uri,
        None,
        &hdr(&B64.encode([0u8; 16])),
        Some(body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "wrong key");
    let mut unknown = body.clone();
    unknown["recipient"] = json!(Uuid::new_v4());
    let (st, e2) = call_h(&app, "POST", uri, None, &hdr(&ak), Some(unknown)).await;
    assert_eq!(
        (st, e1),
        (StatusCode::UNAUTHORIZED, e2),
        "unknown account must look like a wrong key"
    );
    let (st, _) = call_h(
        &app,
        "POST",
        uri,
        Some(&alice.token),
        &hdr(&ak),
        Some(body.clone()),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "bearer token on the unidentified route"
    );
    let mut eve_body = body.clone();
    eve_body["idempotency_key"] = json!(B64.encode([4u8; 16]));
    let (st, _) = call_h(
        &app,
        "POST",
        uri,
        None,
        &hdr(&B64.encode([7u8; 16])),
        Some(eve_body),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "eve without the key cannot write to bob"
    );
    let _ = eve;
    let (_, m) = call(&app, "GET", "/v1/messages", Some(&phone.token), None).await;
    assert_eq!(m["messages"], json!([]), "refused sends stored nothing");

    // The real send: no Authorization header at all.
    let (st, _) = call_h(&app, "POST", uri, None, &hdr(&ak), Some(body)).await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    for (dv, n) in [(&mut phone, 1u8), (&mut laptop, 2u8)] {
        let (_, m) = call(&app, "GET", "/v1/messages", Some(&dv.token.clone()), None).await;
        let wire = B64
            .decode(m["messages"][0]["payload"].as_str().expect("p"))
            .expect("b64");
        let res = sealed_sender_decrypt(
            &wire,
            &root.public_key,
            now_ts,
            None,
            dv.account.to_string(),
            DeviceId::new(n).expect("id"),
            &mut dv.store.identity_store,
            &mut dv.store.session_store,
            &mut dv.store.pre_key_store,
            &dv.store.signed_pre_key_store,
            &mut dv.store.kyber_pre_key_store,
        )
        .await
        .expect("open");
        assert_eq!(res.sender_uuid, alice.account.to_string());
        assert_eq!(res.message, b"no one saw me send this");
    }

    // Rotating the key (e.g. after blocking someone) cuts off the old one.
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/messages/access-key",
        Some(&laptop.token),
        Some(json!({"key": B64.encode([9u8; 16])})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call_h(&app, "POST", uri, None, &hdr(&ak), Some(json!({"recipient": phone.account,
        "idempotency_key": B64.encode([5u8; 16]), "messages": [{"device_id": phone.device, "payload": "AQ"}, {"device_id": laptop.device, "payload": "AQ"}]}))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    db.drop_db().await;
}

// ---- s07: profile keys (zkgroup) ----

/// Signal-style padding buckets for the encrypted name.
const NAME_BUCKETS: [usize; 2] = [53, 257];

/// AES-256-GCM under the profile key: nonce || ciphertext || tag, with the
/// plaintext zero-padded to the smallest bucket that fits.
fn profile_encrypt(
    key: &zkgroup::profiles::ProfileKey,
    plain: &[u8],
    buckets: &[usize],
) -> Vec<u8> {
    use aes_gcm::aead::Aead as _;
    use aes_gcm::KeyInit as _;
    let len = *buckets.iter().find(|b| **b >= plain.len()).expect("fits");
    let mut padded = plain.to_vec();
    padded.resize(len, 0);
    let cipher = aes_gcm::Aes256Gcm::new(&key.get_bytes().into());
    let nonce: [u8; 12] = OsRng.unwrap_err().random();
    let mut out = nonce.to_vec();
    out.extend(
        cipher
            .encrypt(&nonce.into(), padded.as_slice())
            .expect("encrypt"),
    );
    out
}

fn profile_decrypt(key: &zkgroup::profiles::ProfileKey, data: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::aead::Aead as _;
    use aes_gcm::KeyInit as _;
    if data.len() < 12 + 16 {
        return None;
    }
    let cipher = aes_gcm::Aes256Gcm::new(&key.get_bytes().into());
    let nonce: [u8; 12] = data[..12].try_into().ok()?;
    let mut plain = cipher.decrypt(&nonce.into(), &data[12..]).ok()?;
    while plain.last() == Some(&0) {
        plain.pop();
    }
    Some(plain)
}

fn aci(u: &User) -> Aci {
    Aci::from_uuid_bytes(u.account.into_bytes())
}

fn version_hex(key: &zkgroup::profiles::ProfileKey, who: Aci) -> String {
    String::from_utf8(key.get_profile_key_version(who).hex_bytes().to_vec()).expect("hex")
}

fn profile_body(key: &zkgroup::profiles::ProfileKey, who: Aci, name: &[u8]) -> Value {
    json!({
        "version": version_hex(key, who),
        "commitment": B64.encode(zkgroup::serialize(&key.get_commitment(who))),
        "name": B64.encode(profile_encrypt(key, name, &NAME_BUCKETS)),
    })
}

/// Bob publishes an encrypted profile and an access key, both from one
/// zkgroup profile key, and gives the key to Alice inside a sealed message.
/// With it Alice (and only she) reads his profile and writes to him without
/// identifying herself. Rotating the key cuts her off from both.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn s07_profile_keys_end_to_end() {
    let db = TestDb::new().await;
    let (root, ss) = sealed_sender_material();
    let app = app_with(&db, Some(ss));
    let mut alice = user(&db, "alice").await;
    let mut bob = user(&db, "bob").await;
    let eve = user(&db, "eve").await;
    for u in [&mut alice, &mut bob] {
        let up = make_prekeys(u, 1, 1).await;
        let (st, _) = call(&app, "PUT", "/v1/keys", Some(&u.token.clone()), Some(up)).await;
        assert_eq!(st, StatusCode::NO_CONTENT);
    }
    let mut r = OsRng.unwrap_err();
    let now = SystemTime::now();
    let now_ts = Timestamp::from_epoch_millis(
        now.duration_since(SystemTime::UNIX_EPOCH)
            .expect("time")
            .as_millis() as u64,
    );
    let pk_of = |r: &mut rand::rngs::OsRng| -> zkgroup::profiles::ProfileKey {
        let mut seed = [0u8; 32];
        r.try_fill_bytes(&mut seed).expect("rng");
        zkgroup::profiles::ProfileKey::generate(seed)
    };
    let mut rng = OsRng;
    let bob_key = pk_of(&mut rng);
    let name = b"Bob\0Builder";

    // Bob publishes his profile and the access key derived from the same key.
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/profile",
        None,
        Some(profile_body(&bob_key, aci(&bob), name)),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "setting a profile needs a session"
    );
    let mut bad = profile_body(&bob_key, aci(&bob), name);
    bad["commitment"] = json!(B64.encode([7u8; 97]));
    let (st, _) = call(&app, "PUT", "/v1/profile", Some(&bob.token), Some(bad)).await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "commitment that is not a valid zkgroup commitment"
    );
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/profile",
        Some(&bob.token),
        Some(profile_body(&bob_key, aci(&bob), name)),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/messages/access-key",
        Some(&bob.token),
        Some(json!({"key": B64.encode(bob_key.derive_access_key())})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let mut swapped = profile_body(&bob_key, aci(&bob), name);
    swapped["commitment"] = json!(B64.encode(zkgroup::serialize(
        &pk_of(&mut rng).get_commitment(aci(&bob))
    )));
    let (st, _) = call(&app, "PUT", "/v1/profile", Some(&bob.token), Some(swapped)).await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "same version, different commitment"
    );

    // Bob gives Alice his profile key inside a sealed message.
    let (_, cj) = call(
        &app,
        "GET",
        "/v1/certificate/sender",
        Some(&bob.token),
        None,
    )
    .await;
    let bob_cert = SenderCertificate::deserialize(&d(&cj["certificate"])).expect("cert");
    let (_, b) = call(
        &app,
        "GET",
        &format!("/v1/keys/bundles/{}", alice.account),
        Some(&bob.token),
        None,
    )
    .await;
    let dev = &b["devices"][0];
    initiate_session(
        &alice.addr,
        &bob.addr,
        &mut bob.store.session_store,
        &mut bob.store.identity_store,
        &bundle_from(dev, 1),
        now,
        &mut r,
    )
    .await
    .expect("session");
    let sealed = sealed_sender_encrypt(
        &alice.addr,
        &bob_cert,
        &bob_key.get_bytes(),
        &mut bob.store.session_store,
        &mut bob.store.identity_store,
        now,
        &mut r,
    )
    .await
    .expect("seal");
    let (st, _) = call(
        &app,
        "POST",
        "/v1/messages",
        Some(&bob.token),
        Some(json!({
        "recipient": alice.account, "idempotency_key": B64.encode([1u8; 16]),
        "messages": [{"device_id": alice.device, "payload": B64.encode(&sealed)}]})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, m) = call(&app, "GET", "/v1/messages", Some(&alice.token), None).await;
    let opened = sealed_sender_decrypt(
        &d(&m["messages"][0]["payload"]),
        &root.public_key,
        now_ts,
        None,
        alice.account.to_string(),
        DeviceId::new(1).expect("id"),
        &mut alice.store.identity_store,
        &mut alice.store.session_store,
        &mut alice.store.pre_key_store,
        &alice.store.signed_pre_key_store,
        &mut alice.store.kyber_pre_key_store,
    )
    .await
    .expect("open");
    assert_eq!(opened.sender_uuid, bob.account.to_string());
    let learned = zkgroup::profiles::ProfileKey::create(
        opened.message.as_slice().try_into().expect("32 bytes"),
    );

    // Alice reads Bob's profile without signing in, and decrypts it.
    let uri = format!(
        "/v1/profile/{}/{}",
        bob.account,
        version_hex(&learned, aci(&bob))
    );
    let (st, p) = call(&app, "GET", &uri, None, None).await;
    assert_eq!(st, StatusCode::OK);
    let enc_name = d(&p["name"]);
    assert_eq!(enc_name.len(), 12 + 53 + 16, "padded to the 53-byte bucket");
    assert_eq!(
        profile_decrypt(&learned, &enc_name).expect("decrypt"),
        name.to_vec()
    );
    let mut tampered = enc_name.clone();
    tampered[20] ^= 1;
    assert!(
        profile_decrypt(&learned, &tampered).is_none(),
        "a server-modified name is rejected"
    );

    // Without the key nothing is readable, and every miss looks the same.
    let eve_key = pk_of(&mut rng);
    let (st1, e1) = call(
        &app,
        "GET",
        &format!(
            "/v1/profile/{}/{}",
            bob.account,
            version_hex(&eve_key, aci(&bob))
        ),
        Some(&eve.token),
        None,
    )
    .await;
    let (st2, e2) = call(
        &app,
        "GET",
        &format!(
            "/v1/profile/{}/{}",
            Uuid::new_v4(),
            version_hex(&learned, aci(&bob))
        ),
        None,
        None,
    )
    .await;
    let (st3, e3) = call(
        &app,
        "GET",
        &format!(
            "/v1/profile/{}/{}",
            bob.account,
            version_hex(&learned, aci(&alice))
        ),
        None,
        None,
    )
    .await;
    let (st4, _) = call(
        &app,
        "GET",
        &format!("/v1/profile/{}/{}", bob.account, "zz"),
        None,
        None,
    )
    .await;
    assert_eq!(
        [st1, st2, st3, st4],
        [StatusCode::NOT_FOUND; 4],
        "wrong key, unknown account, version for another account, bad version"
    );
    assert!(e1 == e2 && e2 == e3);

    // Alice writes to Bob anonymously with the access key from his profile key.
    let (_, cj) = call(
        &app,
        "GET",
        "/v1/certificate/sender",
        Some(&alice.token),
        None,
    )
    .await;
    let alice_cert = SenderCertificate::deserialize(&d(&cj["certificate"])).expect("cert");
    let (_, b) = call(
        &app,
        "GET",
        &format!("/v1/keys/bundles/{}", bob.account),
        Some(&alice.token),
        None,
    )
    .await;
    initiate_session(
        &bob.addr,
        &alice.addr,
        &mut alice.store.session_store,
        &mut alice.store.identity_store,
        &bundle_from(&b["devices"][0], 1),
        now,
        &mut r,
    )
    .await
    .expect("session");
    let sealed = sealed_sender_encrypt(
        &bob.addr,
        &alice_cert,
        b"nice profile",
        &mut alice.store.session_store,
        &mut alice.store.identity_store,
        now,
        &mut r,
    )
    .await
    .expect("seal");
    let send = |idem: u8, payload: &[u8]| {
        json!({"recipient": bob.account, "idempotency_key": B64.encode([idem; 16]),
        "messages": [{"device_id": bob.device, "payload": B64.encode(payload)}]})
    };
    let hdr = |k: [u8; 16]| vec![("unidentified-access-key", B64.encode(k))];
    let uri_u = "/v1/messages/unidentified";
    let (st, _) = call_h(
        &app,
        "POST",
        uri_u,
        None,
        &hdr(eve_key.derive_access_key()),
        Some(send(2, b"spam")),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "eve's key derives the wrong access key"
    );
    let (st, _) = call_h(
        &app,
        "POST",
        uri_u,
        None,
        &hdr(learned.derive_access_key()),
        Some(send(3, &sealed)),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, m) = call(&app, "GET", "/v1/messages", Some(&bob.token), None).await;
    assert_eq!(m["messages"].as_array().expect("m").len(), 1);
    let opened = sealed_sender_decrypt(
        &d(&m["messages"][0]["payload"]),
        &root.public_key,
        now_ts,
        None,
        bob.account.to_string(),
        DeviceId::new(1).expect("id"),
        &mut bob.store.identity_store,
        &mut bob.store.session_store,
        &mut bob.store.pre_key_store,
        &bob.store.signed_pre_key_store,
        &mut bob.store.kyber_pre_key_store,
    )
    .await
    .expect("open");
    assert_eq!(
        (opened.sender_uuid, opened.message),
        (alice.account.to_string(), b"nice profile".to_vec())
    );

    // The database holds neither the name nor the profile key.
    let mut c = PgConnection::connect(&db.url).await.expect("connect");
    let rows: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> =
        sqlx::query_as("select version, commitment, name from keys.profiles")
            .fetch_all(&mut c)
            .await
            .expect("rows");
    for (v, cm, n) in &rows {
        for blob in [v, cm, n] {
            assert!(
                !blob.windows(3).any(|w| w == b"Bob"),
                "plaintext name stored"
            );
            assert!(
                !blob.windows(32).any(|w| w == bob_key.get_bytes()),
                "profile key stored"
            );
        }
    }

    // Bob rotates his profile key (say he blocked Alice): her old key reads
    // nothing and can no longer write to him.
    let new_key = pk_of(&mut rng);
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/profile",
        Some(&bob.token),
        Some(profile_body(&new_key, aci(&bob), name)),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/messages/access-key",
        Some(&bob.token),
        Some(json!({"key": B64.encode(new_key.derive_access_key())})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(&app, "GET", &uri, None, None).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "old version after rotation");
    let (st, _) = call_h(
        &app,
        "POST",
        uri_u,
        None,
        &hdr(learned.derive_access_key()),
        Some(send(4, b"hi")),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "old access key after rotation"
    );
    let (st, p) = call(
        &app,
        "GET",
        &format!(
            "/v1/profile/{}/{}",
            bob.account,
            version_hex(&new_key, aci(&bob))
        ),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        profile_decrypt(&new_key, &d(&p["name"])).expect("decrypt"),
        name.to_vec()
    );
    assert!(
        profile_decrypt(&learned, &d(&p["name"])).is_none(),
        "old key cannot read the new profile"
    );
    db.drop_db().await;
}

async fn raw(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    let mut req = b
        .header("content-type", "application/octet-stream")
        .body(Body::from(body))
        .expect("req");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([10, 1, 1, 2], 5000))));
    let res = app.clone().oneshot(req).await.expect("call");
    let status = res.status();
    let bytes = res.into_body().collect().await.expect("body").to_bytes();
    (status, bytes.to_vec())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn s08_encrypted_attachment_end_to_end() {
    use velochat_attachment as att;

    let db = TestDb::new().await;
    let blobs = tempfile::tempdir().expect("dir");
    let cfg = Config {
        database_url: Some(Secret::new(db.url.clone())),
        db_role: Some("auth_svc".into()),
        keys_db_role: Some("keys_svc".into()),
        delivery_db_role: Some("delivery_svc".into()),
        attachment_dir: Some(blobs.path().to_path_buf()),
        ..Config::default()
    };
    let app = router(AppState::new(cfg).expect("state"));
    let mut alice = user(&db, "alice").await;
    let mut bob = user(&db, "bob").await;

    // A 1 MiB "photo": far above the 64 KiB limit of every other route.
    let photo: Vec<u8> = b"PHOTO-PLAINTEXT-"
        .iter()
        .copied()
        .cycle()
        .take(1 << 20)
        .collect();
    let (blob, secrets) = att::encrypt(&photo).expect("encrypt");
    let (st, up) = raw(
        &app,
        "POST",
        "/v1/attachments",
        Some(&alice.token),
        blob.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let up: Value = serde_json::from_slice(&up).expect("json");
    let id = up["id"].as_str().expect("id").to_owned();
    assert_eq!(up["ttl_secs"], 30 * 24 * 3600);

    // The server holds one file, named by the random id, with the exact
    // ciphertext: no plaintext, no account, nothing else.
    let files: Vec<_> = std::fs::read_dir(blobs.path())
        .expect("ls")
        .map(|e| e.expect("e").file_name().into_string().expect("name"))
        .collect();
    assert_eq!(files, std::slice::from_ref(&id));
    let stored = std::fs::read(blobs.path().join(&id)).expect("read");
    assert_eq!(stored, blob);
    assert!(!stored.windows(16).any(|w| w == b"PHOTO-PLAINTEXT-"));
    for who in [alice.account, bob.account] {
        assert!(!stored.windows(16).any(|w| w == who.as_bytes()));
        assert!(!files[0].contains(&who.simple().to_string()));
    }

    // The pointer (id, key, digest, size) travels inside a Signal message.
    let upload = make_prekeys(&mut bob, 1, 1).await;
    let (st, _) = call(&app, "PUT", "/v1/keys", Some(&bob.token), Some(upload)).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, b) = call(
        &app,
        "GET",
        &format!("/v1/keys/bundles/{}", bob.account),
        Some(&alice.token),
        None,
    )
    .await;
    let mut r = OsRng.unwrap_err();
    initiate_session(
        &bob.addr,
        &alice.addr,
        &mut alice.store.session_store,
        &mut alice.store.identity_store,
        &bundle_from(&b["devices"][0], 1),
        SystemTime::now(),
        &mut r,
    )
    .await
    .expect("session");
    let pointer = json!({
        "id": id,
        "key": B64.encode(secrets.key),
        "digest": B64.encode(secrets.digest),
        "size": secrets.size,
    })
    .to_string();
    let wire = send(&mut alice, &bob.addr, &pointer).await;
    let got: Value = serde_json::from_str(
        &receive(&mut bob, &alice.addr, wire.serialize())
            .await
            .expect("dec"),
    )
    .expect("pointer");
    let arr = |v: &Value| -> [u8; 32] {
        B64.decode(v.as_str().expect("s"))
            .expect("b64")
            .try_into()
            .expect("32")
    };
    let bob_secrets = att::Secrets {
        key: arr(&got["key"]),
        digest: arr(&got["digest"]),
        size: got["size"].as_u64().expect("size"),
    };

    // Bob downloads without any account and decrypts.
    let (st, dl) = raw(
        &app,
        "GET",
        &format!("/v1/attachments/{}", got["id"].as_str().expect("id")),
        None,
        vec![],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(att::decrypt(&dl, &bob_secrets).expect("decrypt"), photo);

    // A server that serves another blob under that id is caught.
    let (other, _) = att::encrypt(b"something else").expect("enc");
    std::fs::write(blobs.path().join(&id), &other).expect("swap");
    let (_, dl) = raw(&app, "GET", &format!("/v1/attachments/{id}"), None, vec![]).await;
    assert_eq!(att::decrypt(&dl, &bob_secrets), Err(att::Error::Digest));

    // Upload rules.
    let (st, _) = raw(&app, "POST", "/v1/attachments", None, blob.clone()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = raw(&app, "POST", "/v1/attachments", Some("bogus"), blob.clone()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = raw(
        &app,
        "POST",
        "/v1/attachments",
        Some(&alice.token),
        vec![1; 1000],
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "not a padded attachment size");
    let (st, _) = raw(
        &app,
        "POST",
        "/v1/attachments",
        Some(&alice.token),
        vec![0; att::MAX_BLOB + 1],
    )
    .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    // Rejected uploads leave nothing behind.
    assert_eq!(std::fs::read_dir(blobs.path()).expect("ls").count(), 1);
    // Unknown ids look the same as expired or deleted ones.
    let (st, _) = raw(
        &app,
        "GET",
        &format!("/v1/attachments/{}", "a".repeat(32)),
        None,
        vec![],
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    db.drop_db().await;
}

/// What the fake FCM/APNs server saw.
#[derive(Default)]
struct PushLog {
    token_exchanges: usize,
    fcm: Vec<(String, Value)>,
    apns: Vec<(String, axum::http::HeaderMap, Value)>,
}

/// Decode an application/x-www-form-urlencoded body.
fn url_form(body: &str) -> std::collections::HashMap<String, String> {
    let dec = |s: &str| {
        let b = s.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'+' => out.push(b' '),
                b'%' => {
                    out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).expect("hex"));
                    i += 2;
                }
                c => out.push(c),
            }
            i += 1;
        }
        String::from_utf8(out).expect("utf8")
    };
    body.split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (dec(k), dec(v)))
        .collect()
}

fn openssl_key(args: &[&str]) -> (String, String) {
    let dir = tempfile::tempdir().expect("dir");
    let key = dir.path().join("k.pem");
    let ok = std::process::Command::new("openssl")
        .args(["genpkey", "-out"])
        .arg(&key)
        .args(args)
        .status()
        .expect("openssl")
        .success();
    assert!(ok, "openssl genpkey");
    let public = std::process::Command::new("openssl")
        .args(["pkey", "-pubout", "-in"])
        .arg(&key)
        .output()
        .expect("openssl pubout");
    (
        std::fs::read_to_string(&key).expect("read"),
        String::from_utf8(public.stdout).expect("utf8"),
    )
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn s09_content_free_push_end_to_end() {
    use axum::extract::{Path as AxPath, State as AxState};
    use axum::http::HeaderMap as Hm;
    use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
    use std::sync::{Arc, Mutex};
    use velochat_server::push::{self, ApnsConfig, FcmConfig, Pusher};

    // Fresh keys for this run (never committed): RSA for the Google service
    // account, P-256 for the APNs .p8 key.
    let (rsa_key, rsa_pub) =
        openssl_key(&["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]);
    let (ec_key, ec_pub) =
        openssl_key(&["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]);

    // Fake Google OAuth + FCM + APNs on one local port.
    let log = Arc::new(Mutex::new(PushLog::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    let token_uri = format!("{base}/token");
    let (rsa_pub2, token_uri2) = (rsa_pub.clone(), token_uri.clone());
    let fake = axum::Router::new()
        .route(
            "/token",
            axum::routing::post(
                move |AxState(log): AxState<Arc<Mutex<PushLog>>>, body: String| {
                    let (rsa_pub, token_uri) = (rsa_pub2.clone(), token_uri2.clone());
                    async move {
                        let form: std::collections::HashMap<String, String> =
                            url_form(&body);
                        assert_eq!(
                            form["grant_type"],
                            "urn:ietf:params:oauth:grant-type:jwt-bearer"
                        );
                        let mut v = Validation::new(Algorithm::RS256);
                        v.set_audience(&[token_uri.as_str()]);
                        let claims = decode::<Value>(
                            &form["assertion"],
                            &DecodingKey::from_rsa_pem(rsa_pub.as_bytes()).expect("pub"),
                            &v,
                        )
                        .expect("service-account JWT verifies with the public key")
                        .claims;
                        assert_eq!(claims["iss"], "velochat-push@test.iam.gserviceaccount.com");
                        assert_eq!(
                            claims["scope"],
                            "https://www.googleapis.com/auth/firebase.messaging"
                        );
                        log.lock().expect("lock").token_exchanges += 1;
                        axum::Json(json!({"access_token": "ya29.fake", "expires_in": 3600, "token_type": "Bearer"}))
                    }
                },
            ),
        )
        .route(
            "/v1/projects/velochat-test/messages:send",
            axum::routing::post(
                |AxState(log): AxState<Arc<Mutex<PushLog>>>, headers: Hm, axum::Json(body): axum::Json<Value>| async move {
                    let auth = headers["authorization"].to_str().expect("auth").to_owned();
                    let dead = body["message"]["token"].as_str().is_some_and(|t| t.starts_with("dead"));
                    log.lock().expect("lock").fcm.push((auth, body));
                    if dead {
                        (StatusCode::NOT_FOUND, axum::Json(json!({"error": {"status": "NOT_FOUND", "details": [{"errorCode": "UNREGISTERED"}]}})))
                    } else {
                        (StatusCode::OK, axum::Json(json!({"name": "projects/velochat-test/messages/1"})))
                    }
                },
            ),
        )
        .route(
            "/3/device/{token}",
            axum::routing::post(
                |AxState(log): AxState<Arc<Mutex<PushLog>>>, AxPath(token): AxPath<String>, headers: Hm, axum::Json(body): axum::Json<Value>| async move {
                    log.lock().expect("lock").apns.push((token, headers, body));
                    StatusCode::OK
                },
            ),
        )
        .with_state(log.clone());
    tokio::spawn(async move { axum::serve(listener, fake).await.expect("serve") });

    let sa = json!({
        "type": "service_account",
        "project_id": "velochat-test",
        "client_email": "velochat-push@test.iam.gserviceaccount.com",
        "private_key": rsa_key,
        "token_uri": token_uri,
    })
    .to_string();
    let pusher = Pusher::new(
        Some(FcmConfig::from_service_account(&sa, &base).expect("fcm")),
        Some(
            ApnsConfig::new(
                &ec_key,
                "KEY1234567",
                "TEAM123456",
                "org.velochat.app",
                &base,
            )
            .expect("apns"),
        ),
    )
    .expect("pusher");

    let db = TestDb::new().await;
    let cfg = Config {
        database_url: Some(Secret::new(db.url.clone())),
        db_role: Some("auth_svc".into()),
        keys_db_role: Some("keys_svc".into()),
        delivery_db_role: Some("delivery_svc".into()),
        ..Config::default()
    };
    let pusher = Arc::new(pusher);
    let mut state = AppState::new(cfg).expect("state");
    state.pusher = Some(pusher.clone());
    let delivery = state.delivery.clone().expect("delivery");
    let app = router(state);
    let alice = user(&db, "alice").await;
    let bob = user(&db, "bob").await;
    let carol = user(&db, "carol").await;

    // Registration rules.
    let fcm_token = format!("bobphone:APA91b{}", "x".repeat(140));
    let apns_token = "ab".repeat(32);
    let reg = |p: &str, t: &str| json!({"platform": p, "token": t});
    let (st, _) = call(&app, "PUT", "/v1/push", None, Some(reg("fcm", &fcm_token))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/push",
        Some(&bob.token),
        Some(reg("fcm", "short")),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/push",
        Some(&bob.token),
        Some(reg("apns", &"zz".repeat(32))),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/push",
        Some(&bob.token),
        Some(reg("fcm", &fcm_token)),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/push",
        Some(&carol.token),
        Some(reg("apns", &apns_token)),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Alice sends Bob and Carol a message; both phones are woken.
    let secret_payload = B64.encode(b"SECRET-CIPHERTEXT-BYTES");
    for to in [&bob, &carol] {
        let (st, _) = call(
            &app,
            "POST",
            "/v1/messages",
            Some(&alice.token),
            Some(json!({
                "recipient": to.account,
                "messages": [{"device_id": to.device, "payload": secret_payload}],
                "idempotency_key": B64.encode(Uuid::new_v4().as_bytes()),
            })),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
    }
    let wait = || async {
        for _ in 0..100 {
            {
                let l = log.lock().expect("lock");
                if !l.fcm.is_empty() && !l.apns.is_empty() {
                    return;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("no wake-up arrived");
    };
    wait().await;

    {
        let l = log.lock().expect("lock");
        let (auth, body) = &l.fcm[0];
        assert_eq!(auth, "Bearer ya29.fake");
        assert_eq!(body, &push::fcm_body(&fcm_token));
        let (tok, headers, body) = &l.apns[0];
        assert_eq!(tok, &apns_token);
        assert_eq!(body, &push::apns_body());
        assert_eq!(headers["apns-topic"], "org.velochat.app");
        assert_eq!(headers["apns-push-type"], "alert");
        let jwt = headers["authorization"]
            .to_str()
            .expect("auth")
            .strip_prefix("bearer ")
            .expect("bearer");
        assert_eq!(
            decode_header(jwt).expect("hdr").kid.as_deref(),
            Some("KEY1234567")
        );
        let mut v = Validation::new(Algorithm::ES256);
        v.required_spec_claims.clear();
        v.validate_exp = false;
        let claims = decode::<Value>(
            jwt,
            &DecodingKey::from_ec_pem(ec_pub.as_bytes()).expect("pub"),
            &v,
        )
        .expect("APNs JWT verifies with the public key")
        .claims;
        assert_eq!(claims["iss"], "TEAM123456");

        // Nothing about the message reaches Google or Apple.
        let everything = format!("{:?} {:?}", l.fcm, l.apns);
        // The assertion names only which item leaked, never its value.
        for (what, leak) in [
            ("the word SECRET", "SECRET".to_owned()),
            ("the sealed payload", secret_payload.clone()),
            ("Alice's account id", alice.account.to_string()),
            ("Bob's account id", bob.account.to_string()),
            ("Carol's account id", carol.account.to_string()),
            ("Alice's device id", alice.device.to_string()),
        ] {
            assert!(!everything.contains(&leak), "push leaks {what}");
        }
        assert_eq!(l.token_exchanges, 1);
    }

    // A second message: the cached OAuth token is reused.
    let (st, _) = call(
        &app,
        "POST",
        "/v1/messages",
        Some(&alice.token),
        Some(json!({
            "recipient": bob.account,
            "messages": [{"device_id": bob.device, "payload": secret_payload}],
            "idempotency_key": B64.encode(Uuid::new_v4().as_bytes()),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    push::wake_now(&pusher, &delivery, &[bob.device]).await;
    {
        let l = log.lock().expect("lock");
        assert!(l.fcm.len() >= 2);
        assert_eq!(l.token_exchanges, 1, "OAuth token reused");
    }

    // FCM says a token is dead: the server drops it.
    let dead = format!("dead:{}", "d".repeat(60));
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/push",
        Some(&bob.token),
        Some(reg("fcm", &dead)),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(
        delivery.push_targets(&[bob.device]).await.expect("t").len(),
        1
    );
    push::wake_now(&pusher, &delivery, &[bob.device]).await;
    assert!(delivery
        .push_targets(&[bob.device])
        .await
        .expect("t")
        .is_empty());

    // Carol turns push off.
    let (st, _) = call(&app, "DELETE", "/v1/push", Some(&carol.token), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert!(delivery
        .push_targets(&[carol.device])
        .await
        .expect("t")
        .is_empty());
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn s10_encrypted_backup_storage_end_to_end() {
    let db = TestDb::new().await;
    let dir = tempfile::tempdir().expect("dir");
    let cfg = Config {
        database_url: Some(Secret::new(db.url.clone())),
        db_role: Some("auth_svc".into()),
        keys_db_role: Some("keys_svc".into()),
        delivery_db_role: Some("delivery_svc".into()),
        backup_dir: Some(dir.path().to_path_buf()),
        ..Config::default()
    };
    let app = router(AppState::new(cfg).expect("state"));
    let alice = user(&db, "alice").await;
    let bob = user(&db, "bob").await;

    // Stands in for a sealed client backup: right header, opaque body,
    // 2 MiB (above the 64 KiB limit of the other JSON routes).
    let mut backup = b"VCBK\x01".to_vec();
    let mut body = vec![0u8; 2 << 20];
    OsRng.try_fill_bytes(&mut body).expect("rng");
    backup.extend_from_slice(&body);

    // Never without an account.
    let (st, _) = raw(&app, "PUT", "/v1/backup", None, backup.clone()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = raw(&app, "GET", "/v1/backup", Some("bogus"), Vec::new()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = raw(&app, "GET", "/v1/backup", Some(&alice.token), Vec::new()).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _) = raw(
        &app,
        "PUT",
        "/v1/backup",
        Some(&alice.token),
        backup.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Alice's new phone (another device of the same account) fetches it.
    let phone = device(&db, alice.account, 2).await;
    let (st, got) = raw(&app, "GET", "/v1/backup", Some(&phone.token), Vec::new()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got, backup);
    // Bob only ever sees his own (none).
    let (st, _) = raw(&app, "GET", "/v1/backup", Some(&bob.token), Vec::new()).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // One file, named by the account id, holding exactly the uploaded bytes.
    let files: Vec<String> = std::fs::read_dir(dir.path())
        .expect("ls")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(files, vec![alice.account.to_string()]);
    assert_eq!(
        std::fs::read(dir.path().join(alice.account.to_string())).expect("read"),
        backup
    );

    // Refused uploads keep the stored backup.
    let (st, _) = raw(
        &app,
        "PUT",
        "/v1/backup",
        Some(&alice.token),
        b"not a backup at all, really.....".to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let mut huge = b"VCBK\x01".to_vec();
    huge.resize(64 * 1024 * 1024 + 1, 0);
    let (st, _) = raw(&app, "PUT", "/v1/backup", Some(&alice.token), huge).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    let (_, got) = raw(&app, "GET", "/v1/backup", Some(&alice.token), Vec::new()).await;
    assert_eq!(got, backup);

    // A newer backup replaces the old one; then the user deletes it.
    let mut newer = b"VCBK\x01".to_vec();
    newer.extend_from_slice(&[7u8; 4096]);
    let (st, _) = raw(&app, "PUT", "/v1/backup", Some(&phone.token), newer.clone()).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, got) = raw(&app, "GET", "/v1/backup", Some(&alice.token), Vec::new()).await;
    assert_eq!(got, newer);
    let (st, _) = raw(&app, "DELETE", "/v1/backup", Some(&alice.token), Vec::new()).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = raw(&app, "GET", "/v1/backup", Some(&phone.token), Vec::new()).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(std::fs::read_dir(dir.path()).expect("ls").count(), 0);

    db.drop_db().await;
}

/// Minimal CBOR (RFC 8949) for WebAuthn's attestation object and COSE key.
enum Cbor<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Map(Vec<(Cbor<'a>, Cbor<'a>)>),
}

impl Cbor<'_> {
    fn head(out: &mut Vec<u8>, major: u8, n: u64) {
        let m = major << 5;
        match n {
            0..=23 => out.push(m | n as u8),
            24..=0xff => out.extend_from_slice(&[m | 24, n as u8]),
            0x100..=0xffff => {
                out.push(m | 25);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            _ => {
                out.push(m | 26);
                out.extend_from_slice(&(n as u32).to_be_bytes());
            }
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Cbor::Int(i) if *i >= 0 => Self::head(out, 0, *i as u64),
            Cbor::Int(i) => Self::head(out, 1, (-1 - *i) as u64),
            Cbor::Bytes(b) => {
                Self::head(out, 2, b.len() as u64);
                out.extend_from_slice(b);
            }
            Cbor::Text(t) => {
                Self::head(out, 3, t.len() as u64);
                out.extend_from_slice(t.as_bytes());
            }
            Cbor::Map(kv) => {
                Self::head(out, 5, kv.len() as u64);
                for (k, v) in kv {
                    k.encode(out);
                    v.encode(out);
                }
            }
        }
    }
}

/// A software passkey: what a phone's platform authenticator does, with
/// "none" attestation and user verification, signing with ECDSA P-256.
struct SoftPasskey {
    key: ring::signature::EcdsaKeyPair,
    cred_id: [u8; 16],
    counter: u32,
    rp_id: String,
    origin: String,
}

impl SoftPasskey {
    fn new(rp_id: &str, origin: &str) -> Self {
        use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING as ALG};
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ALG, &rng).expect("keygen");
        let key = EcdsaKeyPair::from_pkcs8(&ALG, pkcs8.as_ref(), &rng).expect("key");
        let mut cred_id = [0u8; 16];
        OsRng.try_fill_bytes(&mut cred_id).expect("rng");
        Self {
            key,
            cred_id,
            counter: 0,
            rp_id: rp_id.into(),
            origin: origin.into(),
        }
    }

    fn client_data(&self, kind: &str, options: &Value) -> Vec<u8> {
        let challenge = options["publicKey"]["challenge"]
            .as_str()
            .expect("challenge");
        json!({"type": kind, "challenge": challenge, "origin": self.origin, "crossOrigin": false})
            .to_string()
            .into_bytes()
    }

    fn auth_data(&mut self, attested: bool) -> Vec<u8> {
        use sha2::Digest;
        self.counter += 1;
        let mut a = sha2::Sha256::digest(self.rp_id.as_bytes()).to_vec();
        // UP | UV, plus AT when a credential is attached.
        a.push(0x01 | 0x04 | if attested { 0x40 } else { 0 });
        a.extend_from_slice(&self.counter.to_be_bytes());
        if attested {
            use ring::signature::KeyPair;
            let pk = self.key.public_key().as_ref(); // 0x04 || x || y
            a.extend_from_slice(&[0u8; 16]); // AAGUID
            a.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
            a.extend_from_slice(&self.cred_id);
            Cbor::Map(vec![
                (Cbor::Int(1), Cbor::Int(2)),  // kty: EC2
                (Cbor::Int(3), Cbor::Int(-7)), // alg: ES256
                (Cbor::Int(-1), Cbor::Int(1)), // crv: P-256
                (Cbor::Int(-2), Cbor::Bytes(&pk[1..33])),
                (Cbor::Int(-3), Cbor::Bytes(&pk[33..65])),
            ])
            .encode(&mut a);
        }
        a
    }

    /// `navigator.credentials.create` answer for registration options.
    fn register(&mut self, options: &Value) -> Value {
        let client = self.client_data("webauthn.create", options);
        let auth = self.auth_data(true);
        let mut att = Vec::new();
        Cbor::Map(vec![
            (Cbor::Text("fmt"), Cbor::Text("none")),
            (Cbor::Text("attStmt"), Cbor::Map(vec![])),
            (Cbor::Text("authData"), Cbor::Bytes(&auth)),
        ])
        .encode(&mut att);
        json!({
            "id": B64.encode(self.cred_id),
            "rawId": B64.encode(self.cred_id),
            "type": "public-key",
            "response": {"attestationObject": B64.encode(att), "clientDataJSON": B64.encode(client)},
            "extensions": {},
        })
    }

    /// `navigator.credentials.get` answer for authentication options.
    fn assert(&mut self, options: &Value) -> Value {
        use sha2::Digest;
        let client = self.client_data("webauthn.get", options);
        let auth = self.auth_data(false);
        let mut signed = auth.clone();
        signed.extend_from_slice(&sha2::Sha256::digest(&client));
        let sig = self
            .key
            .sign(&ring::rand::SystemRandom::new(), &signed)
            .expect("sign");
        json!({
            "id": B64.encode(self.cred_id),
            "rawId": B64.encode(self.cred_id),
            "type": "public-key",
            "response": {
                "authenticatorData": B64.encode(&auth),
                "clientDataJSON": B64.encode(&client),
                "signature": B64.encode(sig.as_ref()),
                "userHandle": null,
            },
            "extensions": {},
        })
    }
}

fn device_keys() -> Value {
    use ring::signature::KeyPair;
    let rng = ring::rand::SystemRandom::new();
    let ed = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).expect("ed");
    let ed = ring::signature::Ed25519KeyPair::from_pkcs8(ed.as_ref()).expect("ed");
    let ik = IdentityKeyPair::generate(&mut OsRng.unwrap_err());
    json!({
        "identity_key": B64.encode(ik.identity_key().serialize()),
        "registration_id": 77,
        "auth_key": B64.encode(ed.public_key().as_ref()),
    })
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn s11_account_deletion_needs_a_fresh_passkey_and_leaves_nothing() {
    const RP: &str = "chat.example.org";
    const ORIGIN: &str = "https://chat.example.org";
    let db = TestDb::new().await;
    let backups = tempfile::tempdir().expect("dir");
    let cfg = Config {
        database_url: Some(Secret::new(db.url.clone())),
        db_role: Some("auth_svc".into()),
        keys_db_role: Some("keys_svc".into()),
        delivery_db_role: Some("delivery_svc".into()),
        backup_dir: Some(backups.path().to_path_buf()),
        webauthn: Some(velochat_server::config::WebauthnConfig {
            rp_id: RP.into(),
            rp_origin: ORIGIN.parse().expect("origin"),
        }),
        ..Config::default()
    };
    let app = router(AppState::new(cfg).expect("state"));

    // Delia signs up with a passkey (a real WebAuthn registration).
    let mut passkey = SoftPasskey::new(RP, ORIGIN);
    let (st, start) = call(
        &app,
        "POST",
        "/v1/register/start",
        None,
        Some(json!({"username": "delia_user"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, signed) = call(
        &app,
        "POST",
        "/v1/register/finish",
        None,
        Some(json!({"ceremony_id": start["ceremony_id"], "credential": passkey.register(&start["options"]), "device": device_keys()})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{signed}");
    let account: Uuid = serde_json::from_value(signed["account_id"].clone()).expect("account");
    let token = signed["access_token"].as_str().expect("token").to_owned();

    // And signs in on a second phone with the same passkey.
    let (st, start) = call(
        &app,
        "POST",
        "/v1/login/start",
        None,
        Some(json!({"username": "delia_user"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, signed2) = call(
        &app,
        "POST",
        "/v1/login/finish",
        None,
        Some(json!({"ceremony_id": start["ceremony_id"], "credential": passkey.assert(&start["options"]), "device": device_keys()})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{signed2}");
    let token2 = signed2["access_token"].as_str().expect("token").to_owned();

    let mut backup = b"VCBK\x01".to_vec();
    backup.extend_from_slice(&[9u8; 64]);
    let (st, _) = raw(&app, "PUT", "/v1/backup", Some(&token), backup).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let bob = user(&db, "bob").await;

    // No account without a session; a session alone is not enough.
    let (st, _) = call(&app, "POST", "/v1/account/delete/start", None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = call(&app, "POST", "/v1/account/delete/finish", Some(&token), Some(json!({"ceremony_id": Uuid::new_v4(), "credential": passkey.assert(&json!({"publicKey": {"challenge": "AAAA"}}))}))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "no ceremony");

    // Another passkey (not Delia's) is refused, and the ceremony is spent.
    let (st, start) = call(&app, "POST", "/v1/account/delete/start", Some(&token), None).await;
    assert_eq!(st, StatusCode::OK);
    let mut stranger = SoftPasskey::new(RP, ORIGIN);
    let finish =
        |c: &Value, cred: Value| json!({"ceremony_id": c["ceremony_id"], "credential": cred});
    let (st, _) = call(
        &app,
        "POST",
        "/v1/account/delete/finish",
        Some(&token),
        Some(finish(&start, stranger.assert(&start["options"]))),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "unknown passkey");
    let (st, _) = call(
        &app,
        "POST",
        "/v1/account/delete/finish",
        Some(&token),
        Some(finish(&start, passkey.assert(&start["options"]))),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "ceremony is single use");

    // A ceremony started by Delia cannot be finished from Bob's session.
    let (st, start) = call(&app, "POST", "/v1/account/delete/start", Some(&token), None).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = call(
        &app,
        "POST",
        "/v1/account/delete/finish",
        Some(&bob.token),
        Some(finish(&start, passkey.assert(&start["options"]))),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "other account's session");
    let (st, _) = call(&app, "GET", "/v1/session", Some(&token), None).await;
    assert_eq!(st, StatusCode::OK, "still there after refused attempts");

    // The real thing, from the second phone.
    let (st, start) = call(
        &app,
        "POST",
        "/v1/account/delete/start",
        Some(&token2),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let answer = passkey.assert(&start["options"]);
    let (st, _) = call(
        &app,
        "POST",
        "/v1/account/delete/finish",
        Some(&token2),
        Some(finish(&start, answer.clone())),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(
        &app,
        "POST",
        "/v1/account/delete/finish",
        Some(&token2),
        Some(finish(&start, answer)),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "replay");

    // Both phones are signed out, the backup is gone, the username is unknown.
    for t in [&token, &token2] {
        let (st, _) = call(&app, "GET", "/v1/session", Some(t), None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(std::fs::read_dir(backups.path()).expect("ls").count(), 0);
    let (st, _) = call(
        &app,
        "POST",
        "/v1/login/start",
        None,
        Some(json!({"username": "delia_user"})),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let mut c = PgConnection::connect(&db.url).await.expect("connect");
    let left: i64 = sqlx::query_scalar(
        "select (select count(*) from identity.accounts where id = $1)
              + (select count(*) from identity.passkeys where account_id = $1)
              + (select count(*) from devices.devices where account_id = $1)
              + (select count(*) from auth.session_families where account_id = $1)
              + (select count(*) from auth.webauthn_ceremonies where account_id = $1)",
    )
    .bind(account)
    .fetch_one(&mut c)
    .await
    .expect("count");
    assert_eq!(left, 0);
    // Bob is untouched.
    let (st, _) = call(&app, "GET", "/v1/session", Some(&bob.token), None).await;
    assert_eq!(st, StatusCode::OK);

    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn s12_username_lookup_is_exact_and_limited() {
    let db = TestDb::new().await;
    let app = app(&db);
    let alice = user(&db, "alice").await; // username "alice_user"
    let bob = user(&db, "bob").await;
    let mallory = user(&db, "mallory").await;

    let (st, _) = call(&app, "GET", "/v1/username/bob_user", None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Exact name, typed in any case: the account id and nothing else.
    let (st, v) = call(
        &app,
        "GET",
        "/v1/username/Bob_User",
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v, json!({"account_id": bob.account}));
    // No prefix or pattern match; malformed names never reach the database.
    for probe in ["bob_u", "bob_%25", "bob_user_", "b%2A"] {
        let (st, _) = call(
            &app,
            "GET",
            &format!("/v1/username/{probe}"),
            Some(&alice.token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{probe}");
    }

    // A scraper burns its quota on misses as fast as on hits: after 29
    // misses and one hit in the hour, even an existing name is refused.
    for i in 0..29 {
        let (st, _) = call(
            &app,
            "GET",
            &format!("/v1/username/guess_{i:04}"),
            Some(&mallory.token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }
    let (st, v) = call(
        &app,
        "GET",
        "/v1/username/bob_user",
        Some(&mallory.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "30th lookup");
    assert_eq!(v["account_id"], json!(bob.account));
    let (st, v) = call(
        &app,
        "GET",
        "/v1/username/alice_user",
        Some(&mallory.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "31st lookup");
    assert_eq!(v["error"], "rate_limited");

    // Others are unaffected; Alice used 3 (malformed ones are free).
    let (st, _) = call(
        &app,
        "GET",
        "/v1/username/mallory_user",
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let mut c = PgConnection::connect(&db.url).await.expect("connect");
    let used: i32 =
        sqlx::query_scalar("select hour_count from identity.lookup_quota where account_id = $1")
            .bind(alice.account)
            .fetch_one(&mut c)
            .await
            .expect("quota");
    assert_eq!(used, 4);

    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn s13_account_export_holds_what_the_server_stores_and_no_secrets() {
    let db = TestDb::new().await;
    let dir = tempfile::tempdir().expect("dir");
    let cfg = Config {
        database_url: Some(Secret::new(db.url.clone())),
        db_role: Some("auth_svc".into()),
        keys_db_role: Some("keys_svc".into()),
        delivery_db_role: Some("delivery_svc".into()),
        backup_dir: Some(dir.path().to_path_buf()),
        ..Config::default()
    };
    let app = router(AppState::new(cfg).expect("state"));
    let mut alice = user(&db, "alice").await;
    let bob = user(&db, "bob").await;

    let (st, _) = call(&app, "GET", "/v1/account/export", None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Real state: prekeys, a push token, a queued message, a backup.
    let keys = make_prekeys(&mut alice, 4, 2).await;
    let (st, _) = call(&app, "PUT", "/v1/keys", Some(&alice.token), Some(keys)).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let push = format!("fcm-SECRET-{}", "p".repeat(40));
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/push",
        Some(&alice.token),
        Some(json!({"platform": "fcm", "token": push})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let secret_payload = B64.encode(b"SECRET MESSAGE BODY");
    let (st, _) = call(
        &app,
        "POST",
        "/v1/messages",
        Some(&bob.token),
        Some(json!({
            "recipient": alice.account,
            "messages": [{"device_id": alice.device, "payload": secret_payload}],
            "idempotency_key": B64.encode(Uuid::new_v4().as_bytes()),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let mut backup = b"VCBK\x01".to_vec();
    backup.extend_from_slice(&[1u8; 1000]);
    let (st, _) = raw(&app, "PUT", "/v1/backup", Some(&alice.token), backup).await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, doc) = call(&app, "GET", "/v1/account/export", Some(&alice.token), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(doc["format"], "velochat-account-export-v1");
    assert_eq!(doc["account"]["id"], json!(alice.account));
    assert_eq!(doc["account"]["username"], "alice_user");
    let dev = &doc["devices"][0];
    assert_eq!(dev["id"], json!(alice.device));
    assert_eq!(dev["one_time_prekeys"], 4);
    assert_eq!(dev["queued_envelopes"], 1);
    assert_eq!(dev["push"]["platform"], "fcm");
    // Public keys are standard base64, byte for byte what the device uploaded.
    let ik = alice.store.get_identity_key_pair().await.expect("ik");
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(dev["identity_key"].as_str().expect("ik"))
            .expect("base64"),
        ik.identity_key().serialize().to_vec()
    );
    assert_eq!(doc["encrypted_backup"]["size_bytes"], 1005);
    assert_eq!(doc["sessions"].as_array().expect("sessions").len(), 1);

    // Nothing secret and nothing of Bob's.
    let text = doc.to_string();
    for (what, leak) in [
        ("the push token", push.clone()),
        ("message content", "SECRET MESSAGE".to_owned()),
        ("the sealed payload", secret_payload.clone()),
        ("the access token", alice.token.clone()),
        ("Bob's account id", bob.account.to_string()),
        ("Bob's device id", bob.device.to_string()),
    ] {
        assert!(!text.contains(&leak), "export contains {what}");
    }
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn s14_turn_credentials_are_short_lived_relay_only_and_anonymous() {
    let db = TestDb::new().await;
    let secret = "s14-turn-secret-for-tests-only-0123456789";
    let cfg = Config {
        database_url: Some(Secret::new(db.url.clone())),
        db_role: Some("auth_svc".into()),
        turn: Some(velochat_server::config::TurnConfig {
            uris: vec!["turns:media.example.org:5349?transport=tcp".into()],
            secret: Secret::new(secret),
            ttl: std::time::Duration::from_secs(600),
        }),
        ..Config::default()
    };
    let app = router(AppState::new(cfg).expect("state"));
    let alice = user(&db, "alice").await;

    let (st, body) = call(&app, "POST", "/v1/calls/turn", None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(body.get("ice_servers").is_none());

    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let (st, a) = call(&app, "POST", "/v1/calls/turn", Some(&alice.token), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(a["ice_transport_policy"], "relay");
    let exp = a["expires_at_unix"].as_u64().expect("expiry");
    assert!(
        (now + 590..=now + 610).contains(&exp),
        "expiry {exp} not ~10 min"
    );
    let s = &a["ice_servers"][0];
    assert_eq!(
        s["urls"],
        json!(["turns:media.example.org:5349?transport=tcp"])
    );
    let username = s["username"].as_str().expect("username");
    assert!(username.starts_with(&format!("{exp}:")));
    assert_eq!(
        s["credential"].as_str().expect("credential"),
        velochat_server::calls::credential(secret.as_bytes(), username)
    );

    // Nothing in the reply identifies the caller or reveals the secret.
    let text = a.to_string();
    for (what, leak) in [
        ("the account id", alice.account.to_string()),
        ("the device id", alice.device.to_string()),
        ("the access token", alice.token.clone()),
        ("the shared secret", secret.to_owned()),
    ] {
        assert!(!text.contains(&leak), "TURN reply contains {what}");
    }

    // A second request gets an unrelated username.
    let (_, b) = call(&app, "POST", "/v1/calls/turn", Some(&alice.token), None).await;
    assert_ne!(b["ice_servers"][0]["username"], s["username"]);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn s15_call_join_needs_the_call_secret_and_reveals_no_one() {
    let db = TestDb::new().await;
    let api_secret = "s15-livekit-secret-for-tests-only-012345";
    let cfg = Config {
        database_url: Some(Secret::new(db.url.clone())),
        db_role: Some("auth_svc".into()),
        livekit: Some(velochat_server::config::LivekitConfig {
            url: "wss://media.example.org".into(),
            api_key: "vckey".into(),
            api_secret: Secret::new(api_secret),
        }),
        ..Config::default()
    };
    let app = router(AppState::new(cfg).expect("state"));
    let alice = user(&db, "alice").await;
    let bob = user(&db, "bob").await;
    let mut call_secret = [0u8; 32];
    OsRng.try_fill_bytes(&mut call_secret).expect("rng");
    let body = json!({"call_secret": B64.encode(call_secret)});

    let (st, _) = call(&app, "POST", "/v1/calls/join", None, Some(body.clone())).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    for bad in [
        json!({"call_secret": "short"}),
        json!({"call_secret": B64.encode([1u8; 31])}),
        json!({}),
    ] {
        let (st, _) = call(
            &app,
            "POST",
            "/v1/calls/join",
            Some(&alice.token),
            Some(bad),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    let (st, a) = call(
        &app,
        "POST",
        "/v1/calls/join",
        Some(&alice.token),
        Some(body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_, b) = call(&app, "POST", "/v1/calls/join", Some(&bob.token), Some(body)).await;
    assert_eq!(a["url"], "wss://media.example.org");
    // Both members land in the same room, under unrelated identities.
    assert_eq!(a["room"], b["room"]);
    assert_eq!(
        a["room"].as_str().expect("room"),
        velochat_server::call_rooms::room_name(&call_secret)
    );
    assert_ne!(a["identity"], b["identity"]);

    // Someone without the secret gets a different room.
    let mut other = [0u8; 32];
    OsRng.try_fill_bytes(&mut other).expect("rng");
    let (_, c) = call(
        &app,
        "POST",
        "/v1/calls/join",
        Some(&bob.token),
        Some(json!({"call_secret": B64.encode(other)})),
    )
    .await;
    assert_ne!(c["room"], a["room"]);

    // The reply and the token name no account or device and hold no secret.
    let token_payload = String::from_utf8(
        B64.decode(
            a["token"]
                .as_str()
                .expect("token")
                .split('.')
                .nth(1)
                .expect("jwt"),
        )
        .expect("b64"),
    )
    .expect("utf8");
    let text = format!("{a}{token_payload}");
    for (what, leak) in [
        ("Alice's account id", alice.account.to_string()),
        ("Alice's device id", alice.device.to_string()),
        ("Alice's access token", alice.token.clone()),
        ("the call secret", B64.encode(call_secret)),
        ("the LiveKit API secret", api_secret.to_owned()),
    ] {
        assert!(!text.contains(&leak), "join reply contains {what}");
    }
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn s16_channels_are_public_labelled_and_moderated() {
    let db = TestDb::new().await;
    let cfg = Config {
        database_url: Some(Secret::new(db.url.clone())),
        db_role: Some("auth_svc".into()),
        channels_db_role: Some("channels_svc".into()),
        ..Config::default()
    };
    let app = router(AppState::new(cfg).expect("state"));
    let alice = user(&db, "alice").await;
    let bob = user(&db, "bob").await;
    let mona = user(&db, "mona").await;
    let mut c = PgConnection::connect(&db.url).await.expect("connect");
    sqlx::query("insert into channels.moderators (account_id) values ($1)")
        .bind(mona.account)
        .execute(&mut c)
        .await
        .expect("moderator");

    // Create, refuse a taken or malformed handle.
    let new = json!({"handle": "alice_news", "title": "Alice News", "about": "daily"});
    let (st, _) = call(&app, "POST", "/v1/channels", None, Some(new.clone())).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, ch) = call(
        &app,
        "POST",
        "/v1/channels",
        Some(&alice.token),
        Some(new.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(ch["e2ee"], false);
    let (st, err) = call(&app, "POST", "/v1/channels", Some(&bob.token), Some(new)).await;
    assert_eq!(
        (st, err["error"].clone()),
        (StatusCode::CONFLICT, json!("handle_taken"))
    );
    let (st, _) = call(
        &app,
        "POST",
        "/v1/channels",
        Some(&bob.token),
        Some(json!({"handle": "Bad Handle", "title": "x"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Alice publishes; Bob reads but cannot publish.
    let (st, p1) = call(
        &app,
        "POST",
        "/v1/channels/alice_news/posts",
        Some(&alice.token),
        Some(json!({"body": "hello readers"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = call(
        &app,
        "POST",
        "/v1/channels/alice_news/posts",
        Some(&bob.token),
        Some(json!({"body": "not mine"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, info) = call(
        &app,
        "GET",
        "/v1/channels/alice_news",
        Some(&bob.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        (info["title"].clone(), info["e2ee"].clone()),
        (json!("Alice News"), json!(false))
    );
    let (st, feed) = call(
        &app,
        "GET",
        "/v1/channels/alice_news/posts",
        Some(&bob.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(feed["e2ee"], false);
    assert_eq!(feed["posts"][0]["body"], "hello readers");
    assert_eq!(feed["posts"][0]["e2ee"], false);
    // Posts name no author.
    assert!(!feed.to_string().contains(&alice.account.to_string()));
    let (st, _) = call(
        &app,
        "GET",
        "/v1/channels/nobody_here/posts",
        Some(&bob.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Bob reports; only moderators see the queue, and without reporters.
    let post = p1["id"].as_str().expect("post id").to_owned();
    let (st, _) = call(
        &app,
        "POST",
        &format!("/v1/channel-posts/{post}/report"),
        Some(&bob.token),
        Some(json!({"reason": "spam"})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(
        &app,
        "POST",
        &format!("/v1/channel-posts/{post}/report"),
        Some(&bob.token),
        Some(json!({"reason": "because I said so"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(&app, "GET", "/v1/moderation/queue", Some(&bob.token), None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, q) = call(&app, "GET", "/v1/moderation/queue", Some(&mona.token), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(q["items"][0]["post_id"], json!(post));
    assert_eq!(q["items"][0]["reports"], 1);
    assert!(
        !q.to_string().contains(&bob.account.to_string()),
        "queue names the reporter"
    );

    // Bob cannot moderate; Mona removes the post and it disappears.
    let remove = json!({"action": "remove", "reason": "spam"});
    let path = format!("/v1/moderation/posts/{post}");
    let (st, _) = call(&app, "POST", &path, Some(&bob.token), Some(remove.clone())).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = call(
        &app,
        "POST",
        &path,
        Some(&mona.token),
        Some(json!({"action": "remove"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(&app, "POST", &path, Some(&mona.token), Some(remove)).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, feed) = call(
        &app,
        "GET",
        "/v1/channels/alice_news/posts",
        Some(&bob.token),
        None,
    )
    .await;
    assert_eq!(feed["posts"], json!([]));
    let (_, q) = call(&app, "GET", "/v1/moderation/queue", Some(&mona.token), None).await;
    assert_eq!(q["items"], json!([]));

    // Suspension hides the whole channel.
    let (_, p2) = call(
        &app,
        "POST",
        "/v1/channels/alice_news/posts",
        Some(&alice.token),
        Some(json!({"body": "second"})),
    )
    .await;
    let p2 = p2["id"].as_str().expect("id").to_owned();
    let (st, _) = call(
        &app,
        "POST",
        &format!("/v1/moderation/posts/{p2}"),
        Some(&mona.token),
        Some(json!({"action": "suspend", "reason": "illegal"})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(
        &app,
        "GET",
        "/v1/channels/alice_news",
        Some(&bob.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Alice's data export lists her channel; Bob's shows his one report.
    let (_, ea) = call(&app, "GET", "/v1/account/export", Some(&alice.token), None).await;
    assert_eq!(ea["channels"]["administered"][0]["handle"], "alice_news");
    let (_, eb) = call(&app, "GET", "/v1/account/export", Some(&bob.token), None).await;
    assert_eq!(eb["channels"]["reports_made"], 1);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn s17_communities_list_only_their_owners_channels() {
    let db = TestDb::new().await;
    let cfg = Config {
        database_url: Some(Secret::new(db.url.clone())),
        db_role: Some("auth_svc".into()),
        channels_db_role: Some("channels_svc".into()),
        ..Config::default()
    };
    let app = router(AppState::new(cfg).expect("state"));
    let alice = user(&db, "alice").await;
    let bob = user(&db, "bob").await;
    let mona = user(&db, "mona").await;
    let mut c = PgConnection::connect(&db.url).await.expect("connect");
    sqlx::query("insert into channels.moderators (account_id) values ($1)")
        .bind(mona.account)
        .execute(&mut c)
        .await
        .expect("moderator");
    for (who, handle) in [(&alice, "alice_news"), (&bob, "bob_daily")] {
        let (st, _) = call(
            &app,
            "POST",
            "/v1/channels",
            Some(&who.token),
            Some(json!({"handle": handle, "title": handle})),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
    }

    // Create; a taken or malformed handle is refused.
    let new = json!({"handle": "alice_town", "title": "Alice Town"});
    let (st, _) = call(&app, "POST", "/v1/communities", None, Some(new.clone())).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, made) = call(
        &app,
        "POST",
        "/v1/communities",
        Some(&alice.token),
        Some(new.clone()),
    )
    .await;
    assert_eq!(
        (st, made["e2ee"].clone()),
        (StatusCode::CREATED, json!(false))
    );
    let (st, _) = call(&app, "POST", "/v1/communities", Some(&bob.token), Some(new)).await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _) = call(
        &app,
        "POST",
        "/v1/communities",
        Some(&bob.token),
        Some(json!({"handle": "../town", "title": "x"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Alice lists her channel, not Bob's; Bob cannot list into hers.
    let mine = "/v1/communities/alice_town/channels/alice_news";
    let his = "/v1/communities/alice_town/channels/bob_daily";
    let (st, _) = call(&app, "PUT", mine, Some(&alice.token), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(&app, "PUT", his, Some(&alice.token), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(&app, "PUT", his, Some(&bob.token), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/communities/alice_town/channels/no_such_channel",
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Any signed-in account reads it, labelled as not end-to-end encrypted.
    let (st, info) = call(
        &app,
        "GET",
        "/v1/communities/alice_town",
        Some(&bob.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(info["e2ee"], false);
    assert_eq!(info["channels"][0]["handle"], "alice_news");
    assert_eq!(info["channels"][0]["e2ee"], false);
    assert_eq!(info["channels"].as_array().map(Vec::len), Some(1));
    assert!(
        !info.to_string().contains(&alice.account.to_string()),
        "names the owner"
    );

    // Bob cannot take Alice's channel out; Alice can.
    let (st, _) = call(&app, "DELETE", mine, Some(&bob.token), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(&app, "DELETE", mine, Some(&alice.token), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(&app, "PUT", mine, Some(&alice.token), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Only a moderator suspends, with a reason category; then it is gone.
    let path = "/v1/moderation/communities/alice_town";
    let (st, _) = call(
        &app,
        "POST",
        path,
        Some(&bob.token),
        Some(json!({"reason": "spam"})),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = call(
        &app,
        "POST",
        path,
        Some(&mona.token),
        Some(json!({"reason": "meh"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(
        &app,
        "POST",
        path,
        Some(&mona.token),
        Some(json!({"reason": "spam"})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(
        &app,
        "GET",
        "/v1/communities/alice_town",
        Some(&bob.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    // Its channel is still there on its own.
    let (st, _) = call(
        &app,
        "GET",
        "/v1/channels/alice_news",
        Some(&bob.token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Alice's export lists the community.
    let (_, ea) = call(&app, "GET", "/v1/account/export", Some(&alice.token), None).await;
    assert_eq!(
        ea["channels"]["communities_owned"][0]["handle"],
        "alice_town"
    );
    assert_eq!(ea["channels"]["communities_owned"][0]["channels"], 1);
    db.drop_db().await;
}
