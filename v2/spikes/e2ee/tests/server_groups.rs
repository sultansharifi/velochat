//! MLS groups through the real v2 server.
//!
//! Each device publishes an MLS signature key signed by its libsignal
//! identity key, plus KeyPackages, with `PUT /v1/mls/keys`. Alice claims
//! KeyPackages for Bob and Carol (two devices) with
//! `GET /v1/mls/key-packages/{account}`, verifies identity key -> MLS key ->
//! KeyPackage, builds the group and sends Welcome, commits and messages as
//! ordinary envelopes. A server that swaps KeyPackages or MLS keys is caught.
//!
//! Needs a disposable PostgreSQL 16:
//!   VELOCHAT_TEST_DATABASE_URL=postgresql://postgres@host:port/postgres \
//!     cargo test --test server_groups -- --ignored

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use http_body_util::BodyExt;
use libsignal_protocol::{IdentityKey, IdentityKeyPair};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::types::SignatureScheme;
use openmls_traits::OpenMlsProvider;
use rand::rngs::OsRng;
use rand::TryRngCore as _;
use serde_json::{json, Value};
use sqlx::{Connection, PgConnection};
use tower::ServiceExt;
use uuid::Uuid;
use velochat_server::app::{router, AppState};
use velochat_server::config::{Config, Secret};
use velochat_server::sessions::SessionStore;

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
/// Domain separation for the identity key's signature over the MLS key.
const VOUCH_CONTEXT: &[u8] = b"velochat-mls-signature-key-v1";

struct Ed(ed25519_dalek::SigningKey);
impl Signer for Ed {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        use ed25519_dalek::Signer as _;
        Ok(self.0.sign(payload).to_bytes().to_vec())
    }
    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

struct TestDb {
    admin_url: String,
    name: String,
    url: String,
}

impl TestDb {
    async fn new() -> Self {
        let admin_url =
            std::env::var("VELOCHAT_TEST_DATABASE_URL").expect("set VELOCHAT_TEST_DATABASE_URL");
        let name = format!("velochat_groups_{}", Uuid::new_v4().simple());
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

fn app(db: &TestDb) -> axum::Router {
    router(
        AppState::new(Config {
            database_url: Some(Secret::new(db.url.clone())),
            db_role: Some("auth_svc".into()),
            keys_db_role: Some("keys_svc".into()),
            delivery_db_role: Some("delivery_svc".into()),
            ..Config::default()
        })
        .expect("state"),
    )
}

async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    let body = match body {
        Some(v) => {
            b = b.header("content-type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let mut req = b.body(body).expect("req");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([10, 2, 2, 2], 5000))));
    let res = app.clone().oneshot(req).await.expect("call");
    let st = res.status();
    let bytes = res.into_body().collect().await.expect("body").to_bytes();
    (st, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// One device: server session, libsignal identity, MLS client.
struct Dev {
    account: Uuid,
    id: Uuid,
    number: i16,
    token: String,
    identity: IdentityKeyPair,
    provider: OpenMlsRustCrypto,
    signer: Ed,
    credential: CredentialWithKey,
    group: Option<MlsGroup>,
}

async fn new_account(db: &TestDb, name: &str) -> Uuid {
    let id = Uuid::new_v4();
    let mut c = PgConnection::connect(&db.url).await.expect("connect");
    sqlx::query("insert into identity.accounts (id, username) values ($1, $2)")
        .bind(id)
        .bind(format!("{name}_user"))
        .execute(&mut c)
        .await
        .expect("account");
    id
}

async fn new_device(db: &TestDb, account: Uuid) -> Dev {
    let mut r = OsRng.unwrap_err();
    let identity = IdentityKeyPair::generate(&mut r);
    let mut c = PgConnection::connect(&db.url).await.expect("connect");
    let (id, number): (Uuid, i16) = sqlx::query_as(
        "insert into devices.devices (account_id, identity_key, registration_id) values ($1, $2, 1) \
         returning id, device_number",
    )
    .bind(account)
    .bind(identity.identity_key().serialize().to_vec())
    .fetch_one(&mut c)
    .await
    .expect("device");
    let sessions = SessionStore::connect_lazy(&db.url, Some("auth_svc".into())).expect("pool");
    let token = sessions
        .start(account, id)
        .await
        .expect("session")
        .access
        .value;
    let signer = Ed(ed25519_dalek::SigningKey::generate(&mut rand_core06::OsRng));
    let credential = CredentialWithKey {
        // The leaf names (account, device number); clients check it.
        credential: BasicCredential::new(format!("{account}:{number}").into_bytes()).into(),
        signature_key: signer.0.verifying_key().to_bytes().to_vec().into(),
    };
    Dev {
        account,
        id,
        number,
        token,
        identity,
        provider: OpenMlsRustCrypto::default(),
        signer,
        credential,
        group: None,
    }
}

impl Dev {
    fn key_package(&self) -> Vec<u8> {
        KeyPackage::builder()
            .build(SUITE, &self.provider, &self.signer, self.credential.clone())
            .expect("kp")
            .key_package()
            .tls_serialize_detached()
            .expect("ser")
    }

    fn vouch(&self) -> (Vec<u8>, Vec<u8>) {
        let key = self.signer.0.verifying_key().to_bytes().to_vec();
        let mut msg = VOUCH_CONTEXT.to_vec();
        msg.extend_from_slice(&key);
        let sig = self
            .identity
            .private_key()
            .calculate_signature(&msg, &mut OsRng.unwrap_err())
            .expect("sig");
        (key, sig.to_vec())
    }

    async fn publish(&self, app: &axum::Router, n: usize) {
        let (key, sig) = self.vouch();
        let kps: Vec<String> = (0..n).map(|_| B64.encode(self.key_package())).collect();
        let (st, _) = call(
            app,
            "PUT",
            "/v1/mls/keys",
            &self.token,
            Some(json!({
            "signature_key": B64.encode(key), "signature": B64.encode(sig), "key_packages": kps})),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
    }

    fn mls_receive(&mut self, bytes: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let group = self.group.as_mut().ok_or("not in group")?;
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(|e| format!("{e:?}"))?;
        let pm = msg
            .try_into_protocol_message()
            .map_err(|e| format!("{e:?}"))?;
        let p = group
            .process_message(&self.provider, pm)
            .map_err(|e| format!("{e:?}"))?;
        match p.into_content() {
            ProcessedMessageContent::ApplicationMessage(a) => Ok(Some(a.into_bytes())),
            ProcessedMessageContent::StagedCommitMessage(c) => {
                group
                    .merge_staged_commit(&self.provider, *c)
                    .map_err(|e| format!("{e:?}"))?;
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}

/// What the app does with a claimed KeyPackage before adding it: identity
/// key vouches for the MLS key, the KeyPackage is signed by that key, and
/// its credential names the expected account and device.
fn verify_member(account: Uuid, m: &Value) -> Result<KeyPackage, String> {
    let d = |k: &str| {
        B64.decode(m[k].as_str().ok_or(k.to_string())?)
            .map_err(|e| e.to_string())
    };
    let ik = IdentityKey::decode(&d("identity_key")?).map_err(|e| e.to_string())?;
    let sig_key = d("signature_key")?;
    let mut msg = VOUCH_CONTEXT.to_vec();
    msg.extend_from_slice(&sig_key);
    if !ik.public_key().verify_signature(&msg, &d("signature")?) {
        return Err("identity key does not vouch for this MLS key".into());
    }
    let kp = KeyPackageIn::tls_deserialize_exact(d("key_package")?.as_slice())
        .map_err(|e| format!("{e:?}"))?
        .validate(
            OpenMlsRustCrypto::default().crypto(),
            ProtocolVersion::Mls10,
        )
        .map_err(|e| format!("{e:?}"))?;
    if kp.leaf_node().signature_key().as_slice() != sig_key.as_slice() {
        return Err("KeyPackage not signed by the vouched MLS key".into());
    }
    let want = format!("{account}:{}", m["device_number"]);
    if kp.leaf_node().credential().serialized_content() != want.as_bytes() {
        return Err("KeyPackage credential names another device".into());
    }
    Ok(kp)
}

/// Send the same MLS bytes to every device of each account (one envelope
/// each, as the delivery API requires).
async fn fan_out(app: &axum::Router, from: &Dev, to: &[&[&Dev]], bytes: &[u8]) {
    for devs in to {
        let msgs: Vec<Value> = devs
            .iter()
            .map(|d| json!({"device_id": d.id, "payload": B64.encode(bytes)}))
            .collect();
        let idem: [u8; 16] = rand::random();
        let (st, e) = call(
            app,
            "POST",
            "/v1/messages",
            &from.token,
            Some(json!({
            "recipient": devs[0].account, "idempotency_key": B64.encode(idem), "messages": msgs})),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT, "{e}");
    }
}

async fn inbox(app: &axum::Router, d: &Dev) -> Vec<Vec<u8>> {
    let (_, m) = call(app, "GET", "/v1/messages", &d.token, None).await;
    let msgs = m["messages"].as_array().expect("messages").clone();
    if !msgs.is_empty() {
        let ids: Vec<Value> = msgs.iter().map(|x| x["id"].clone()).collect();
        call(
            app,
            "POST",
            "/v1/messages/ack",
            &d.token,
            Some(json!({"ids": ids})),
        )
        .await;
    }
    msgs.iter()
        .map(|x| B64.decode(x["payload"].as_str().expect("p")).expect("b64"))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn m01_group_through_the_server() {
    let db = TestDb::new().await;
    let app = app(&db);
    let a = new_account(&db, "alice").await;
    let b = new_account(&db, "bob").await;
    let c = new_account(&db, "carol").await;
    let e = new_account(&db, "eve").await;
    let mut alice = new_device(&db, a).await;
    let mut bob = new_device(&db, b).await;
    let mut carol1 = new_device(&db, c).await;
    let mut carol2 = new_device(&db, c).await;
    let eve = new_device(&db, e).await;
    for d in [&bob, &carol1, &carol2, &eve] {
        d.publish(&app, 2).await;
    }
    let (_, n) = call(&app, "GET", "/v1/mls/keys/count", &bob.token, None).await;
    assert_eq!(n["key_packages"], 2);

    // Claim and verify KeyPackages for Bob and both of Carol's devices.
    let mut kps = Vec::new();
    for acct in [b, c] {
        let (st, r) = call(
            &app,
            "GET",
            &format!("/v1/mls/key-packages/{acct}"),
            &alice.token,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        for m in r["devices"].as_array().expect("devices") {
            kps.push(verify_member(acct, m).expect("verified"));
        }
    }
    assert_eq!(kps.len(), 3);
    let (_, n) = call(&app, "GET", "/v1/mls/keys/count", &bob.token, None).await;
    assert_eq!(n["key_packages"], 1, "claim consumed one KeyPackage");

    // A server that swaps in Eve's KeyPackage, or Eve's key and KeyPackage, is caught.
    let (_, eve_r) = call(
        &app,
        "GET",
        &format!("/v1/mls/key-packages/{e}"),
        &alice.token,
        None,
    )
    .await;
    let (_, bob_r) = call(
        &app,
        "GET",
        &format!("/v1/mls/key-packages/{b}"),
        &alice.token,
        None,
    )
    .await;
    let mut swapped = bob_r["devices"][0].clone();
    swapped["key_package"] = eve_r["devices"][0]["key_package"].clone();
    assert!(verify_member(b, &swapped)
        .unwrap_err()
        .contains("not signed by the vouched"));
    swapped["signature_key"] = eve_r["devices"][0]["signature_key"].clone();
    assert!(verify_member(b, &swapped)
        .unwrap_err()
        .contains("does not vouch"));
    swapped["signature"] = eve_r["devices"][0]["signature"].clone();
    assert!(
        verify_member(b, &swapped)
            .unwrap_err()
            .contains("does not vouch"),
        "eve's vouch is under eve's identity key"
    );
    let mut renamed = eve_r["devices"][0].clone();
    renamed["device_number"] = json!(5);
    assert!(verify_member(e, &renamed)
        .unwrap_err()
        .contains("another device"));

    // Alice builds the group and sends the Welcome as envelopes.
    let cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build();
    let mut group = MlsGroup::new(
        &alice.provider,
        &alice.signer,
        &cfg,
        alice.credential.clone(),
    )
    .expect("group");
    let (_commit, welcome, _) = group
        .add_members(&alice.provider, &alice.signer, &kps)
        .expect("add");
    group.merge_pending_commit(&alice.provider).expect("merge");
    alice.group = Some(group);
    let welcome = welcome.tls_serialize_detached().expect("ser");
    fan_out(&app, &alice, &[&[&bob], &[&carol1, &carol2]], &welcome).await;
    let join = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build();
    for d in [&mut bob, &mut carol1, &mut carol2] {
        let w = inbox(&app, d).await;
        assert_eq!(w.len(), 1);
        let MlsMessageBodyIn::Welcome(w) = MlsMessageIn::tls_deserialize_exact(w[0].as_slice())
            .expect("de")
            .extract()
        else {
            panic!("expected welcome")
        };
        let staged = StagedWelcome::new_from_welcome(&d.provider, &join, w, None).expect("staged");
        d.group = Some(staged.into_group(&d.provider).expect("join"));
    }

    // A group message reaches all four leaves; the server holds ciphertext only.
    let msg = alice
        .group
        .as_mut()
        .expect("g")
        .create_message(&alice.provider, &alice.signer, b"group vault 9931")
        .expect("msg");
    let msg = msg.tls_serialize_detached().expect("ser");
    fan_out(&app, &alice, &[&[&bob], &[&carol1, &carol2]], &msg).await;
    let mut conn = PgConnection::connect(&db.url).await.expect("connect");
    let stored: Vec<Vec<u8>> = sqlx::query_scalar("select payload from delivery.envelopes")
        .fetch_all(&mut conn)
        .await
        .expect("rows");
    assert_eq!(stored.len(), 3);
    for p in &stored {
        assert!(!p.windows(4).any(|w| w == b"9931"), "plaintext on server");
        assert!(
            !p.windows(36).any(|w| w == a.to_string().as_bytes()),
            "sender id on server"
        );
    }
    for d in [&mut bob, &mut carol1, &mut carol2] {
        let m = inbox(&app, d).await;
        assert_eq!(
            d.mls_receive(&m[0]).expect("decrypt").as_deref(),
            Some(&b"group vault 9931"[..])
        );
    }

    // Alice removes both of Carol's devices; Carol can no longer read.
    let g = alice.group.as_mut().expect("g");
    let carol_leaves: Vec<LeafNodeIndex> = g
        .members()
        .filter(|m| {
            m.credential
                .serialized_content()
                .starts_with(c.to_string().as_bytes())
        })
        .map(|m| m.index)
        .collect();
    assert_eq!(carol_leaves.len(), 2);
    let (commit, _, _) = g
        .remove_members(&alice.provider, &alice.signer, &carol_leaves)
        .expect("remove");
    g.merge_pending_commit(&alice.provider).expect("merge");
    let commit = commit.tls_serialize_detached().expect("ser");
    fan_out(&app, &alice, &[&[&bob], &[&carol1, &carol2]], &commit).await;
    for d in [&mut bob, &mut carol1, &mut carol2] {
        let m = inbox(&app, d).await;
        d.mls_receive(&m[0]).expect("commit");
    }
    let after = alice
        .group
        .as_mut()
        .expect("g")
        .create_message(&alice.provider, &alice.signer, b"after carol left")
        .expect("msg");
    let after = after.tls_serialize_detached().expect("ser");
    assert_eq!(
        bob.mls_receive(&after).expect("bob").as_deref(),
        Some(&b"after carol left"[..])
    );
    assert!(
        carol1.mls_receive(&after).is_err(),
        "removed device decrypted"
    );
    assert!(
        carol2.mls_receive(&after).is_err(),
        "removed device decrypted"
    );
    let _ = (alice.number, eve.number);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn m02_directory_rules() {
    let db = TestDb::new().await;
    let app = app(&db);
    let a = new_account(&db, "alice").await;
    let b = new_account(&db, "bob").await;
    let alice = new_device(&db, a).await;
    let bob = new_device(&db, b).await;
    let kp = B64.encode(bob.key_package());
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/mls/keys",
        &bob.token,
        Some(json!({"key_packages": [kp]})),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "KeyPackages before a vouched key"
    );
    let (key, _) = bob.vouch();
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/mls/keys",
        &bob.token,
        Some(json!({"signature_key": B64.encode(&key)})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "key without signature");
    let too_many: Vec<String> = (0..51).map(|_| kp.clone()).collect();
    let (st, _) = call(
        &app,
        "PUT",
        "/v1/mls/keys",
        &bob.token,
        Some(json!({"key_packages": too_many})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(
        &app,
        "GET",
        &format!("/v1/mls/key-packages/{b}"),
        &alice.token,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "nothing published yet");
    let (st, _) = call(
        &app,
        "GET",
        &format!("/v1/mls/key-packages/{b}"),
        "not-a-token",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    bob.publish(&app, 1).await;
    let (st, r) = call(
        &app,
        "GET",
        &format!("/v1/mls/key-packages/{b}"),
        &alice.token,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(r["devices"][0]["device_number"], 1);
    verify_member(b, &r["devices"][0]).expect("verified");
    db.drop_db().await;
}
