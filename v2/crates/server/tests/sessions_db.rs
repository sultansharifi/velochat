//! Session tests against a real PostgreSQL database.
//!
//! These need a disposable PostgreSQL 16 server and are `#[ignore]`d by
//! default so `cargo test` works offline. Run them with:
//!   VELOCHAT_TEST_DATABASE_URL=postgresql://postgres@host:port/postgres \
//!     cargo test -- --ignored
//! Each test creates and drops its own database. Never point this at
//! production. The service connection runs as role `auth_svc` to prove its
//! grants are sufficient.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use sqlx::{Connection, PgConnection};
use tower::ServiceExt;
use uuid::Uuid;
use velochat_server::app::{router, AppState};
use velochat_server::config::Config;
use velochat_server::sessions::{RefreshOutcome, SessionStore, StoreError};
use velochat_server::{pop, tokens};

struct TestDb {
    admin_url: String,
    name: String,
    url: String,
}

impl TestDb {
    async fn new() -> Self {
        let admin_url = std::env::var("VELOCHAT_TEST_DATABASE_URL")
            .expect("set VELOCHAT_TEST_DATABASE_URL to a disposable PostgreSQL server");
        let name = format!("velochat_rs_{}", Uuid::new_v4().simple());
        let mut admin = PgConnection::connect(&admin_url).await.unwrap();
        sqlx::raw_sql(&format!("create database {name}"))
            .execute(&mut admin)
            .await
            .unwrap();
        let (base, _) = admin_url.rsplit_once('/').unwrap();
        let url = format!("{base}/{name}");
        let mut conn = PgConnection::connect(&url).await.unwrap();
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../db/migrations");
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "sql"))
            .collect();
        files.sort();
        for f in files {
            let sql = std::fs::read_to_string(&f).unwrap();
            sqlx::raw_sql(&sql).execute(&mut conn).await.unwrap();
        }
        Self {
            admin_url,
            name,
            url,
        }
    }

    async fn admin(&self) -> PgConnection {
        PgConnection::connect(&self.url).await.unwrap()
    }

    /// Insert an account with one device; returns (account, device).
    async fn account_with_device(&self) -> (Uuid, Uuid) {
        let mut c = self.admin().await;
        let acct = Uuid::new_v4();
        let dev = Uuid::new_v4();
        sqlx::query("insert into identity.accounts (id) values ($1)")
            .bind(acct)
            .execute(&mut c)
            .await
            .unwrap();
        sqlx::query(
            "insert into devices.devices (id, account_id, identity_key, registration_id, auth_key) \
             values ($1, $2, $3, 1, $4)",
        )
        .bind(dev)
        .bind(acct)
        .bind(vec![7u8; 33])
        .bind(device_key(dev).verifying_key().as_bytes().to_vec())
        .execute(&mut c)
        .await
        .unwrap();
        (acct, dev)
    }

    fn store(&self) -> SessionStore {
        SessionStore::connect_lazy(&self.url, Some("auth_svc".into())).unwrap()
    }

    async fn drop_db(self) {
        let mut admin = PgConnection::connect(&self.admin_url).await.unwrap();
        sqlx::raw_sql(&format!(
            "drop database if exists {} with (force)",
            self.name
        ))
        .execute(&mut admin)
        .await
        .unwrap();
    }
}

/// Deterministic per-device Ed25519 key for tests (real devices keep theirs
/// in the platform keystore).
fn device_key(dev: Uuid) -> SigningKey {
    let seed: [u8; 32] = Sha256::digest(dev.as_bytes()).into();
    SigningKey::from_bytes(&seed)
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Refresh request body signed by `signer` at time `ts`.
fn signed(refresh: &str, signer: &SigningKey, ts: u64) -> serde_json::Value {
    let hash = tokens::hash_presented(refresh).unwrap();
    let sig = signer.sign(&pop::refresh_message(&hash, ts));
    serde_json::json!({
        "refresh_token": refresh,
        "timestamp": ts,
        "signature": URL_SAFE_NO_PAD.encode(sig.to_bytes()),
    })
}

fn app(store: SessionStore) -> Router {
    router(AppState::with_sessions(Config::default(), Some(store)))
}

fn req(
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    body: Option<serde_json::Value>,
) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = bearer {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    let body = match body {
        Some(v) => {
            b = b.header("content-type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let mut r = b.body(body).unwrap();
    r.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 40000))));
    r
}

async fn json(res: axum::response::Response) -> serde_json::Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn full_session_lifecycle_over_http() {
    let db = TestDb::new().await;
    let (acct, dev) = db.account_with_device().await;
    let store = db.store();
    let first = store.start(acct, dev).await.unwrap();
    let app = app(store);

    // whoami with the access token
    let res = app
        .clone()
        .oneshot(req("GET", "/v1/session", Some(&first.access.value), None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json(res).await;
    assert_eq!(body["device_id"], dev.to_string());
    assert_eq!(body["account_id"], acct.to_string());

    // refresh rotates both tokens
    let res = app
        .clone()
        .oneshot(req(
            "POST",
            "/v1/session/refresh",
            None,
            Some(signed(&first.refresh.value, &device_key(dev), now())),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let pair = json(res).await;
    let access2 = pair["access_token"].as_str().unwrap().to_owned();
    let refresh2 = pair["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(pair["expires_in"], 900);
    assert_ne!(access2, first.access.value);

    // the old access token no longer works, the new one does
    let res = app
        .clone()
        .oneshot(req("GET", "/v1/session", Some(&first.access.value), None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(res.headers()["www-authenticate"], "Bearer");
    let res = app
        .clone()
        .oneshot(req("GET", "/v1/session", Some(&access2), None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // replaying the first refresh token is detected and kills the family
    let res = app
        .clone()
        .oneshot(req(
            "POST",
            "/v1/session/refresh",
            None,
            Some(signed(&first.refresh.value, &device_key(dev), now())),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(json(res).await["error"], "invalid_token");
    let res = app
        .clone()
        .oneshot(req("GET", "/v1/session", Some(&access2), None))
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::UNAUTHORIZED,
        "live access token revoked"
    );
    let res = app
        .clone()
        .oneshot(req(
            "POST",
            "/v1/session/refresh",
            None,
            Some(signed(&refresh2, &device_key(dev), now())),
        ))
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::UNAUTHORIZED,
        "family stays revoked"
    );

    // the reuse was written to the audit log
    let mut c = db.admin().await;
    let n: i64 = sqlx::query_scalar(
        "select count(*) from audit.events where event_type = 'session.refresh_reuse'",
    )
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(n, 1);
    let broken: Option<i64> = sqlx::query_scalar("select audit.verify_chain()")
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(broken, None);
    drop(c);
    db.drop_db().await;
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn logout_and_logout_all() {
    let db = TestDb::new().await;
    let (acct, dev) = db.account_with_device().await;
    let store = db.store();
    let a = store.start(acct, dev).await.unwrap();
    let b = store.start(acct, dev).await.unwrap();
    let c = store.start(acct, dev).await.unwrap();
    let app = app(store.clone());

    let res = app
        .clone()
        .oneshot(req(
            "POST",
            "/v1/session/logout",
            Some(&a.access.value),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let res = app
        .clone()
        .oneshot(req("GET", "/v1/session", Some(&a.access.value), None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let (outcome, _) = store
        .refresh(tokens::hash_presented(&a.refresh.value).unwrap())
        .await
        .unwrap();
    assert_eq!(
        outcome,
        RefreshOutcome::Revoked,
        "logged-out refresh is dead"
    );

    // b still works until logout-all
    let res = app
        .clone()
        .oneshot(req("GET", "/v1/session", Some(&b.access.value), None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = app
        .clone()
        .oneshot(req(
            "POST",
            "/v1/session/logout-all",
            Some(&b.access.value),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    for t in [&b.access.value, &c.access.value] {
        let res = app
            .clone()
            .oneshot(req("GET", "/v1/session", Some(t), None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    db.drop_db().await;
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn session_cannot_start_for_someone_elses_device() {
    let db = TestDb::new().await;
    let (acct_a, _) = db.account_with_device().await;
    let (_, dev_b) = db.account_with_device().await;
    let err = db.store().start(acct_a, dev_b).await.err().unwrap();
    assert!(matches!(err, StoreError::DeviceInactive), "{err:?}");
    db.drop_db().await;
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn database_holds_only_token_hashes() {
    let db = TestDb::new().await;
    let (acct, dev) = db.account_with_device().await;
    let pair = db.store().start(acct, dev).await.unwrap();
    let mut c = db.admin().await;
    let stored: Vec<Vec<u8>> = sqlx::query_scalar(
        "select token_hash from auth.access_tokens union all select token_hash from auth.refresh_tokens",
    )
    .fetch_all(&mut c)
    .await
    .unwrap();
    assert_eq!(stored.len(), 2);
    for raw in [&pair.access.value, &pair.refresh.value] {
        assert!(!stored.iter().any(|h| h == raw.as_bytes()));
        let h = tokens::hash_presented(raw).unwrap();
        assert!(stored.iter().any(|s| s[..] == h.0[..]));
    }
    drop(c);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn concurrent_refresh_with_same_token_never_yields_two_sessions() {
    let db = TestDb::new().await;
    let (acct, dev) = db.account_with_device().await;
    let store = db.store();
    for _ in 0..10 {
        let pair = store.start(acct, dev).await.unwrap();
        let h = tokens::hash_presented(&pair.refresh.value).unwrap();
        let (s1, s2) = (store.clone(), store.clone());
        let (a, b) = tokio::join!(
            tokio::spawn(async move { s1.refresh(h).await.unwrap().0 }),
            tokio::spawn(async move { s2.refresh(h).await.unwrap().0 })
        );
        let mut got = [a.unwrap(), b.unwrap()];
        got.sort_by_key(|o| format!("{o:?}"));
        assert_eq!(got, [RefreshOutcome::Reused, RefreshOutcome::Rotated]);
    }
    db.drop_db().await;
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn refresh_requires_the_device_key() {
    let db = TestDb::new().await;
    let (acct, dev) = db.account_with_device().await;
    let store = db.store();
    let pair = store.start(acct, dev).await.unwrap();
    let app = app(store);
    let refresh = |body: serde_json::Value| {
        let app = app.clone();
        async move {
            app.oneshot(req("POST", "/v1/session/refresh", None, Some(body)))
                .await
                .unwrap()
                .status()
        }
    };

    // Stolen token, attacker's own key: refused.
    let attacker = SigningKey::from_bytes(&[42; 32]);
    assert_eq!(
        refresh(signed(&pair.refresh.value, &attacker, now())).await,
        StatusCode::UNAUTHORIZED
    );
    // Right key, stale or future timestamp: refused.
    let k = device_key(dev);
    assert_eq!(
        refresh(signed(&pair.refresh.value, &k, now() - 600)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh(signed(&pair.refresh.value, &k, now() + 600)).await,
        StatusCode::UNAUTHORIZED
    );
    // No signature at all: malformed request.
    assert_eq!(
        refresh(serde_json::json!({ "refresh_token": pair.refresh.value })).await,
        StatusCode::BAD_REQUEST
    );
    // Failed attempts did not burn the token: the real device still refreshes.
    assert_eq!(
        refresh(signed(&pair.refresh.value, &k, now())).await,
        StatusCode::OK
    );

    let mut c = db.admin().await;
    let n: i64 = sqlx::query_scalar(
        "select count(*) from audit.events where event_type = 'session.refresh_bad_proof'",
    )
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(n, 1, "bad signature is audited");
    drop(c);
    db.drop_db().await;
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_DATABASE_URL"]
async fn device_without_auth_key_cannot_refresh() {
    let db = TestDb::new().await;
    let (acct, dev) = db.account_with_device().await;
    let mut c = db.admin().await;
    sqlx::query("update devices.devices set auth_key = null where id = $1")
        .bind(dev)
        .execute(&mut c)
        .await
        .unwrap();
    drop(c);
    let store = db.store();
    let pair = store.start(acct, dev).await.unwrap();
    let res = app(store)
        .oneshot(req(
            "POST",
            "/v1/session/refresh",
            None,
            Some(signed(&pair.refresh.value, &device_key(dev), now())),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "fails closed");
    db.drop_db().await;
}
