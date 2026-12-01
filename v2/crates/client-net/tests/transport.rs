//! Transport behaviour against small stub servers (no database needed).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use velochat_client_net::{Client, Error, RetryPolicy, Session};

async fn serve(app: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(l, app).await.expect("serve") });
    format!("http://{addr}/")
}

fn fast() -> RetryPolicy {
    RetryPolicy {
        attempts: 4,
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(5),
    }
}

async fn signed_in(base: &str) -> Client {
    let c = Client::new(base).expect("client").with_retry(fast());
    c.restore(Session::new("a".repeat(43), "r".repeat(43)), &[7; 32])
        .await;
    c
}

#[test]
fn plain_http_only_for_loopback() {
    assert!(Client::new("http://example.org/").is_err());
    assert!(Client::new("ftp://127.0.0.1/").is_err());
    assert!(Client::new("http://127.0.0.1:8080/").is_ok());
    assert!(Client::new("https://example.org/").is_ok());
}

#[tokio::test]
async fn safe_requests_retry_on_5xx_then_succeed() {
    let hits = Arc::new(AtomicU32::new(0));
    let h = hits.clone();
    let app = Router::new().route(
        "/v1/keys/count",
        get(move || {
            let h = h.clone();
            async move {
                if h.fetch_add(1, Ordering::SeqCst) < 2 {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({"error": "unavailable"})),
                    )
                } else {
                    (
                        StatusCode::OK,
                        Json(json!({"one_time_prekeys": 3, "kyber_one_time_prekeys": 4})),
                    )
                }
            }
        }),
    );
    let c = signed_in(&serve(app).await).await;
    let counts = c.key_counts().await.expect("counts");
    assert_eq!(counts.one_time_prekeys, 3);
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn retries_are_bounded_and_rate_limit_is_reported() {
    let hits = Arc::new(AtomicU32::new(0));
    let h = hits.clone();
    let app = Router::new().route(
        "/v1/keys/count",
        get(move || {
            let h = h.clone();
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({"error": "rate_limited"})),
                )
            }
        }),
    );
    let c = signed_in(&serve(app).await).await;
    assert!(matches!(c.key_counts().await, Err(Error::RateLimited)));
    assert_eq!(hits.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn non_repeatable_requests_are_sent_once() {
    // Bundles consume one-time prekeys, so a 503 must not trigger a resend.
    let hits = Arc::new(AtomicU32::new(0));
    let h = hits.clone();
    let app = Router::new().route(
        "/v1/keys/bundles/{id}",
        get(move || {
            let h = h.clone();
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({"error": "unavailable"})),
                )
            }
        }),
    );
    let c = signed_in(&serve(app).await).await;
    let r = c.bundles(uuid::Uuid::new_v4()).await;
    assert!(matches!(r, Err(Error::Api { status: 503, .. })));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn refresh_failure_signs_out_and_is_not_retried() {
    let refreshes = Arc::new(AtomicU32::new(0));
    let r = refreshes.clone();
    let app = Router::new()
        .route(
            "/v1/session",
            get(|| async {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "unauthorized"})),
                )
            }),
        )
        .route(
            "/v1/session/refresh",
            post(move || {
                let r = r.clone();
                async move {
                    r.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({"error": "unauthorized"})),
                    )
                }
            }),
        );
    // Refresh tokens must be valid base64url to be hashed for the proof.
    let c = Client::new(&serve(app).await)
        .expect("client")
        .with_retry(fast());
    c.restore(Session::new("a".repeat(43), "A".repeat(43)), &[7; 32])
        .await;
    assert!(matches!(c.whoami().await, Err(Error::SignedOut)));
    assert_eq!(refreshes.load(Ordering::SeqCst), 1);
    assert!(!c.is_signed_in().await);
    assert!(matches!(c.whoami().await, Err(Error::SignedOut)));
}

#[tokio::test]
async fn invalid_inputs_are_rejected_before_sending() {
    let c = signed_in("http://127.0.0.1:9/").await;
    let out = [velochat_client_net::Outgoing {
        device_id: uuid::Uuid::new_v4(),
        payload: vec![1],
    }];
    assert!(matches!(
        c.send(uuid::Uuid::new_v4(), &[0; 8], &out).await,
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        c.send(uuid::Uuid::new_v4(), &[0; 16], &[]).await,
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        c.download_attachment("../etc").await,
        Err(Error::Invalid(_))
    ));
}

#[test]
fn session_debug_hides_tokens() {
    let s = Session::new("secret-access".into(), "secret-refresh".into());
    assert!(!format!("{s:?}").contains("secret"));
}
