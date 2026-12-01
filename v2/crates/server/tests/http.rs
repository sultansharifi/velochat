//! End-to-end tests of the hardened HTTP stack (router + middleware),
//! driven in-process with `tower::ServiceExt::oneshot`.
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use tower::ServiceExt;
use velochat_server::app::{router, AppState};
use velochat_server::config::Config;

fn app_with(cfg: Config) -> Router {
    router(AppState::with_sessions(cfg, None))
}

fn req(method: &str, uri: &str, body: Body, peer: [u8; 4]) -> Request<Body> {
    let mut r = Request::builder()
        .method(method)
        .uri(uri)
        .body(body)
        .unwrap();
    r.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((peer, 40000))));
    r
}

async fn json(res: axum::response::Response) -> serde_json::Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn healthz_ok_with_security_headers_and_request_id() {
    let res = app_with(Config::default())
        .oneshot(req("GET", "/healthz", Body::empty(), [10, 0, 0, 1]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let h = res.headers();
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["x-frame-options"], "DENY");
    assert_eq!(h["referrer-policy"], "no-referrer");
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(h["cross-origin-resource-policy"], "same-origin");
    assert!(h["strict-transport-security"]
        .to_str()
        .unwrap()
        .starts_with("max-age="));
    assert_eq!(
        h["content-security-policy"],
        "default-src 'none'; frame-ancestors 'none'"
    );
    assert!(!h["x-request-id"].is_empty());
    assert_eq!(json(res).await["status"], "ok");
}

#[tokio::test]
async fn client_supplied_request_id_is_propagated() {
    let mut r = req("GET", "/healthz", Body::empty(), [10, 0, 0, 1]);
    r.headers_mut()
        .insert("x-request-id", "abc-123".parse().unwrap());
    let res = app_with(Config::default()).oneshot(r).await.unwrap();
    assert_eq!(res.headers()["x-request-id"], "abc-123");
}

#[tokio::test]
async fn unknown_route_is_json_404_with_headers() {
    let res = app_with(Config::default())
        .oneshot(req("GET", "/nope", Body::empty(), [10, 0, 0, 1]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert_eq!(res.headers()["x-content-type-options"], "nosniff");
    assert_eq!(json(res).await["error"], "not_found");
}

#[tokio::test]
async fn oversized_body_is_rejected_with_413_json() {
    let cfg = Config {
        max_body_bytes: 1024,
        ..Config::default()
    };
    let mut r = req(
        "POST",
        "/healthz",
        Body::from(vec![b'a'; 4096]),
        [10, 0, 0, 1],
    );
    r.headers_mut()
        .insert("content-length", "4096".parse().unwrap());
    let res = app_with(cfg).oneshot(r).await.unwrap();
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(res.headers().contains_key("x-request-id"));
    assert_eq!(json(res).await["error"], "payload_too_large");
}

#[tokio::test]
async fn rate_limit_returns_429_per_client_ip() {
    let cfg = Config {
        rate_limit_per_minute: 3,
        ..Config::default()
    };
    let app = app_with(cfg);
    for _ in 0..3 {
        let res = app
            .clone()
            .oneshot(req("GET", "/healthz", Body::empty(), [10, 0, 0, 7]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }
    let res = app
        .clone()
        .oneshot(req("GET", "/healthz", Body::empty(), [10, 0, 0, 7]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(res.headers()["x-frame-options"], "DENY");
    assert_eq!(json(res).await["error"], "rate_limited");

    // A different client is unaffected.
    let res = app
        .oneshot(req("GET", "/healthz", Body::empty(), [10, 0, 0, 8]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn spoofed_forwarded_for_does_not_evade_rate_limit() {
    let cfg = Config {
        rate_limit_per_minute: 1,
        ..Config::default()
    };
    let app = app_with(cfg);
    for (i, expected) in [(1u8, StatusCode::OK), (2, StatusCode::TOO_MANY_REQUESTS)] {
        let mut r = req("GET", "/healthz", Body::empty(), [10, 0, 0, 9]);
        r.headers_mut()
            .insert("x-forwarded-for", format!("1.1.1.{i}").parse().unwrap());
        let res = app.clone().oneshot(r).await.unwrap();
        assert_eq!(res.status(), expected);
    }
}

#[tokio::test]
async fn request_without_peer_address_fails_closed() {
    let r = Request::builder()
        .uri("/healthz")
        .body(Body::empty())
        .unwrap();
    let res = app_with(Config::default()).oneshot(r).await.unwrap();
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(json(res).await["error"], "internal_error");
}

#[tokio::test]
async fn session_routes_answer_503_without_database() {
    let res = app_with(Config::default())
        .oneshot(req("GET", "/v1/session", Body::empty(), [10, 0, 0, 1]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(json(res).await["error"], "unavailable");
}

#[tokio::test]
async fn malformed_refresh_body_is_400_not_500() {
    let cfg = Config::default();
    let store = velochat_server::sessions::SessionStore::connect_lazy(
        "postgres://nobody@127.0.0.1:1/none",
        None,
    )
    .unwrap();
    let app = router(AppState::with_sessions(cfg, Some(store)));
    let mut r = req(
        "POST",
        "/v1/session/refresh",
        Body::from("{\"refresh_token\": 5, \"extra\": true}"),
        [10, 0, 0, 1],
    );
    r.headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    let res = app.clone().oneshot(r).await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // A well-formed but bogus token is rejected before any DB access.
    let mut r = req(
        "POST",
        "/v1/session/refresh",
        Body::from("{\"refresh_token\": \"not-a-token\", \"timestamp\": 1, \"signature\": \"x\"}"),
        [10, 0, 0, 1],
    );
    r.headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    let res = app.clone().oneshot(r).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Missing or malformed bearer header is 401, also without DB access.
    let res = app
        .oneshot(req("GET", "/v1/session", Body::empty(), [10, 0, 0, 1]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn passkey_routes_are_unavailable_without_configuration() {
    for path in [
        "/v1/register/start",
        "/v1/register/finish",
        "/v1/login/start",
        "/v1/login/finish",
        "/v1/account/delete/start",
        "/v1/account/delete/finish",
    ] {
        let res = app_with(Config::default())
            .oneshot(req(
                "POST",
                path,
                Body::from(r#"{"username":"alice"}"#),
                [10, 0, 0, 9],
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert_eq!(json(res).await["error"], "unavailable");
    }
}

#[tokio::test]
async fn turn_credentials_need_configuration_and_a_session() {
    // No relay configured: 503, before any authentication.
    let res = app_with(Config::default())
        .oneshot(req("POST", "/v1/calls/turn", Body::empty(), [10, 0, 0, 7]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Configured: no credentials without a valid bearer token.
    let cfg = Config {
        turn: Some(velochat_server::config::TurnConfig {
            uris: vec!["turns:media.example.org:5349".into()],
            secret: velochat_server::config::Secret::new("t".repeat(32)),
            ttl: std::time::Duration::from_secs(600),
        }),
        ..Config::default()
    };
    let store = velochat_server::sessions::SessionStore::connect_lazy(
        "postgres://nobody@127.0.0.1:1/none",
        None,
    )
    .unwrap();
    let app = router(AppState::with_sessions(cfg, Some(store)));
    let res = app
        .oneshot(req("POST", "/v1/calls/turn", Body::empty(), [10, 0, 0, 7]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert!(json(res).await.get("ice_servers").is_none());
}

#[tokio::test]
async fn call_join_needs_livekit_configuration() {
    let mut r = req(
        "POST",
        "/v1/calls/join",
        Body::from(r#"{"call_secret":"AAAA"}"#),
        [10, 0, 0, 8],
    );
    r.headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    let res = app_with(Config::default()).oneshot(r).await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn channel_routes_answer_503_without_database() {
    for (method, path) in [
        ("GET", "/v1/channels/olga_news"),
        ("GET", "/v1/channels/olga_news/posts"),
        ("GET", "/v1/moderation/queue"),
        ("GET", "/v1/communities/olga_town"),
    ] {
        let res = app_with(Config::default())
            .oneshot(req(method, path, Body::empty(), [10, 0, 0, 6]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
    }
}

fn cors_app() -> Router {
    let cfg = Config {
        allowed_origins: vec!["https://app.example.org".parse().unwrap()],
        ..Config::default()
    };
    app_with(cfg)
}

fn preflight(origin: &str) -> Request<Body> {
    let mut r = req("OPTIONS", "/v1/session", Body::empty(), [10, 0, 0, 20]);
    let h = r.headers_mut();
    h.insert("origin", origin.parse().unwrap());
    h.insert("access-control-request-method", "GET".parse().unwrap());
    h.insert(
        "access-control-request-headers",
        "authorization".parse().unwrap(),
    );
    r
}

#[tokio::test]
async fn cors_preflight_allows_only_configured_origin() {
    let ok = cors_app()
        .oneshot(preflight("https://app.example.org"))
        .await
        .unwrap();
    let h = ok.headers();
    assert_eq!(h["access-control-allow-origin"], "https://app.example.org");
    assert!(h["access-control-allow-headers"]
        .to_str()
        .unwrap()
        .contains("authorization"));
    assert!(h.get("access-control-allow-credentials").is_none());

    let bad = cors_app()
        .oneshot(preflight("https://evil.example"))
        .await
        .unwrap();
    assert!(bad.headers().get("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn no_cors_headers_when_no_origins_configured() {
    let res = app_with(Config::default())
        .oneshot(preflight("https://app.example.org"))
        .await
        .unwrap();
    assert!(res.headers().get("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn cors_headers_on_actual_response_for_allowed_origin() {
    let mut r = req("GET", "/healthz", Body::empty(), [10, 0, 0, 21]);
    r.headers_mut()
        .insert("origin", "https://app.example.org".parse().unwrap());
    let res = cors_app().oneshot(r).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()["access-control-allow-origin"],
        "https://app.example.org"
    );
    assert!(res.headers()["access-control-expose-headers"]
        .to_str()
        .unwrap()
        .contains("x-request-id"));
}

#[tokio::test]
async fn attachments_unconfigured_503_download_is_anonymous_and_uniform_404() {
    let res = app_with(Config::default())
        .oneshot(req(
            "GET",
            "/v1/attachments/0123456789abcdef0123456789abcdef",
            Body::empty(),
            [10, 0, 0, 1],
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);

    let dir = tempfile::tempdir().unwrap();
    let app = app_with(Config {
        attachment_dir: Some(dir.path().to_path_buf()),
        ..Config::default()
    });
    let id = "0123456789abcdef0123456789abcdef";
    let blob = vec![9u8; velochat_attachment::padded_len(70_000) + 28];
    std::fs::write(dir.path().join(id), &blob).unwrap();
    let res = app
        .clone()
        .oneshot(req(
            "GET",
            &format!("/v1/attachments/{id}"),
            Body::empty(),
            [10, 0, 0, 1],
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "application/octet-stream");
    assert_eq!(res.headers()["cache-control"], "no-store");
    let got = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(got.as_ref(), blob.as_slice());
    for bad in [
        "ffffffffffffffffffffffffffffffff",
        "..%2F..%2Fetc%2Fpasswd",
        "x",
    ] {
        let res = app
            .clone()
            .oneshot(req(
                "GET",
                &format!("/v1/attachments/{bad}"),
                Body::empty(),
                [10, 0, 0, 1],
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{bad}");
        assert_eq!(json(res).await["error"], "not_found");
    }
    // Upload needs an account; without a session store it is unavailable,
    // never accepted anonymously.
    let res = app
        .oneshot(req(
            "POST",
            "/v1/attachments",
            Body::from(blob),
            [10, 0, 0, 1],
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
}
