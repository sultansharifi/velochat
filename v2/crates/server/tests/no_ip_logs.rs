//! Zero-access metadata: the server's logs never contain the client's IP.
//! Kept in its own test binary because tracing caches per-callsite interest
//! globally: a parallel test running without a subscriber could otherwise
//! make these callsites silent and the check would pass vacuously (the test
//! also asserts that something was logged).
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use tower::ServiceExt;
use velochat_server::app::{router, AppState};
use velochat_server::config::Config;

fn req(uri: &str, peer: [u8; 4]) -> Request<Body> {
    let mut r = Request::builder().uri(uri).body(Body::empty()).unwrap();
    r.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((peer, 40000))));
    r
}

/// Zero-access metadata: nothing the server logs may contain the client's IP
/// address (peer or forwarded), a query string or a bearer token, even at
/// TRACE level and on error paths.
#[tokio::test]
async fn logs_never_contain_client_ip_query_or_token() {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let buf = Buf::default();
    let sink = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || sink.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let cfg = Config {
        rate_limit_per_minute: 2,
        trusted_proxies: vec!["203.0.113.77".parse().unwrap()],
        ..Config::default()
    };
    let app = router(AppState::with_sessions(cfg, None));
    let peer = [203, 0, 113, 77];
    for uri in [
        "/healthz?token=leakcheck",
        "/v1/nowhere?token=leakcheck",
        "/v1/session/refresh?token=leakcheck",
        "/healthz?token=leakcheck",
    ] {
        let mut r = req(uri, peer);
        r.headers_mut()
            .insert("x-forwarded-for", "198.51.100.99".parse().unwrap());
        r.headers_mut()
            .insert("authorization", "Bearer leakcheck".parse().unwrap());
        let _ = app.clone().oneshot(r).await.unwrap();
    }

    let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    assert!(out.contains("request"), "nothing was logged: {out}");
    for needle in ["203.0.113.77", "198.51.100.99", "leakcheck", "token="] {
        assert!(!out.contains(needle), "log contains {needle}:\n{out}");
    }
}
