//! Request logs carry the route template, never the raw path: paths name
//! usernames, accounts, groups and channels.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use tower::ServiceExt;
use velochat_server::app::{router, AppState};
use velochat_server::config::Config;

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn logs_name_the_route_not_the_identifiers_in_the_path() {
    let buf = Buf::default();
    let out = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || out.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let app = router(AppState::with_sessions(Config::default(), None));
    for path in [
        "/v1/username/probe_name_7",
        "/v1/keys/bundles/0b9a4c7e-5f31-4d8e-9a2b-7c1d3e5f6a70",
        "/v1/channels/hidden_channel/posts",
        "/v1/no-such-route/also_probe_9",
    ] {
        let mut r = Request::builder().uri(path).body(Body::empty()).unwrap();
        r.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 40000))));
        app.clone().oneshot(r).await.unwrap();
    }
    let logs = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    assert!(
        logs.contains("/v1/username/{name}"),
        "route missing: {logs}"
    );
    assert!(
        logs.contains("/v1/keys/bundles/{account_id}"),
        "route template missing"
    );
    // Identifiers that were in the paths; none may reach the log.
    for ident in ["probe_name_7", "0b9a4c7e", "hidden_channel", "also_probe_9"] {
        assert!(
            !logs.contains(ident),
            "the log names path identifier {ident}"
        );
    }
}
