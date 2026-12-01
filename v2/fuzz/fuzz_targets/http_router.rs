//! Any request a client can send, against the full router with no
//! database (the state the server is in before its pools connect). Path
//! and query parsing, JSON extractors, body limits, CORS and rate limits
//! must answer with a client error or 503, never 500 (a panic is caught
//! by the router and turned into 500).
#![no_main]

use std::net::SocketAddr;
use std::sync::OnceLock;

use arbitrary::Arbitrary;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request};
use axum::Router;
use libfuzzer_sys::fuzz_target;
use tower::ServiceExt;
use velochat_server::app::{router, AppState};
use velochat_server::config::Config;

#[derive(Arbitrary, Debug)]
struct Input {
    method: u8,
    path: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
    peer: [u8; 4],
}

const METHODS: [Method; 6] = [
    Method::GET,
    Method::POST,
    Method::PUT,
    Method::DELETE,
    Method::OPTIONS,
    Method::PATCH,
];

fn app() -> &'static (tokio::runtime::Runtime, Router) {
    static APP: OnceLock<(tokio::runtime::Runtime, Router)> = OnceLock::new();
    APP.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let r = rt.block_on(async { router(AppState::with_sessions(Config::default(), None)) });
        (rt, r)
    })
}

fuzz_target!(|i: Input| {
    // Steer paths into the API so most inputs reach a handler.
    let uri = format!("/v1/{}", i.path.trim_start_matches('/'));
    let mut b = Request::builder()
        .method(METHODS[usize::from(i.method) % METHODS.len()].clone())
        .uri(&uri);
    for (k, v) in &i.headers {
        b = b.header(k.as_str(), v.as_slice());
    }
    // Requests the HTTP layer itself would refuse never reach the router.
    let Ok(mut req) = b.body(Body::from(i.body)) else {
        return;
    };
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((i.peer, 40000))));
    let (rt, r) = app();
    let res = rt.block_on(r.clone().oneshot(req)).expect("infallible");
    assert_ne!(res.status().as_u16(), 500, "{uri} -> 500");
});
