//! The rate-limit key comes from `X-Forwarded-For` only behind a trusted
//! proxy. Any header bytes must give either the peer or the right-most
//! valid hop, never an earlier client-written entry, and never panic.
#![no_main]

use std::net::IpAddr;

use arbitrary::Arbitrary;
use axum::http::{HeaderMap, HeaderValue};
use libfuzzer_sys::fuzz_target;
use velochat_server::client_ip::client_ip;

#[derive(Arbitrary, Debug)]
struct Input {
    peer: [u8; 4],
    trusted: bool,
    values: Vec<Vec<u8>>,
}

fuzz_target!(|input: Input| {
    let peer = IpAddr::from(input.peer);
    let mut h = HeaderMap::new();
    let mut texts = Vec::new();
    for v in &input.values {
        if let Ok(hv) = HeaderValue::from_bytes(v) {
            if let Ok(t) = hv.to_str() {
                texts.push(t.to_owned());
            }
            h.append("x-forwarded-for", hv);
        }
    }
    let trusted: Vec<IpAddr> = if input.trusted { vec![peer] } else { vec![] };
    let ip = client_ip(peer, &h, &trusted);
    if !input.trusted {
        assert_eq!(ip, peer, "untrusted peer's header was used");
        return;
    }
    let last = texts
        .iter()
        .flat_map(|t| t.split(','))
        .next_back()
        .and_then(|s| s.trim().parse::<IpAddr>().ok());
    assert_eq!(ip, last.unwrap_or(peer));
});
