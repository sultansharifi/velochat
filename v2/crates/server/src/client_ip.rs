//! Determine the client IP for rate limiting.
//!
//! `X-Forwarded-For` is honoured only when the TCP peer is a configured
//! trusted proxy; otherwise any client could spoof its address. With a
//! trusted proxy, the right-most entry is the address the proxy saw.

use std::net::IpAddr;

use axum::http::HeaderMap;

pub fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted_proxies: &[IpAddr]) -> IpAddr {
    if !trusted_proxies.contains(&peer) {
        return peer;
    }
    headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .next_back()
        // Only the right-most hop was written by our proxy. If it is not a
        // valid IP, fall back to the peer rather than an earlier,
        // client-controlled entry.
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .unwrap_or(peer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(xff: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(xff) {
            h.insert("x-forwarded-for", v);
        }
        h
    }

    #[test]
    fn ignores_forwarded_header_from_untrusted_peer() {
        let peer: IpAddr = [203, 0, 113, 9].into();
        let ip = client_ip(peer, &headers("1.2.3.4"), &[]);
        assert_eq!(ip, peer);
    }

    #[test]
    fn uses_rightmost_entry_from_trusted_proxy() {
        let proxy: IpAddr = [127, 0, 0, 1].into();
        let ip = client_ip(proxy, &headers("6.6.6.6, 198.51.100.7"), &[proxy]);
        assert_eq!(ip, IpAddr::from([198, 51, 100, 7]));
    }

    #[test]
    fn falls_back_to_peer_when_header_is_garbage() {
        let proxy: IpAddr = [127, 0, 0, 1].into();
        let ip = client_ip(proxy, &headers("not-an-ip"), &[proxy]);
        assert_eq!(ip, proxy);
    }

    #[test]
    fn invalid_rightmost_entry_does_not_fall_back_to_client_entry() {
        let proxy: IpAddr = [127, 0, 0, 1].into();
        let ip = client_ip(proxy, &headers("6.6.6.6, garbage"), &[proxy]);
        assert_eq!(ip, proxy);
    }
}
