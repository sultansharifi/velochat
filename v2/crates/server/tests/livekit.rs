//! Join tokens from `/v1/calls/join`, checked by a real LiveKit server
//! (`/rtc/validate` runs the same token checks as a WebSocket join).
//!
//! Needs `VELOCHAT_TEST_LIVEKIT_URL` (e.g. `http://127.0.0.1:7880`) of a
//! LiveKit started with `LIVEKIT_KEYS="vckey: <VELOCHAT_TEST_LIVEKIT_SECRET>"`.
#![allow(clippy::expect_used)]

use std::time::{Duration, SystemTime};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use velochat_server::call_rooms::issue;
use velochat_server::config::{LivekitConfig, Secret};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} not set"))
}

fn cfg(secret: &str) -> LivekitConfig {
    LivekitConfig {
        url: "ws://127.0.0.1:7880".into(),
        api_key: "vckey".into(),
        api_secret: Secret::new(secret),
    }
}

fn call_secret() -> [u8; 32] {
    let mut s = [0u8; 32];
    getrandom::fill(&mut s).expect("os rng");
    s
}

async fn validate(token: &str) -> u16 {
    let url = format!(
        "{}/rtc/validate?access_token={token}",
        env("VELOCHAT_TEST_LIVEKIT_URL")
    );
    reqwest::get(url)
        .await
        .expect("LiveKit reachable")
        .status()
        .as_u16()
}

#[tokio::test]
#[ignore = "needs VELOCHAT_TEST_LIVEKIT_URL and a LiveKit server"]
async fn livekit_accepts_issued_tokens_and_refuses_forged_or_stale_ones() {
    let secret = env("VELOCHAT_TEST_LIVEKIT_SECRET");
    let s = call_secret();

    let good = issue(&cfg(&secret), &s, SystemTime::now()).expect("issue");
    assert_eq!(validate(&good.token).await, 200, "fresh token refused");

    // Signed with another API secret.
    let forged = issue(&cfg(&"x".repeat(40)), &s, SystemTime::now()).expect("issue");
    assert_eq!(validate(&forged.token).await, 401, "forged token accepted");

    // Issued 10 minutes ago: past its 2-minute lifetime.
    let old = issue(
        &cfg(&secret),
        &s,
        SystemTime::now() - Duration::from_secs(600),
    )
    .expect("issue");
    assert_eq!(validate(&old.token).await, 401, "expired token accepted");

    // A real token with its room edited to another call's room.
    let other_room = velochat_server::call_rooms::room_name(&call_secret());
    let mut parts: Vec<String> = good.token.split('.').map(str::to_owned).collect();
    let payload = String::from_utf8(URL_SAFE_NO_PAD.decode(&parts[1]).expect("b64")).expect("utf8");
    let edited = payload.replace(&good.room, &other_room);
    assert_ne!(edited, payload);
    parts[1] = URL_SAFE_NO_PAD.encode(edited);
    assert_eq!(
        validate(&parts.join(".")).await,
        401,
        "token with an edited room accepted"
    );
}
