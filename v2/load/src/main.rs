//! Load generator for the Phase 5 load test (gate G9: at least 3x the
//! stage target, security controls left on). `run.sh` starts a real server
//! against a throwaway database and runs this against it.
//!
//! Every virtual user is one account with one device and its own client
//! address (sent as `X-Forwarded-For` by the trusted local proxy address,
//! as Caddy does in production), so the per-IP rate limit stays on at its
//! production value. Each user, until the deadline:
//!
//! * fetches its pending messages every `LOAD_FETCH_EVERY` seconds and
//!   acknowledges what it got;
//! * sends a 1 KiB opaque payload to a random other user every
//!   `LOAD_SEND_EVERY` seconds.
//!
//! At the end every user drains its queue, so every accepted message must
//! have been delivered exactly once. One extra client hammers the server
//! from a single address to show the rate limit still answers 429.
//!
//! Configuration (environment): LOAD_BASE_URL, LOAD_DATABASE_URL, and
//! optionally LOAD_USERS (3000), LOAD_SECS (300), LOAD_SEND_EVERY (30),
//! LOAD_FETCH_EVERY (10), LOAD_P95_MS (300), LOAD_P99_MS (1000).
//!
//! For the restore drill (`restore-drill.sh`): with LOAD_STATE_FILE set
//! the run skips the final drain and writes each user's session and the
//! number of messages still queued; LOAD_MODE=verify then reads that file
//! against a server on the restored database and checks every user can
//! still sign in with its old session and finds exactly those messages.
#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use rand::Rng;
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use tokio::sync::Mutex;
use uuid::Uuid;
use velochat_server::sessions::SessionStore;

struct User {
    account: Uuid,
    device: Uuid,
    token: String,
    ip: String,
}

#[derive(Default)]
struct Stats {
    /// endpoint -> latencies in microseconds
    latency: BTreeMap<&'static str, Vec<u32>>,
    /// (endpoint, status) -> count
    status: BTreeMap<(&'static str, u16), u64>,
    transport_errors: u64,
    sent: u64,
    received: u64,
    duplicate: u64,
}

fn env_num(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .map(|v| {
            v.parse()
                .unwrap_or_else(|_| panic!("{name} must be a number"))
        })
        .unwrap_or(default)
}

async fn seed(db: &str, n: usize) -> Vec<User> {
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(db)
        .await
        .expect("database");
    let accounts: Vec<Uuid> = (0..n).map(|_| Uuid::new_v4()).collect();
    let devices: Vec<Uuid> = (0..n).map(|_| Uuid::new_v4()).collect();
    let names: Vec<String> = (0..n).map(|i| format!("load_user_{i}")).collect();
    sqlx::query(
        "insert into identity.accounts (id, username) select * from unnest($1::uuid[], $2::text[])",
    )
    .bind(&accounts)
    .bind(&names)
    .execute(&pool)
    .await
    .expect("accounts");
    let mut keys = Vec::with_capacity(n);
    for _ in 0..n {
        let mut k = vec![5u8; 33];
        rand::rng().fill(&mut k[1..]);
        keys.push(k);
    }
    let regs: Vec<i32> = (0..n).map(|_| rand::rng().random_range(1..16380)).collect();
    sqlx::query(
        "insert into devices.devices (id, account_id, identity_key, registration_id) \
         select * from unnest($1::uuid[], $2::uuid[], $3::bytea[], $4::int[])",
    )
    .bind(&devices)
    .bind(&accounts)
    .bind(&keys)
    .bind(&regs)
    .execute(&pool)
    .await
    .expect("devices");
    let sessions = SessionStore::connect_lazy(db, Some("auth_svc".into())).expect("session pool");
    let mut users = Vec::with_capacity(n);
    for (i, (a, d)) in accounts.into_iter().zip(devices).enumerate() {
        let pair = sessions.start(a, d).await.expect("session");
        // 10.x.y.z: one address per user, never the proxy itself.
        let ip = Ipv4Addr::from(0x0a00_0000u32 + 1 + i as u32).to_string();
        users.push(User {
            account: a,
            device: d,
            token: pair.access.value,
            ip,
        });
    }
    users
}

async fn timed(
    stats: &Mutex<Stats>,
    name: &'static str,
    req: reqwest::RequestBuilder,
) -> Option<(u16, Value)> {
    let t = Instant::now();
    let res = req.send().await;
    let us = u32::try_from(t.elapsed().as_micros()).unwrap_or(u32::MAX);
    let mut s = stats.lock().await;
    match res {
        Ok(r) => {
            let code = r.status().as_u16();
            s.latency.entry(name).or_default().push(us);
            *s.status.entry((name, code)).or_default() += 1;
            drop(s);
            let body = r.json::<Value>().await.unwrap_or(Value::Null);
            Some((code, body))
        }
        Err(_) => {
            s.transport_errors += 1;
            None
        }
    }
}

async fn fetch_and_ack(
    http: &reqwest::Client,
    base: &str,
    u: &User,
    stats: &Mutex<Stats>,
    seen: &Mutex<std::collections::HashSet<String>>,
) -> usize {
    let Some((200, body)) = timed(
        stats,
        "GET /v1/messages",
        http.get(format!("{base}/v1/messages"))
            .bearer_auth(&u.token)
            .header("x-forwarded-for", &u.ip),
    )
    .await
    else {
        return 0;
    };
    let msgs = body["messages"].as_array().cloned().unwrap_or_default();
    if msgs.is_empty() {
        return 0;
    }
    let ids: Vec<Value> = msgs.iter().map(|m| m["id"].clone()).collect();
    {
        let mut seen = seen.lock().await;
        let mut s = stats.lock().await;
        for m in &msgs {
            // The payload carries the sender's unique message id.
            let tag = m["payload"].as_str().unwrap_or_default()[..24].to_owned();
            if seen.insert(tag) {
                s.received += 1;
            } else {
                s.duplicate += 1;
            }
        }
    }
    timed(
        stats,
        "POST /v1/messages/ack",
        http.post(format!("{base}/v1/messages/ack"))
            .bearer_auth(&u.token)
            .header("x-forwarded-for", &u.ip)
            .json(&json!({ "ids": ids })),
    )
    .await;
    msgs.len()
}

fn pct(v: &mut [u32], p: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_unstable();
    let i = ((v.len() as f64 - 1.0) * p).round() as usize;
    f64::from(v[i]) / 1000.0
}

/// Restore drill, second half: old sessions work and every queued message
/// is there exactly once.
async fn verify(base: &str, state_file: &str) {
    let state: Value =
        serde_json::from_slice(&std::fs::read(state_file).expect("state file")).expect("json");
    let users: Vec<User> = state["users"]
        .as_array()
        .expect("users")
        .iter()
        .map(|u| User {
            account: u["account"].as_str().expect("a").parse().expect("uuid"),
            device: u["device"].as_str().expect("d").parse().expect("uuid"),
            token: u["token"].as_str().expect("t").to_owned(),
            ip: u["ip"].as_str().expect("ip").to_owned(),
        })
        .collect();
    let want = state["pending"].as_u64().expect("pending");
    let http = reqwest::Client::new();
    let stats = Mutex::new(Stats::default());
    let seen = Mutex::new(std::collections::HashSet::new());
    for u in &users {
        while fetch_and_ack(&http, base, u, &stats, &seen).await > 0 {}
    }
    let s = stats.lock().await;
    let ok_fetch = s
        .status
        .get(&("GET /v1/messages", 200))
        .copied()
        .unwrap_or(0);
    let refused: u64 = s
        .status
        .iter()
        .filter(|((_, c), _)| !(200..300).contains(c))
        .map(|(_, v)| *v)
        .sum();
    println!(
        "restored: {} users, sessions refused {refused}, successful fetches {ok_fetch}, messages {} (expected {want}), duplicates {}",
        users.len(),
        s.received,
        s.duplicate
    );
    if refused != 0 || s.transport_errors != 0 || s.received != want || s.duplicate != 0 {
        println!("FAIL");
        std::process::exit(1);
    }
    println!("PASS");
}

#[tokio::main]
async fn main() {
    let base = std::env::var("LOAD_BASE_URL").expect("LOAD_BASE_URL");
    let state_file = std::env::var("LOAD_STATE_FILE").ok();
    if std::env::var("LOAD_MODE").as_deref() == Ok("verify") {
        verify(&base, state_file.as_deref().expect("LOAD_STATE_FILE")).await;
        return;
    }
    let db = std::env::var("LOAD_DATABASE_URL").expect("LOAD_DATABASE_URL");
    let n = env_num("LOAD_USERS", 3000) as usize;
    let secs = env_num("LOAD_SECS", 300);
    let send_every = env_num("LOAD_SEND_EVERY", 30);
    let fetch_every = env_num("LOAD_FETCH_EVERY", 10);
    let p95_gate = env_num("LOAD_P95_MS", 300) as f64;
    let p99_gate = env_num("LOAD_P99_MS", 1000) as f64;

    let t0 = Instant::now();
    let users = Arc::new(seed(&db, n).await);
    eprintln!("seeded {n} users in {:.1}s", t0.elapsed().as_secs_f64());

    let http = reqwest::Client::builder()
        .pool_max_idle_per_host(n)
        .timeout(Duration::from_secs(30))
        .build()
        .expect("client");
    let stats = Arc::new(Mutex::new(Stats::default()));
    let seen = Arc::new(Mutex::new(std::collections::HashSet::new()));
    let deadline = Instant::now() + Duration::from_secs(secs);
    let payload_pad = B64.encode(vec![0x42u8; 1000]);

    let mut tasks = Vec::with_capacity(n);
    for i in 0..n {
        let (users, http, stats, seen, base, pad) = (
            users.clone(),
            http.clone(),
            stats.clone(),
            seen.clone(),
            base.clone(),
            payload_pad.clone(),
        );
        tasks.push(tokio::spawn(async move {
            let u = &users[i];
            // Spread users over the first interval so load is steady.
            let start = rand::rng().random_range(0..fetch_every.max(send_every) * 1000);
            tokio::time::sleep(Duration::from_millis(start)).await;
            let mut next_send = Instant::now()
                + Duration::from_millis(rand::rng().random_range(0..send_every * 1000));
            let mut next_fetch = Instant::now();
            while Instant::now() < deadline {
                let now = Instant::now();
                if now >= next_fetch {
                    fetch_and_ack(&http, &base, u, &stats, &seen).await;
                    next_fetch = now + Duration::from_secs(fetch_every);
                }
                if now >= next_send {
                    let mut j = rand::rng().random_range(0..users.len() - 1);
                    if j >= i {
                        j += 1;
                    }
                    let to = &users[j];
                    // 24 base64 chars (18 bytes, no padding) of a fresh
                    // UUID make the message id.
                    let mut id = [0u8; 18];
                    id[..16].copy_from_slice(Uuid::new_v4().as_bytes());
                    let tag = B64.encode(id);
                    let body = json!({
                        "recipient": to.account,
                        "idempotency_key": B64.encode(Uuid::new_v4().as_bytes()),
                        "messages": [{"device_id": to.device, "payload": format!("{tag}{pad}")}],
                    });
                    if let Some((code, _)) = timed(
                        &stats,
                        "POST /v1/messages",
                        http.post(format!("{base}/v1/messages"))
                            .bearer_auth(&u.token)
                            .header("x-forwarded-for", &u.ip)
                            .json(&body),
                    )
                    .await
                    {
                        if (200..300).contains(&code) {
                            stats.lock().await.sent += 1;
                        }
                    }
                    next_send = now + Duration::from_secs(send_every);
                }
                let wake = next_fetch.min(next_send).min(deadline);
                tokio::time::sleep_until(wake.into()).await;
            }
        }));
    }
    for t in tasks {
        t.await.expect("user task");
    }
    let run_secs = t0.elapsed().as_secs_f64();

    if let Some(path) = &state_file {
        // Restore drill: keep the queues and record what must survive.
        let s = stats.lock().await;
        let state = json!({
            "pending": s.sent - s.received,
            "users": users.iter().map(|u| json!({
                "account": u.account, "device": u.device, "token": u.token, "ip": u.ip,
            })).collect::<Vec<_>>(),
        });
        std::fs::write(path, serde_json::to_vec(&state).expect("json")).expect("state file");
        println!(
            "state written: {} users, {} messages queued",
            users.len(),
            s.sent - s.received
        );
        return;
    }

    // Drain: every accepted message must arrive exactly once.
    for u in users.iter() {
        while fetch_and_ack(&http, &base, u, &stats, &seen).await > 0 {}
    }

    // The rate limit is still on: one address, 300 requests at once.
    let mut limited = 0;
    let abuser = &users[0];
    let mut burst = Vec::new();
    for _ in 0..300 {
        burst.push(
            http.get(format!("{base}/v1/messages"))
                .bearer_auth(&abuser.token)
                .header("x-forwarded-for", "192.0.2.77")
                .send(),
        );
    }
    for r in burst {
        if let Ok(r) = r.await {
            if r.status().as_u16() == 429 {
                limited += 1;
            }
        }
    }

    let mut s = stats.lock().await;
    let total: u64 = s.status.values().sum();
    let bad: u64 = s
        .status
        .iter()
        .filter(|((_, c), _)| !(200..300).contains(c))
        .map(|(_, v)| *v)
        .sum::<u64>()
        + s.transport_errors;
    println!(
        "users {n}, {:.0} s, {total} requests ({:.0}/s)",
        run_secs,
        total as f64 / run_secs
    );
    let mut worst = (0.0f64, 0.0f64);
    let names: Vec<&'static str> = s.latency.keys().copied().collect();
    for name in names {
        let v = s.latency.get_mut(name).expect("latencies");
        let (p50, p95, p99, max) = (pct(v, 0.5), pct(v, 0.95), pct(v, 0.99), pct(v, 1.0));
        worst = (worst.0.max(p95), worst.1.max(p99));
        println!(
            "{name:<24} n={:<7} p50={p50:.1}ms p95={p95:.1}ms p99={p99:.1}ms max={max:.1}ms",
            v.len()
        );
    }
    for ((name, code), c) in &s.status {
        println!("  {name} {code}: {c}");
    }
    println!(
        "sent {} received {} duplicates {} transport errors {} non-2xx {} rate-limited in burst {limited}/300",
        s.sent, s.received, s.duplicate, s.transport_errors, bad - s.transport_errors
    );
    let mut fail = Vec::new();
    if bad as f64 > total as f64 * 0.001 {
        fail.push(format!("error rate {bad}/{total} above 0.1 %"));
    }
    if worst.0 > p95_gate {
        fail.push(format!("p95 {:.1} ms above {p95_gate} ms", worst.0));
    }
    if worst.1 > p99_gate {
        fail.push(format!("p99 {:.1} ms above {p99_gate} ms", worst.1));
    }
    if s.received != s.sent || s.duplicate != 0 {
        fail.push("messages lost or duplicated".into());
    }
    if limited == 0 {
        fail.push("rate limit did not answer 429".into());
    }
    if fail.is_empty() {
        println!("PASS");
    } else {
        println!("FAIL: {}", fail.join("; "));
        std::process::exit(1);
    }
}
