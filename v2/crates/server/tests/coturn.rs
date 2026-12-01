//! The credentials `/v1/calls/turn` issues, checked against a real coturn
//! (`use-auth-secret`), with coturn's own test client making the
//! allocation and relaying packets.
#![allow(clippy::expect_used)]

use std::net::UdpSocket;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime};

use velochat_server::calls::issue;
use velochat_server::config::{Secret, TurnConfig};

const SECRET: &str = "velochat-test-turn-secret-0123456789";

struct Turn {
    child: Child,
    port: u16,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .map(|a| a.port())
        .expect("free port")
}

fn start_turn() -> Turn {
    let port = free_port();
    let child = Command::new("turnserver")
        .args([
            "-n",
            "--listening-ip=127.0.0.1",
            "--relay-ip=127.0.0.1",
            &format!("--listening-port={port}"),
            "--use-auth-secret",
            &format!("--static-auth-secret={SECRET}"),
            "--realm=velochat.test",
            "--no-tls",
            "--no-dtls",
            "--no-cli",
            "--allow-loopback-peers",
            "--min-port=50000",
            "--max-port=50200",
            "--log-file=stdout",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("turnserver on PATH (apt install coturn)");
    // Wait until coturn answers on the port.
    for _ in 0..50 {
        if allocate(port, "probe:x", "x").1.contains("allocate") {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Turn { child, port }
}

/// Runs coturn's client: one allocation, a few packets echoed through the
/// relay. Returns (success, combined output lowercased).
fn allocate(port: u16, user: &str, pass: &str) -> (bool, String) {
    let out = Command::new("timeout")
        .args([
            "20",
            "turnutils_uclient",
            "-p",
            &port.to_string(),
            "-u",
            user,
            "-w",
            pass,
            "-n",
            "3",
            "-m",
            "1",
            "-y",
            "127.0.0.1",
        ])
        .output()
        .expect("turnutils_uclient on PATH (apt install coturn)");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .to_lowercase();
    let ok = !text.contains("cannot complete allocation")
        && text.contains("total lost packets 0 (0.000000%)");
    (ok, text)
}

fn cfg(secret: &str, ttl: u64) -> TurnConfig {
    TurnConfig {
        uris: vec!["turn:127.0.0.1".into()],
        secret: Secret::new(secret),
        ttl: Duration::from_secs(ttl),
    }
}

#[test]
#[ignore = "needs coturn (turnserver, turnutils_uclient)"]
fn issued_credentials_work_on_coturn_until_they_expire() {
    let turn = start_turn();
    let now = SystemTime::now();

    let good = issue(&cfg(SECRET, 600), now).expect("os rng");
    let s = &good.ice_servers[0];
    let (ok, out) = allocate(turn.port, &s.username, &s.credential);
    assert!(ok, "fresh credential refused by coturn:\n{out}");

    // Issued 20 minutes ago with a 10-minute lifetime: expired.
    let old = issue(&cfg(SECRET, 600), now - Duration::from_secs(1200)).expect("os rng");
    let s = &old.ice_servers[0];
    let (ok, _) = allocate(turn.port, &s.username, &s.credential);
    assert!(!ok, "expired credential accepted");

    // Signed with another secret.
    let forged = issue(&cfg(&"z".repeat(36), 600), now).expect("os rng");
    let s = &forged.ice_servers[0];
    let (ok, _) = allocate(turn.port, &s.username, &s.credential);
    assert!(!ok, "credential under the wrong secret accepted");

    // A valid credential with the expiry edited to be later.
    let s = &good.ice_servers[0];
    let (_, rest) = s.username.split_once(':').expect("expiry:nonce");
    let stretched = format!("{}:{rest}", good.expires_at_unix + 86_400);
    let (ok, _) = allocate(turn.port, &stretched, &s.credential);
    assert!(!ok, "credential with an extended expiry accepted");
}
