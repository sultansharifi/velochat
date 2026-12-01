//! Test harness: a throwaway PostgreSQL database (via `psql`), the real
//! v2 server binary as a child process, a pinned sealed-sender trust root
//! and a software passkey.
//!
//!   VELOCHAT_TEST_DATABASE_URL=postgresql://postgres@localhost:5432/postgres
//!   VELOCHAT_SERVER_BIN=/path/to/v2/target/debug/velochat-server

#![allow(dead_code, clippy::expect_used, clippy::unwrap_used)]

use std::process::{Child, Command, Stdio};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use libsignal_protocol::{KeyPair, ServerCertificate};
use rand::rngs::OsRng;
use rand::TryRngCore as _;
use serde_json::{json, Value};

pub const RP: &str = "chat.example.org";
pub const ORIGIN: &str = "https://chat.example.org";

pub struct Env {
    admin_url: String,
    pub db_url: String,
    name: String,
    server: Child,
    pub url: String,
    pub trust_root: Vec<u8>,
    _files: tempfile::TempDir,
}

fn psql(url: &str, args: &[&str]) {
    let ok = Command::new("psql")
        .arg(url)
        .args(["-v", "ON_ERROR_STOP=1", "-q"])
        .args(args)
        .stdout(Stdio::null())
        .status()
        .expect("psql")
        .success();
    assert!(ok, "psql {args:?}");
}

pub fn psql_scalar(url: &str, sql: &str) -> String {
    let out = Command::new("psql")
        .arg(url)
        .args(["-At", "-c", sql])
        .output()
        .expect("psql");
    String::from_utf8(out.stdout)
        .expect("utf8")
        .trim()
        .to_owned()
}

impl Env {
    pub async fn start() -> Self {
        let admin_url =
            std::env::var("VELOCHAT_TEST_DATABASE_URL").expect("set VELOCHAT_TEST_DATABASE_URL");
        let bin = std::env::var("VELOCHAT_SERVER_BIN").expect("set VELOCHAT_SERVER_BIN");
        let name = format!("velochat_core_{}", uuid::Uuid::new_v4().simple());
        psql(&admin_url, &["-c", &format!("create database {name}")]);
        let (base, _) = admin_url.rsplit_once('/').expect("url");
        let db_url = format!("{base}/{name}");
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../db/migrations");
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .expect("dir")
            .map(|e| e.expect("e").path())
            .filter(|p| p.extension().is_some_and(|x| x == "sql"))
            .collect();
        files.sort();
        for f in files {
            psql(&db_url, &["-f", f.to_str().expect("path")]);
        }

        // Sealed-sender trust root (the app pins its public half).
        let mut r = OsRng.unwrap_err();
        let root = KeyPair::generate(&mut r);
        let server_key = KeyPair::generate(&mut r);
        let cert = ServerCertificate::new(7, server_key.public_key, &root.private_key, &mut r)
            .expect("cert");

        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("port")
            .local_addr()
            .expect("addr")
            .port();
        let files = tempfile::tempdir().expect("tmp");
        let server = Command::new(bin)
            .env_clear()
            .env("VELOCHAT_BIND", format!("127.0.0.1:{port}"))
            .env("VELOCHAT_DATABASE_URL", &db_url)
            .env("VELOCHAT_DB_ROLE", "auth_svc")
            .env("VELOCHAT_KEYS_DB_ROLE", "keys_svc")
            .env("VELOCHAT_DELIVERY_DB_ROLE", "delivery_svc")
            .env("VELOCHAT_RP_ID", RP)
            .env("VELOCHAT_RP_ORIGIN", ORIGIN)
            .env(
                "VELOCHAT_SERVER_CERTIFICATE",
                B64.encode(cert.serialized().expect("ser")),
            )
            .env(
                "VELOCHAT_SENDER_CERT_KEY",
                B64.encode(server_key.private_key.serialize()),
            )
            .env("VELOCHAT_ATTACHMENT_DIR", files.path())
            .env("VELOCHAT_RATE_LIMIT_PER_MINUTE", "10000")
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start server");
        let url = format!("http://127.0.0.1:{port}/");
        let http = reqwest::Client::new();
        for _ in 0..200 {
            if http
                .get(format!("{url}healthz"))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Self {
            admin_url,
            db_url,
            name,
            server,
            url,
            trust_root: root.public_key.serialize().to_vec(),
            _files: files,
        }
    }

    pub fn config(&self) -> velochat_client_core::ServerConfig {
        velochat_client_core::ServerConfig {
            url: self.url.clone(),
            trust_root: self.trust_root.clone(),
        }
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
        psql(
            &self.admin_url,
            &[
                "-c",
                &format!("drop database if exists {} with (force)", self.name),
            ],
        );
    }
}

/// Minimal CBOR (RFC 8949) for WebAuthn's attestation object and COSE key.
enum Cbor<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Map(Vec<(Cbor<'a>, Cbor<'a>)>),
}

impl Cbor<'_> {
    fn head(out: &mut Vec<u8>, major: u8, n: u64) {
        let m = major << 5;
        match n {
            0..=23 => out.push(m | n as u8),
            24..=0xff => out.extend_from_slice(&[m | 24, n as u8]),
            0x100..=0xffff => {
                out.push(m | 25);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            _ => {
                out.push(m | 26);
                out.extend_from_slice(&(n as u32).to_be_bytes());
            }
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Cbor::Int(i) if *i >= 0 => Self::head(out, 0, *i as u64),
            Cbor::Int(i) => Self::head(out, 1, (-1 - *i) as u64),
            Cbor::Bytes(b) => {
                Self::head(out, 2, b.len() as u64);
                out.extend_from_slice(b);
            }
            Cbor::Text(t) => {
                Self::head(out, 3, t.len() as u64);
                out.extend_from_slice(t.as_bytes());
            }
            Cbor::Map(kv) => {
                Self::head(out, 5, kv.len() as u64);
                for (k, v) in kv {
                    k.encode(out);
                    v.encode(out);
                }
            }
        }
    }
}

/// A software passkey doing real WebAuthn (ECDSA P-256, "none" attestation,
/// user verification): what a phone's platform authenticator does.
pub struct SoftPasskey {
    key: ring::signature::EcdsaKeyPair,
    cred_id: [u8; 16],
    counter: u32,
}

impl SoftPasskey {
    pub fn new() -> Self {
        use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING as ALG};
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ALG, &rng).expect("keygen");
        let key = EcdsaKeyPair::from_pkcs8(&ALG, pkcs8.as_ref(), &rng).expect("key");
        let mut cred_id = [0u8; 16];
        OsRng.try_fill_bytes(&mut cred_id).expect("rng");
        Self {
            key,
            cred_id,
            counter: 0,
        }
    }

    fn client_data(kind: &str, options: &Value) -> Vec<u8> {
        let challenge = options["publicKey"]["challenge"]
            .as_str()
            .expect("challenge");
        json!({"type": kind, "challenge": challenge, "origin": ORIGIN, "crossOrigin": false})
            .to_string()
            .into_bytes()
    }

    fn auth_data(&mut self, attested: bool) -> Vec<u8> {
        use sha2::Digest;
        self.counter += 1;
        let mut a = sha2::Sha256::digest(RP.as_bytes()).to_vec();
        a.push(0x01 | 0x04 | if attested { 0x40 } else { 0 });
        a.extend_from_slice(&self.counter.to_be_bytes());
        if attested {
            use ring::signature::KeyPair;
            let pk = self.key.public_key().as_ref();
            a.extend_from_slice(&[0u8; 16]);
            a.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
            a.extend_from_slice(&self.cred_id);
            Cbor::Map(vec![
                (Cbor::Int(1), Cbor::Int(2)),
                (Cbor::Int(3), Cbor::Int(-7)),
                (Cbor::Int(-1), Cbor::Int(1)),
                (Cbor::Int(-2), Cbor::Bytes(&pk[1..33])),
                (Cbor::Int(-3), Cbor::Bytes(&pk[33..65])),
            ])
            .encode(&mut a);
        }
        a
    }
}

impl velochat_client_core::Passkey for SoftPasskey {
    fn create(&mut self, options: &Value) -> Result<Value, String> {
        let client = Self::client_data("webauthn.create", options);
        let auth = self.auth_data(true);
        let mut att = Vec::new();
        Cbor::Map(vec![
            (Cbor::Text("fmt"), Cbor::Text("none")),
            (Cbor::Text("attStmt"), Cbor::Map(vec![])),
            (Cbor::Text("authData"), Cbor::Bytes(&auth)),
        ])
        .encode(&mut att);
        Ok(json!({
            "id": B64.encode(self.cred_id), "rawId": B64.encode(self.cred_id), "type": "public-key",
            "response": {"attestationObject": B64.encode(att), "clientDataJSON": B64.encode(client)},
            "extensions": {},
        }))
    }

    fn get(&mut self, options: &Value) -> Result<Value, String> {
        use sha2::Digest;
        let client = Self::client_data("webauthn.get", options);
        let auth = self.auth_data(false);
        let mut signed = auth.clone();
        signed.extend_from_slice(&sha2::Sha256::digest(&client));
        let sig = self
            .key
            .sign(&ring::rand::SystemRandom::new(), &signed)
            .map_err(|_| "sign".to_string())?;
        Ok(json!({
            "id": B64.encode(self.cred_id), "rawId": B64.encode(self.cred_id), "type": "public-key",
            "response": {
                "authenticatorData": B64.encode(&auth), "clientDataJSON": B64.encode(&client),
                "signature": B64.encode(sig.as_ref()), "userHandle": null,
            },
            "extensions": {},
        }))
    }
}
