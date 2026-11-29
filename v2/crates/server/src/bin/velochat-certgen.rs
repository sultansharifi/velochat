//! Offline tool: create the sealed-sender trust root and a server
//! certificate.
//!
//! Run it on a trusted machine, not on the server:
//!   velochat-certgen [key_id]
//!
//! It prints:
//! * `TRUST_ROOT_PUBLIC`: build into the apps (they verify senders with it).
//! * `TRUST_ROOT_PRIVATE`: keep offline (password manager or hardware
//!   token). It is needed only to sign a new server certificate.
//! * `VELOCHAT_SERVER_CERTIFICATE` and `VELOCHAT_SENDER_CERT_KEY`: server
//!   environment; the key is a secret.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use libsignal_protocol::{KeyPair, ServerCertificate};
use rand::TryRngCore as _;

fn main() {
    let key_id: u32 = match std::env::args().nth(1) {
        None => 1,
        Some(v) => match v.parse() {
            Ok(n) => n,
            Err(_) => {
                eprintln!("usage: velochat-certgen [key_id]");
                std::process::exit(2);
            }
        },
    };
    let mut rng = rand::rngs::OsRng.unwrap_err();
    let root = KeyPair::generate(&mut rng);
    let server = KeyPair::generate(&mut rng);
    let cert = match ServerCertificate::new(key_id, server.public_key, &root.private_key, &mut rng)
        .and_then(|c| c.serialized().map(<[u8]>::to_vec))
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed to create the server certificate: {e}");
            std::process::exit(1);
        }
    };
    println!(
        "TRUST_ROOT_PUBLIC={}",
        B64.encode(root.public_key.serialize())
    );
    println!(
        "TRUST_ROOT_PRIVATE={}",
        B64.encode(root.private_key.serialize())
    );
    println!("VELOCHAT_SERVER_CERTIFICATE={}", B64.encode(cert));
    println!(
        "VELOCHAT_SENDER_CERT_KEY={}",
        B64.encode(server.private_key.serialize())
    );
}
