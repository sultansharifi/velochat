//! Bearer and refresh tokens, proof-of-possession signatures and call
//! roots arrive from clients before any database lookup. Malformed values
//! must be refused without panicking, and nothing random may verify.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use velochat_server::{pop, tokens};

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    token: &'a str,
    public_key: &'a [u8],
    message: &'a [u8],
    signature: &'a str,
    root: &'a [u8],
}

fuzz_target!(|i: Input| {
    if let Some(h) = tokens::hash_presented(i.token) {
        // Only exact-length base64url tokens hash.
        assert_eq!(i.token.len(), 43);
        let _ = h;
    }
    // A fuzzer finding a valid Ed25519 signature would be a forgery.
    assert!(
        !pop::verify(i.public_key, i.message, i.signature),
        "random signature verified"
    );
    match velochat_call_keys::CallRoot::from_bytes(i.root) {
        Ok(r) => {
            assert_eq!(i.root.len(), 32);
            assert_ne!(*r.join_secret(), *r.frame_key());
        }
        Err(_) => assert_ne!(i.root.len(), 32),
    }
});
