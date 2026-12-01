//! A malicious sender controls both the attachment blob and the secrets in
//! the message that points to it. Decryption must never panic, never
//! accept a changed blob, and must round-trip what `encrypt` produced.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};
use velochat_attachment::{decrypt, encrypt, Secrets};

#[derive(Arbitrary, Debug)]
enum Input {
    /// Any blob with any secrets; the digest is made to match so the
    /// fuzzer gets past the hash check into the size and AEAD logic.
    Forged {
        blob: Vec<u8>,
        key_seed: Vec<u8>,
        size: u64,
        real_digest: bool,
    },
    /// A genuine attachment, then one byte flipped or the size changed.
    Genuine {
        plaintext: Vec<u8>,
        flip: Option<(usize, u8)>,
        size_delta: i8,
    },
}

fuzz_target!(|input: Input| {
    match input {
        Input::Forged {
            blob,
            key_seed,
            size,
            real_digest,
        } => {
            // A wrong digest is the real one with a bit flipped.
            let mut digest: [u8; 32] = Sha256::digest(&blob).into();
            if !real_digest {
                digest[0] ^= 1;
            }
            // Any 32-byte key, derived from fuzzer input at run time.
            let key: [u8; 32] = Sha256::digest(&key_seed).into();
            let s = Secrets { key, digest, size };
            if let Ok(pt) = decrypt(&blob, &s) {
                // Only possible with a key that really encrypted this blob.
                assert_eq!(pt.len() as u64, size);
            }
        }
        Input::Genuine {
            plaintext,
            flip,
            size_delta,
        } => {
            let Ok((mut blob, mut s)) = encrypt(&plaintext) else {
                return;
            };
            assert_eq!(
                decrypt(&blob, &s).as_deref().ok(),
                Some(plaintext.as_slice())
            );
            if let Some((at, x)) = flip {
                if x != 0 && !blob.is_empty() {
                    let i = at % blob.len();
                    blob[i] ^= x;
                    // Changed bytes fail even with the digest recomputed.
                    s.digest = Sha256::digest(&blob).into();
                    assert!(decrypt(&blob, &s).is_err(), "tampered blob accepted");
                    return;
                }
            }
            if size_delta != 0 {
                s.size = s.size.wrapping_add_signed(i64::from(size_delta));
                if let Ok(pt) = decrypt(&blob, &s) {
                    // The sender may state another size inside the same
                    // padding bucket (it wrote the content anyway). The
                    // result can then differ only by zero bytes: no byte
                    // the sender did not encrypt appears.
                    let n = pt.len().min(plaintext.len());
                    assert_eq!(pt[..n], plaintext[..n]);
                    assert!(pt[n..].iter().chain(&plaintext[n..]).all(|&b| b == 0));
                }
            }
        }
    }
});
