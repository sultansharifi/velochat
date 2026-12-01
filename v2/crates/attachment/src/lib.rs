//! End-to-end encrypted attachments (Phase 2).
//!
//! The sender encrypts a file under a fresh random key and uploads only the
//! ciphertext. The key, the ciphertext's SHA-256 digest and the real size go
//! to the recipients inside the end-to-end encrypted message (an
//! "attachment pointer"); the server stores an opaque blob under a random id
//! and never sees any of them.
//!
//! Construction, no new cryptography:
//! * the plaintext is padded with zeros to a size bucket (buckets grow by 5%,
//!   at least 541 bytes, as in Signal), so the blob size reveals only the
//!   bucket, not the exact file size;
//! * AES-256-GCM with a key used for this one attachment only and a random
//!   96-bit nonce; blob = nonce || ciphertext || tag;
//! * the recipient checks the blob's SHA-256 against the digest in the
//!   pointer before decrypting, so the server cannot substitute another blob,
//!   then checks the padding is all zeros and cuts it off at `size`.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Largest plaintext accepted: 25 MiB.
pub const MAX_PLAINTEXT: usize = 25 * 1024 * 1024;
const NONCE: usize = 12;
const TAG: usize = 16;
const MIN_BUCKET: usize = 541;

/// Largest blob a server must accept: the padded maximum plus nonce and tag.
pub const MAX_BLOB: usize = padded_len(MAX_PLAINTEXT) + NONCE + TAG;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("attachment is larger than {MAX_PLAINTEXT} bytes")]
    TooLarge,
    #[error("no randomness available")]
    Random,
    #[error("blob does not match the digest")]
    Digest,
    #[error("attachment is corrupt")]
    Corrupt,
}

/// Secrets the sender puts in the encrypted message. Zeroized on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Secrets {
    pub key: [u8; 32],
    pub digest: [u8; 32],
    pub size: u64,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secrets(..)")
    }
}

/// Size a plaintext of `n` bytes is padded to before encryption.
pub const fn padded_len(n: usize) -> usize {
    let mut b = MIN_BUCKET;
    while b < n {
        let next = b + b / 20;
        b = if next > b { next } else { b + 1 };
    }
    b
}

/// Encrypt a file. Returns the blob to upload and the secrets to send.
pub fn encrypt(plaintext: &[u8]) -> Result<(Vec<u8>, Secrets), Error> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::TooLarge);
    }
    let mut key = [0u8; 32];
    let mut nonce = [0u8; NONCE];
    getrandom::fill(&mut key).map_err(|_| Error::Random)?;
    getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;

    let mut padded = vec![0u8; padded_len(plaintext.len())];
    padded[..plaintext.len()].copy_from_slice(plaintext);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| Error::Corrupt)?;
    let ct = cipher
        .encrypt(&Nonce::from(nonce), padded.as_slice())
        .map_err(|_| Error::Corrupt);
    padded.zeroize();
    let ct = ct?;

    let mut blob = Vec::with_capacity(NONCE + ct.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);
    let digest: [u8; 32] = Sha256::digest(&blob).into();
    let secrets = Secrets {
        key,
        digest,
        size: plaintext.len() as u64,
    };
    key.zeroize();
    Ok((blob, secrets))
}

/// Check and decrypt a downloaded blob.
pub fn decrypt(blob: &[u8], secrets: &Secrets) -> Result<Vec<u8>, Error> {
    if blob.len() > MAX_BLOB {
        return Err(Error::TooLarge);
    }
    let digest: [u8; 32] = Sha256::digest(blob).into();
    if digest != secrets.digest {
        return Err(Error::Digest);
    }
    let size = usize::try_from(secrets.size).map_err(|_| Error::Corrupt)?;
    if size > MAX_PLAINTEXT || blob.len() != padded_len(size) + NONCE + TAG {
        return Err(Error::Corrupt);
    }
    let (nonce, ct) = blob.split_at(NONCE);
    let nonce: [u8; NONCE] = nonce.try_into().map_err(|_| Error::Corrupt)?;
    let cipher = Aes256Gcm::new_from_slice(&secrets.key).map_err(|_| Error::Corrupt)?;
    let mut padded = cipher
        .decrypt(&Nonce::from(nonce), ct)
        .map_err(|_| Error::Corrupt)?;
    if padded[size..].iter().any(|&b| b != 0) {
        padded.zeroize();
        return Err(Error::Corrupt);
    }
    padded.truncate(size);
    Ok(padded)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_at_bucket_edges() {
        for n in [0, 1, 540, 541, 542, 568, 569, 10_000, 1 << 20] {
            let data: Vec<u8> = (0..n).map(|i| (i % 251) as u8 + 1).collect();
            let (blob, s) = encrypt(&data).unwrap();
            assert_eq!(blob.len(), padded_len(n) + NONCE + TAG, "n={n}");
            assert_eq!(decrypt(&blob, &s).unwrap(), data, "n={n}");
        }
    }

    #[test]
    fn buckets_hide_exact_size_and_grow_by_five_percent() {
        assert_eq!(padded_len(0), 541);
        assert_eq!(padded_len(541), 541);
        assert_eq!(padded_len(542), 568);
        let mut prev = 0;
        let mut n = 1;
        while n <= MAX_PLAINTEXT {
            let p = padded_len(n);
            assert!(p >= n && p >= prev);
            // Never more than about 5% overhead above the minimum bucket.
            assert!(n < MIN_BUCKET || p <= n + n / 20 + 1, "n={n} p={p}");
            prev = p;
            n = n * 3 / 2 + 1;
        }
        // Two files a few bytes apart land in the same bucket.
        assert_eq!(padded_len(100_000), padded_len(100_100));
        // The whole 25 MiB range needs only a few hundred buckets.
        let mut buckets = 1;
        let mut b = MIN_BUCKET;
        while b < MAX_PLAINTEXT {
            b = padded_len(b + 1);
            buckets += 1;
        }
        assert!(buckets < 300, "{buckets}");
    }

    #[test]
    fn keys_and_nonces_are_fresh() {
        let (b1, s1) = encrypt(b"same").unwrap();
        let (b2, s2) = encrypt(b"same").unwrap();
        assert_ne!(s1.key, s2.key);
        assert_ne!(b1[..NONCE], b2[..NONCE]);
        assert_ne!(b1, b2);
    }

    #[test]
    fn substituted_tampered_or_mislabelled_blobs_are_refused() {
        let (blob, s) = encrypt(b"the real photo").unwrap();
        let (other, _) = encrypt(b"another photo").unwrap();
        // Server swaps in another blob.
        assert_eq!(decrypt(&other, &s), Err(Error::Digest));
        // One flipped bit anywhere.
        for i in [0, NONCE, blob.len() - 1] {
            let mut t = blob.clone();
            t[i] ^= 1;
            assert_eq!(decrypt(&t, &s), Err(Error::Digest));
        }
        // Right blob and digest but wrong key, or a lying size.
        let mut wrong = s.clone();
        wrong.key[0] ^= 1;
        assert_eq!(decrypt(&blob, &wrong), Err(Error::Corrupt));
        let mut lie = s.clone();
        lie.size = 3;
        assert_eq!(decrypt(&blob, &lie), Err(Error::Corrupt));
        lie.size = 2000;
        assert_eq!(decrypt(&blob, &lie), Err(Error::Corrupt));
        // Truncated blob that still matches its own digest.
        let short = &blob[..NONCE + 5];
        let mut s_short = s.clone();
        s_short.digest = Sha256::digest(short).into();
        assert_eq!(decrypt(short, &s_short), Err(Error::Corrupt));
    }

    #[test]
    fn plaintext_is_not_in_the_blob_and_limits_hold() {
        let secret = b"PLAINTEXT-MARKER-".repeat(50);
        let (blob, s) = encrypt(&secret).unwrap();
        assert!(!blob.windows(17).any(|w| w == b"PLAINTEXT-MARKER-"));
        assert_eq!(format!("{s:?}"), "Secrets(..)");
        assert_eq!(
            encrypt(&vec![0; MAX_PLAINTEXT + 1]).unwrap_err(),
            Error::TooLarge
        );
        const { assert!(MAX_BLOB > MAX_PLAINTEXT && MAX_BLOB < MAX_PLAINTEXT + MAX_PLAINTEXT / 19) };
    }
}
