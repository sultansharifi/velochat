//! Sender certificates for libsignal sealed sender.
//!
//! A sender certificate binds (account, device number, identity key) for a
//! short time and is signed with the server certificate's key. The server
//! certificate is in turn signed offline by a trust root whose public key
//! ships in the apps. A recipient decrypts a sealed message, checks the
//! certificate against the trust root and learns who wrote it; the server
//! never stores or sees the sender inside the envelope.

use libsignal_protocol::{
    DeviceId, PrivateKey, PublicKey, SenderCertificate, ServerCertificate, Timestamp,
};
use rand::TryRngCore as _;
use uuid::Uuid;

use crate::config::SenderCertConfig;

/// How long a sender certificate is valid. Clients refresh well before.
pub const SENDER_CERT_TTL_MS: u64 = 24 * 60 * 60 * 1000;

pub struct SenderCertIssuer {
    server_cert: ServerCertificate,
    key: PrivateKey,
}

#[derive(Debug, thiserror::Error)]
pub enum IssueError {
    #[error("stored device data is not usable for a certificate")]
    BadDevice,
    #[error("signing failed")]
    Signing,
}

impl SenderCertIssuer {
    /// Config parsing has already checked that the key matches the cert.
    pub fn from_config(c: &SenderCertConfig) -> Option<Self> {
        use base64::Engine;
        let key = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(c.signing_key.expose())
            .ok()?;
        Some(Self {
            server_cert: ServerCertificate::deserialize(&c.server_certificate).ok()?,
            key: PrivateKey::deserialize(&key).ok()?,
        })
    }

    /// Returns (serialized certificate, expiry in Unix milliseconds).
    pub fn issue(
        &self,
        account: Uuid,
        device_number: i16,
        identity_key: &[u8],
        now_ms: u64,
    ) -> Result<(Vec<u8>, u64), IssueError> {
        let n = u8::try_from(device_number).map_err(|_| IssueError::BadDevice)?;
        let device = DeviceId::new(n).map_err(|_| IssueError::BadDevice)?;
        let ik = PublicKey::deserialize(identity_key).map_err(|_| IssueError::BadDevice)?;
        let expires = now_ms.saturating_add(SENDER_CERT_TTL_MS);
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let cert = SenderCertificate::new(
            account.to_string(),
            None,
            ik,
            device,
            Timestamp::from_epoch_millis(expires),
            self.server_cert.clone(),
            &self.key,
            &mut rng,
        )
        .map_err(|_| IssueError::Signing)?;
        let bytes = cert.serialized().map_err(|_| IssueError::Signing)?.to_vec();
        Ok((bytes, expires))
    }
}
