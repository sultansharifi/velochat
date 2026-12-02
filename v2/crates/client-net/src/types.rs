//! Public request/response types. Byte fields are raw bytes; base64url
//! encoding happens only at the wire boundary.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// A WebAuthn ceremony started by the server. Pass `options` to the
/// platform authenticator unchanged.
#[derive(Debug, Clone, Deserialize)]
pub struct Ceremony {
    pub ceremony_id: Uuid,
    pub options: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct SignedIn {
    pub account_id: Uuid,
    pub device_id: Uuid,
}

/// Signed public key (base64url strings, as the server's `SignedKeyJson`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedKey {
    pub key_id: u32,
    pub public_key: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneTimeKey {
    pub key_id: u32,
    pub public_key: String,
}

/// Body of `PUT /v1/keys`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct KeyUpload {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_prekey: Option<SignedKey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kyber_last_resort: Option<SignedKey>,
    pub one_time_prekeys: Vec<OneTimeKey>,
    pub kyber_one_time_prekeys: Vec<SignedKey>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct KeyCounts {
    pub one_time_prekeys: i64,
    pub kyber_one_time_prekeys: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Bundle {
    pub device_id: Uuid,
    pub device_number: i16,
    pub registration_id: i32,
    pub identity_key: String,
    pub signed_prekey: SignedKey,
    pub kyber_prekey: SignedKey,
    pub one_time_prekey: Option<OneTimeKey>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Bundles {
    pub account_id: Uuid,
    pub devices: Vec<Bundle>,
}

#[derive(Debug, Clone)]
pub struct SenderCertificate {
    pub certificate: Vec<u8>,
    pub expires_at_ms: u64,
}

/// One ciphertext for one recipient device.
#[derive(Debug, Clone)]
pub struct Outgoing {
    pub device_id: Uuid,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Envelope {
    pub id: Uuid,
    pub payload: Vec<u8>,
    pub received_at: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UploadedAttachment {
    pub id: String,
    pub ttl_secs: u64,
}

/// Body of `PUT /v1/mls/keys` (base64url strings). `signature_key` and
/// `signature` go together: the device's MLS Ed25519 public key and its
/// libsignal identity key's signature over it.
#[derive(Debug, Clone, Default, Serialize)]
pub struct MlsUpload {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_resort: Option<String>,
    pub key_packages: Vec<String>,
}

/// One device's claimed KeyPackage with what vouches for it. The client must
/// check identity key -> signature key -> KeyPackage before using it.
#[derive(Debug, Clone, Deserialize)]
pub struct MlsMember {
    pub device_id: Uuid,
    pub device_number: i16,
    pub identity_key: String,
    pub signature_key: String,
    pub signature: String,
    pub key_package: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MlsMembers {
    pub account_id: Uuid,
    pub devices: Vec<MlsMember>,
}

/// Recipient accounts per group send (server limit).
pub const MAX_GROUP_ACCOUNTS: usize = 100;
/// Recipient devices per group send (server limit).
pub const MAX_GROUP_DEVICES: usize = 500;

/// One member account and the devices that should get a group message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRecipient {
    pub account: Uuid,
    pub devices: Vec<Uuid>,
}

/// Marks a group send as an MLS commit made in `epoch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupCommit {
    pub epoch: i64,
    /// SHA-256 of the next epoch's group token.
    pub next_token_hash: [u8; 32],
}

/// Why one member's devices did not match. `gone` means the account no
/// longer exists and should be removed from the group.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GroupMismatch {
    pub account: Uuid,
    pub missing_devices: Vec<Uuid>,
    pub extra_devices: Vec<Uuid>,
    pub gone: bool,
}
