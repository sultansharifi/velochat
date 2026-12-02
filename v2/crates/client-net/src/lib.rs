//! Typed client for the Velochat v2 HTTP API.
//!
//! This is the only code in the apps that talks to the server. It moves
//! opaque bytes (ciphertext, public keys, encrypted blobs) and never sees
//! plaintext or private keys other than the device's Ed25519 *auth* key,
//! which it uses only to sign refresh requests (proof of possession).
//!
//! Behaviour:
//! * Access tokens are refreshed automatically once on `401`, signed with the
//!   device auth key; a reused refresh token revokes the whole session on the
//!   server, and this client then reports [`Error::SignedOut`].
//! * Requests that are safe to repeat (GETs, acknowledgements, sends carrying
//!   an idempotency key) are retried on network errors, `5xx` and `429`, with
//!   backoff that honours `Retry-After`. Others are never retried.
//! * Secrets are zeroized on drop and never appear in `Debug` output.

use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

mod types;
pub use types::*;

/// Header carrying the MLS-derived group token (see server `delivery_api`).
pub const GROUP_TOKEN_HEADER: &str = "group-token";
/// Header carrying a recipient's unidentified access key.
pub const ACCESS_KEY_HEADER: &str = "unidentified-access-key";
/// Context string the server expects in refresh proofs (`server::pop`).
pub const REFRESH_CONTEXT: &[u8] = b"velochat-refresh-v1\0";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The server answered with an error status and code (`{"error": ".."}`).
    #[error("server error {status}: {code}")]
    Api { status: u16, code: String },
    /// A 1:1 send did not match the recipient's current devices. The caller
    /// must fetch bundles for `missing`, drop sessions for `extra` and resend.
    #[error("device list changed")]
    DeviceMismatch {
        missing: Vec<Uuid>,
        extra: Vec<Uuid>,
    },
    /// A group send named the wrong devices for some members. Nothing was
    /// delivered and the epoch did not change; fix the list and resend.
    #[error("group device list changed")]
    GroupMismatch { accounts: Vec<GroupMismatch> },
    /// The group moved past this sender's epoch: a commit made in an older
    /// epoch, or any send with the previous epoch's token. Nothing was
    /// delivered; process pending messages, then retry on the new epoch.
    #[error("stale group epoch")]
    StaleEpoch { epoch: i64 },
    /// No valid session any more (refresh failed or was never possible).
    /// The app must sign in again with the passkey.
    #[error("signed out")]
    SignedOut,
    /// Too many requests and retries were exhausted.
    #[error("rate limited")]
    RateLimited,
    /// Network failure after retries.
    #[error("network: {0}")]
    Network(String),
    /// The server sent something this client cannot parse.
    #[error("unexpected response")]
    Decode,
    /// Caller passed an invalid argument (checked before sending).
    #[error("invalid input: {0}")]
    Invalid(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Access + refresh tokens. Persist with [`Session::export`] inside the
/// encrypted client store only.
#[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct Session {
    access_token: String,
    refresh_token: String,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Session(..)")
    }
}

impl Session {
    pub fn new(access_token: String, refresh_token: String) -> Self {
        Self {
            access_token,
            refresh_token,
        }
    }
    /// (access, refresh) for storage in the encrypted store.
    pub fn export(&self) -> (Zeroizing<String>, Zeroizing<String>) {
        (
            Zeroizing::new(self.access_token.clone()),
            Zeroizing::new(self.refresh_token.clone()),
        )
    }
}

/// Retry policy for repeatable requests.
#[derive(Clone, Copy, Debug)]
pub struct RetryPolicy {
    pub attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            attempts: 4,
            base_delay: Duration::from_millis(250),
            max_delay: Duration::from_secs(8),
        }
    }
}

struct Inner {
    session: Option<Session>,
    auth_key: Option<SigningKey>,
}

/// API client. Cheap to clone; clones share the session.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    base: url::Url,
    retry: RetryPolicy,
    inner: Arc<Mutex<Inner>>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("base", &self.base.as_str())
            .finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Auth {
    None,
    Bearer,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Repeat {
    Safe,
    Never,
}

enum Body {
    Empty,
    Json(Value),
    Bytes(Vec<u8>),
}

impl Client {
    /// `base` is the API origin, e.g. `https://api.example.org/`.
    /// Only `https` is accepted, except `http://127.0.0.1`/`localhost` for tests.
    pub fn new(base: &str) -> Result<Self> {
        let base = url::Url::parse(base).map_err(|_| Error::Invalid("base url"))?;
        let local = matches!(base.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
        if base.scheme() != "https" && !(base.scheme() == "http" && local) {
            return Err(Error::Invalid("base url must be https"));
        }
        let http = reqwest::Client::builder()
            .https_only(base.scheme() == "https")
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("velochat-client")
            .build()
            .map_err(|e| Error::Network(e.to_string()))?;
        Ok(Self {
            http,
            base,
            retry: RetryPolicy::default(),
            inner: Arc::new(Mutex::new(Inner {
                session: None,
                auth_key: None,
            })),
        })
    }

    pub fn with_retry(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    /// Restore a stored session and the device auth key (32-byte Ed25519 seed).
    pub async fn restore(&self, session: Session, auth_key_seed: &[u8; 32]) {
        let mut g = self.inner.lock().await;
        g.session = Some(session);
        g.auth_key = Some(SigningKey::from_bytes(auth_key_seed));
    }

    /// Current session, to persist after a refresh rotated it.
    pub async fn session(&self) -> Option<Session> {
        self.inner.lock().await.session.clone()
    }

    pub async fn is_signed_in(&self) -> bool {
        self.inner.lock().await.session.is_some()
    }

    // ------------------------------------------------------------------
    // Accounts and sessions
    // ------------------------------------------------------------------

    /// Start passkey registration. `options` go to the platform authenticator.
    pub async fn register_start(&self, username: &str) -> Result<Ceremony> {
        self.call(
            Method::POST,
            "v1/register/start",
            Auth::None,
            Repeat::Never,
            Body::Json(serde_json::json!({ "username": username })),
            &[],
        )
        .await
    }

    /// Finish registration with the authenticator's credential JSON and this
    /// device's public keys. `auth_key_seed` is the device's Ed25519 auth key;
    /// only its public half is sent.
    pub async fn register_finish(
        &self,
        ceremony_id: Uuid,
        credential: Value,
        identity_key: &[u8],
        registration_id: i32,
        auth_key_seed: &[u8; 32],
    ) -> Result<SignedIn> {
        self.finish(
            "v1/register/finish",
            ceremony_id,
            credential,
            identity_key,
            registration_id,
            auth_key_seed,
        )
        .await
    }

    pub async fn login_start(&self, username: &str) -> Result<Ceremony> {
        self.call(
            Method::POST,
            "v1/login/start",
            Auth::None,
            Repeat::Never,
            Body::Json(serde_json::json!({ "username": username })),
            &[],
        )
        .await
    }

    pub async fn login_finish(
        &self,
        ceremony_id: Uuid,
        credential: Value,
        identity_key: &[u8],
        registration_id: i32,
        auth_key_seed: &[u8; 32],
    ) -> Result<SignedIn> {
        self.finish(
            "v1/login/finish",
            ceremony_id,
            credential,
            identity_key,
            registration_id,
            auth_key_seed,
        )
        .await
    }

    async fn finish(
        &self,
        path: &str,
        ceremony_id: Uuid,
        credential: Value,
        identity_key: &[u8],
        registration_id: i32,
        auth_key_seed: &[u8; 32],
    ) -> Result<SignedIn> {
        let key = SigningKey::from_bytes(auth_key_seed);
        let body = serde_json::json!({
            "ceremony_id": ceremony_id,
            "credential": credential,
            "device": {
                "identity_key": B64.encode(identity_key),
                "registration_id": registration_id,
                "auth_key": B64.encode(key.verifying_key().as_bytes()),
            }
        });
        let raw: SignedInJson = self
            .call(
                Method::POST,
                path,
                Auth::None,
                Repeat::Never,
                Body::Json(body),
                &[],
            )
            .await?;
        let mut g = self.inner.lock().await;
        g.session = Some(Session::new(raw.access_token, raw.refresh_token));
        g.auth_key = Some(key);
        Ok(SignedIn {
            account_id: raw.account_id,
            device_id: raw.device_id,
        })
    }

    pub async fn whoami(&self) -> Result<SignedIn> {
        self.call(
            Method::GET,
            "v1/session",
            Auth::Bearer,
            Repeat::Safe,
            Body::Empty,
            &[],
        )
        .await
    }

    /// Rotate tokens now (normally done automatically on 401).
    pub async fn refresh(&self) -> Result<()> {
        let mut g = self.inner.lock().await;
        self.refresh_locked(&mut g).await
    }

    async fn refresh_locked(&self, g: &mut Inner) -> Result<()> {
        let (Some(session), Some(key)) = (g.session.as_ref(), g.auth_key.as_ref()) else {
            return Err(Error::SignedOut);
        };
        let raw = B64
            .decode(&session.refresh_token)
            .map_err(|_| Error::SignedOut)?;
        let hash: [u8; 32] = Sha256::digest(&raw).into();
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::Invalid("clock"))?
            .as_secs();
        let mut msg = Vec::with_capacity(REFRESH_CONTEXT.len() + 40);
        msg.extend_from_slice(REFRESH_CONTEXT);
        msg.extend_from_slice(&hash);
        msg.extend_from_slice(&ts.to_be_bytes());
        let sig = B64.encode(key.sign(&msg).to_bytes());
        let body = serde_json::json!({
            "refresh_token": session.refresh_token,
            "timestamp": ts,
            "signature": sig,
        });
        // Never retried: a refresh token is single-use, and a replay after a
        // lost response would look like reuse and revoke the session.
        let res = self
            .send_once(
                Method::POST,
                "v1/session/refresh",
                None,
                &Body::Json(body),
                &[],
            )
            .await;
        match res {
            Ok((status, bytes)) if status.is_success() => {
                let t: TokensJson = serde_json::from_slice(&bytes).map_err(|_| Error::Decode)?;
                g.session = Some(Session::new(t.access_token, t.refresh_token));
                Ok(())
            }
            Ok((StatusCode::UNAUTHORIZED, _)) => {
                g.session = None;
                Err(Error::SignedOut)
            }
            Ok((status, bytes)) => Err(api_error(status, &bytes)),
            Err(e) => Err(e),
        }
    }

    /// Sign this device out. The local session is dropped even if the server
    /// cannot be reached.
    pub async fn logout(&self) -> Result<()> {
        let r = self
            .call::<Value>(
                Method::POST,
                "v1/session/logout",
                Auth::Bearer,
                Repeat::Safe,
                Body::Empty,
                &[],
            )
            .await;
        self.inner.lock().await.session = None;
        r.map(|_| ())
    }

    /// Sign out every device of this account.
    pub async fn logout_all(&self) -> Result<()> {
        let r = self
            .call::<Value>(
                Method::POST,
                "v1/session/logout-all",
                Auth::Bearer,
                Repeat::Safe,
                Body::Empty,
                &[],
            )
            .await;
        self.inner.lock().await.session = None;
        r.map(|_| ())
    }

    // ------------------------------------------------------------------
    // Keys
    // ------------------------------------------------------------------

    pub async fn upload_keys(&self, keys: &KeyUpload) -> Result<()> {
        let body = serde_json::to_value(keys).map_err(|_| Error::Invalid("keys"))?;
        self.call::<Value>(
            Method::PUT,
            "v1/keys",
            Auth::Bearer,
            Repeat::Never,
            Body::Json(body),
            &[],
        )
        .await
        .map(|_| ())
    }

    pub async fn key_counts(&self) -> Result<KeyCounts> {
        self.call(
            Method::GET,
            "v1/keys/count",
            Auth::Bearer,
            Repeat::Safe,
            Body::Empty,
            &[],
        )
        .await
    }

    /// Publish this device's MLS signature key (with the identity key's
    /// signature over it) and/or KeyPackages for groups. Not retried: a
    /// repeated upload of the same KeyPackages would be rejected.
    pub async fn upload_mls(&self, keys: &MlsUpload) -> Result<()> {
        let body = serde_json::to_value(keys).map_err(|_| Error::Invalid("mls keys"))?;
        self.call::<Value>(
            Method::PUT,
            "v1/mls/keys",
            Auth::Bearer,
            Repeat::Never,
            Body::Json(body),
            &[],
        )
        .await
        .map(|_| ())
    }

    /// Remaining one-time KeyPackages of this device.
    pub async fn mls_key_package_count(&self) -> Result<i64> {
        #[derive(Deserialize)]
        struct Count {
            key_packages: i64,
        }
        let c: Count = self
            .call(
                Method::GET,
                "v1/mls/keys/count",
                Auth::Bearer,
                Repeat::Safe,
                Body::Empty,
                &[],
            )
            .await?;
        Ok(c.key_packages)
    }

    /// One KeyPackage per active device of `account`, for adding it to a
    /// group. Claiming consumes one-time KeyPackages, so it is not retried.
    pub async fn claim_key_packages(&self, account: Uuid) -> Result<MlsMembers> {
        self.call(
            Method::GET,
            &format!("v1/mls/key-packages/{account}"),
            Auth::Bearer,
            Repeat::Never,
            Body::Empty,
            &[],
        )
        .await
    }

    /// Exact-match username lookup. Returns `None` when no such user exists.
    /// Every call counts against a server-side quota, found or not, so it is
    /// never retried.
    pub async fn lookup_username(&self, name: &str) -> Result<Option<Uuid>> {
        let valid = (5..=32).contains(&name.len())
            && name.starts_with(|c: char| c.is_ascii_alphabetic())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid {
            return Err(Error::Invalid("username"));
        }
        #[derive(Deserialize)]
        struct Found {
            account_id: Uuid,
        }
        let path = format!("v1/username/{}", name.to_ascii_lowercase());
        match self
            .call::<Found>(
                Method::GET,
                &path,
                Auth::Bearer,
                Repeat::Never,
                Body::Empty,
                &[],
            )
            .await
        {
            Ok(f) => Ok(Some(f.account_id)),
            Err(Error::Api { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Prekey bundles for every active device of `account`. Each call
    /// consumes one-time prekeys, so it is not retried automatically.
    pub async fn bundles(&self, account: Uuid) -> Result<Bundles> {
        self.call(
            Method::GET,
            &format!("v1/keys/bundles/{account}"),
            Auth::Bearer,
            Repeat::Never,
            Body::Empty,
            &[],
        )
        .await
    }

    pub async fn sender_certificate(&self) -> Result<SenderCertificate> {
        let raw: SenderCertJson = self
            .call(
                Method::GET,
                "v1/certificate/sender",
                Auth::Bearer,
                Repeat::Safe,
                Body::Empty,
                &[],
            )
            .await?;
        Ok(SenderCertificate {
            certificate: B64.decode(raw.certificate).map_err(|_| Error::Decode)?,
            expires_at_ms: raw.expires_at,
        })
    }

    // ------------------------------------------------------------------
    // Delivery
    // ------------------------------------------------------------------

    /// Send one ciphertext per recipient device. `idempotency_key` (16..=32
    /// bytes) makes the send safe to repeat, so it is retried on failure.
    pub async fn send(
        &self,
        recipient: Uuid,
        idempotency_key: &[u8],
        messages: &[Outgoing],
    ) -> Result<()> {
        if !(16..=32).contains(&idempotency_key.len()) {
            return Err(Error::Invalid("idempotency key must be 16..=32 bytes"));
        }
        if messages.is_empty() {
            return Err(Error::Invalid("no messages"));
        }
        let body = serde_json::json!({
            "recipient": recipient,
            "idempotency_key": B64.encode(idempotency_key),
            "messages": messages.iter().map(|m| serde_json::json!({
                "device_id": m.device_id,
                "payload": B64.encode(&m.payload),
            })).collect::<Vec<_>>(),
        });
        self.call::<Value>(
            Method::POST,
            "v1/messages",
            Auth::Bearer,
            Repeat::Safe,
            Body::Json(body),
            &[],
        )
        .await
        .map(|_| ())
    }

    /// Pending envelopes for this device, oldest first (at most 100).
    pub async fn fetch(&self) -> Result<Vec<Envelope>> {
        let raw: FetchJson = self
            .call(
                Method::GET,
                "v1/messages",
                Auth::Bearer,
                Repeat::Safe,
                Body::Empty,
                &[],
            )
            .await?;
        raw.messages
            .into_iter()
            .map(|e| {
                Ok(Envelope {
                    id: e.id,
                    payload: B64.decode(e.payload).map_err(|_| Error::Decode)?,
                    received_at: e.received_at,
                })
            })
            .collect()
    }

    /// Delete processed envelopes. Call only after they are stored locally.
    pub async fn ack(&self, ids: &[Uuid]) -> Result<u64> {
        if ids.is_empty() {
            return Ok(0);
        }
        let mut total = 0;
        for chunk in ids.chunks(100) {
            let r: AckJson = self
                .call(
                    Method::POST,
                    "v1/messages/ack",
                    Auth::Bearer,
                    Repeat::Safe,
                    Body::Json(serde_json::json!({ "ids": chunk })),
                    &[],
                )
                .await?;
            total += r.acknowledged.max(0) as u64;
        }
        Ok(total)
    }

    // ------------------------------------------------------------------
    // Attachments (already encrypted by `velochat-attachment`)
    // ------------------------------------------------------------------

    pub async fn upload_attachment(&self, blob: Vec<u8>) -> Result<UploadedAttachment> {
        // Not repeatable: each upload makes a new random id. The caller may
        // retry by calling again (a lost first upload simply expires).
        self.call(
            Method::POST,
            "v1/attachments",
            Auth::Bearer,
            Repeat::Never,
            Body::Bytes(blob),
            &[],
        )
        .await
    }

    pub async fn download_attachment(&self, id: &str) -> Result<Vec<u8>> {
        if id.is_empty()
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::Invalid("attachment id"));
        }
        self.call_bytes(
            Method::GET,
            &format!("v1/attachments/{id}"),
            Auth::Bearer,
            Repeat::Safe,
            Body::Empty,
        )
        .await
    }

    // ------------------------------------------------------------------
    // Groups (MLS delivery)
    // ------------------------------------------------------------------

    /// Register a new group id with the hash of its epoch-0 group token.
    /// Needs a signed-in device; the server learns only that this account
    /// created some group. Not retried: a lost response shows up as
    /// `Api { status: 409, code: "group_exists" }` on a second try.
    pub async fn create_group(&self, group_id: &[u8], token_hash: &[u8; 32]) -> Result<()> {
        check_group_id(group_id)?;
        let body = serde_json::json!({
            "group_id": B64.encode(group_id),
            "token_hash": B64.encode(token_hash),
        });
        self.call::<Value>(
            Method::POST,
            "v1/groups",
            Auth::Bearer,
            Repeat::Never,
            Body::Json(body),
            &[],
        )
        .await
        .map(|_| ())
    }

    /// Send one MLS message to every listed member device and return the
    /// group's epoch after it. No account credentials are sent: `token` (the
    /// epoch's MLS exporter secret) is the authorisation, so the server does
    /// not learn which member wrote.
    ///
    /// For a commit, pass the epoch it was made in and the SHA-256 of the
    /// next epoch's token; the server then moves the group forward. Commits
    /// are not retried (a lost success would make the retry stale); plain
    /// messages are, since `idempotency_key` stores them only once.
    pub async fn group_send(
        &self,
        group_id: &[u8],
        token: &[u8; 32],
        commit: Option<GroupCommit>,
        payload: &[u8],
        idempotency_key: &[u8],
        recipients: &[GroupRecipient],
    ) -> Result<i64> {
        check_group_id(group_id)?;
        if !(16..=32).contains(&idempotency_key.len()) {
            return Err(Error::Invalid("idempotency key must be 16..=32 bytes"));
        }
        if payload.is_empty() {
            return Err(Error::Invalid("empty payload"));
        }
        let devices: usize = recipients.iter().map(|r| r.devices.len()).sum();
        if recipients.is_empty()
            || recipients.len() > MAX_GROUP_ACCOUNTS
            || devices > MAX_GROUP_DEVICES
            || recipients.iter().any(|r| r.devices.is_empty())
        {
            return Err(Error::Invalid("group recipients"));
        }
        let mut seen = std::collections::HashSet::new();
        if !recipients.iter().all(|r| seen.insert(r.account)) {
            return Err(Error::Invalid("duplicate group recipient"));
        }
        let mut body = serde_json::json!({
            "payload": B64.encode(payload),
            "idempotency_key": B64.encode(idempotency_key),
            "recipients": recipients.iter().map(|r| serde_json::json!({
                "account": r.account,
                "devices": r.devices,
            })).collect::<Vec<_>>(),
        });
        if let Some(c) = &commit {
            if c.epoch < 0 {
                return Err(Error::Invalid("negative epoch"));
            }
            body["commit_epoch"] = c.epoch.into();
            body["next_token_hash"] = B64.encode(c.next_token_hash).into();
        }
        #[derive(Deserialize)]
        struct Sent {
            epoch: i64,
        }
        let token = Zeroizing::new(B64.encode(token));
        let r: Sent = self
            .call(
                Method::POST,
                &format!("v1/groups/{}/messages", B64.encode(group_id)),
                Auth::None,
                if commit.is_some() {
                    Repeat::Never
                } else {
                    Repeat::Safe
                },
                Body::Json(body),
                &[(GROUP_TOKEN_HEADER, token.to_string())],
            )
            .await?;
        Ok(r.epoch)
    }

    // ------------------------------------------------------------------
    // Transport
    // ------------------------------------------------------------------

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        auth: Auth,
        repeat: Repeat,
        body: Body,
        headers: &[(&str, String)],
    ) -> Result<T> {
        let bytes = self
            .call_raw(method, path, auth, repeat, body, headers)
            .await?;
        if bytes.is_empty() {
            return serde_json::from_value(Value::Null).map_err(|_| Error::Decode);
        }
        serde_json::from_slice(&bytes).map_err(|_| Error::Decode)
    }

    async fn call_bytes(
        &self,
        method: Method,
        path: &str,
        auth: Auth,
        repeat: Repeat,
        body: Body,
    ) -> Result<Vec<u8>> {
        self.call_raw(method, path, auth, repeat, body, &[]).await
    }

    async fn call_raw(
        &self,
        method: Method,
        path: &str,
        auth: Auth,
        repeat: Repeat,
        body: Body,
        headers: &[(&str, String)],
    ) -> Result<Vec<u8>> {
        let mut refreshed = false;
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let token = match auth {
                Auth::None => None,
                Auth::Bearer => {
                    let g = self.inner.lock().await;
                    match g.session.as_ref() {
                        Some(s) => Some(Zeroizing::new(s.access_token.clone())),
                        None => return Err(Error::SignedOut),
                    }
                }
            };
            let res = self
                .send_once(
                    method.clone(),
                    path,
                    token.as_ref().map(|t| t.as_str()),
                    &body,
                    headers,
                )
                .await;
            let retryable_left = repeat == Repeat::Safe && attempt < self.retry.attempts;
            match res {
                Ok((status, bytes)) if status.is_success() => return Ok(bytes),
                Ok((StatusCode::UNAUTHORIZED, _)) if auth == Auth::Bearer && !refreshed => {
                    refreshed = true;
                    let mut g = self.inner.lock().await;
                    // Another task may already have rotated the token.
                    let current = g.session.as_ref().map(|s| s.access_token.as_str());
                    if current == token.as_ref().map(|t| t.as_str()) {
                        self.refresh_locked(&mut g).await?;
                    }
                    attempt -= 1;
                    continue;
                }
                Ok((StatusCode::UNAUTHORIZED, _)) if auth == Auth::Bearer => {
                    return Err(Error::SignedOut);
                }
                Ok((StatusCode::CONFLICT, bytes)) => {
                    if let Ok(m) = serde_json::from_slice::<ConflictJson>(&bytes) {
                        match (m.error.as_str(), m.accounts, m.epoch) {
                            ("device_mismatch", Some(accounts), _) => {
                                return Err(Error::GroupMismatch { accounts });
                            }
                            ("device_mismatch", None, _) => {
                                return Err(Error::DeviceMismatch {
                                    missing: m.missing_devices,
                                    extra: m.extra_devices,
                                });
                            }
                            ("stale_epoch", _, Some(epoch)) => {
                                return Err(Error::StaleEpoch { epoch });
                            }
                            _ => {}
                        }
                    }
                    return Err(api_error(StatusCode::CONFLICT, &bytes));
                }
                Ok((status, bytes))
                    if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() =>
                {
                    if !retryable_left {
                        return Err(if status == StatusCode::TOO_MANY_REQUESTS {
                            Error::RateLimited
                        } else {
                            api_error(status, &bytes)
                        });
                    }
                    tokio::time::sleep(self.backoff(attempt)).await;
                }
                Ok((status, bytes)) => return Err(api_error(status, &bytes)),
                Err(e) => {
                    if !retryable_left {
                        return Err(e);
                    }
                    tokio::time::sleep(self.backoff(attempt)).await;
                }
            }
        }
    }

    fn backoff(&self, attempt: u32) -> Duration {
        let exp = self
            .retry
            .base_delay
            .saturating_mul(1u32 << attempt.min(16).saturating_sub(1));
        let capped = exp.min(self.retry.max_delay);
        // Up to 50 % jitter so many clients don't retry in lockstep.
        let mut b = [0u8; 2];
        let _ = getrandom::fill(&mut b);
        let jitter = u16::from_le_bytes(b) as u32 % 500;
        capped + capped.mul_f64(jitter as f64 / 1000.0)
    }

    async fn send_once(
        &self,
        method: Method,
        path: &str,
        bearer: Option<&str>,
        body: &Body,
        headers: &[(&str, String)],
    ) -> Result<(StatusCode, Vec<u8>)> {
        let url = self.base.join(path).map_err(|_| Error::Invalid("path"))?;
        let mut req = self.http.request(method, url);
        if let Some(t) = bearer {
            req = req.bearer_auth(t);
        }
        for (k, v) in headers {
            req = req.header(*k, v);
        }
        req = match body {
            Body::Empty => req,
            Body::Json(v) => req.json(v),
            Body::Bytes(b) => req
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(b.clone()),
        };
        let res = req
            .send()
            .await
            .map_err(|e| Error::Network(e.without_url().to_string()))?;
        let status = res.status();
        let bytes = res
            .bytes()
            .await
            .map_err(|e| Error::Network(e.without_url().to_string()))?;
        Ok((status, bytes.to_vec()))
    }
}

/// Group ids are 16..=64 random bytes chosen by the creator.
fn check_group_id(id: &[u8]) -> Result<()> {
    if (16..=64).contains(&id.len()) {
        Ok(())
    } else {
        Err(Error::Invalid("group id must be 16..=64 bytes"))
    }
}

fn api_error(status: StatusCode, bytes: &[u8]) -> Error {
    #[derive(Deserialize)]
    struct E {
        error: String,
    }
    let code = serde_json::from_slice::<E>(bytes)
        .map(|e| e.error)
        .unwrap_or_else(|_| "unknown".into());
    Error::Api {
        status: status.as_u16(),
        code,
    }
}

#[derive(Deserialize)]
struct TokensJson {
    access_token: String,
    refresh_token: String,
}

#[derive(Deserialize)]
struct SignedInJson {
    account_id: Uuid,
    device_id: Uuid,
    access_token: String,
    refresh_token: String,
}

#[derive(Deserialize)]
struct SenderCertJson {
    certificate: String,
    expires_at: u64,
}

#[derive(Deserialize)]
struct EnvelopeJson {
    id: Uuid,
    payload: String,
    received_at: i64,
}

#[derive(Deserialize)]
struct FetchJson {
    messages: Vec<EnvelopeJson>,
}

#[derive(Deserialize)]
struct AckJson {
    acknowledged: i64,
}

#[derive(Deserialize)]
struct ConflictJson {
    error: String,
    #[serde(default)]
    missing_devices: Vec<Uuid>,
    #[serde(default)]
    extra_devices: Vec<Uuid>,
    accounts: Option<Vec<GroupMismatch>>,
    epoch: Option<i64>,
}
