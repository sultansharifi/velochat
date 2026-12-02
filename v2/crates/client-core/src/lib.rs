//! Velochat client core.
//!
//! The only API the apps call. It owns the encrypted store
//! (`velochat-client-store`) and the network client (`velochat-client-net`)
//! and turns user intent ("send this text to Bob") into end-to-end encrypted
//! traffic. Dart/UI code never sees keys, sessions or other people's
//! ciphertext; it gets [`MessageView`]s and [`Update`]s.
//!
//! Every message is a sealed-sender libsignal message carrying a padded
//! [`event::Event`], so the server learns neither content nor sender.
//!
//! Threading: the store is single-threaded (`Rc`), so a `Core` lives on one
//! thread; the app bridge runs it on a dedicated actor thread.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, SystemTime};

use libsignal_protocol::{
    kem, sealed_sender_decrypt, sealed_sender_encrypt, DeviceId, GenericSignedPreKey as _,
    IdentityKey, IdentityKeyPair, IdentityKeyStore as _, KeyPair, KyberPreKeyId, KyberPreKeyRecord,
    KyberPreKeyStore as _, PreKeyBundle, PreKeyId, PreKeyRecord, PreKeyStore as _, ProtocolAddress,
    PublicKey, SenderCertificate, SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord,
    SignedPreKeyStore as _, Timestamp,
};
use rand::rngs::OsRng;
use rand::{Rng as _, TryRngCore as _};
use serde_json::Value;
use uuid::Uuid;
pub use velochat_client_net as net;
use velochat_client_store::{
    ConversationState, Cursor, EncryptedStore, StoreError, StoreKey, StoredMessage,
};
use zeroize::Zeroizing;

pub mod event;
use event::{Event, Kind, MessageId, StoredBody};
mod group;
pub use group::{GroupView, MAX_GROUP_MEMBERS, MLS_BATCH, MLS_LOW, VOUCH_CONTEXT};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider as _;

/// One-time prekeys kept on the server; refilled below [`PREKEY_LOW`].
pub const PREKEY_BATCH: u32 = 50;
pub const PREKEY_LOW: i64 = 10;
const KYBER_PER_UPLOAD: usize = 12;

/// The platform's passkey authenticator (Android Credential Manager, iOS
/// AuthenticationServices, WebAuthn in browsers). Options and answers are
/// the standard WebAuthn JSON.
pub trait Passkey {
    fn create(&mut self, options: &Value) -> std::result::Result<Value, String>;
    fn get(&mut self, options: &Value) -> std::result::Result<Value, String>;
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("network: {0}")]
    Net(#[from] net::Error),
    #[error("crypto: {0}")]
    Crypto(String),
    #[error("passkey: {0}")]
    Passkey(String),
    /// A contact's safety number changed. Nothing was sent; the user must
    /// review and accept the new key (see safety numbers) before retrying.
    #[error("identity key changed")]
    IdentityChanged { account: Uuid },
    #[error("invalid: {0}")]
    Invalid(&'static str),
    #[error("not registered")]
    NotRegistered,
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<SignalProtocolError> for Error {
    fn from(e: SignalProtocolError) -> Self {
        Error::Crypto(e.to_string())
    }
}

/// Map any crypto-library error (libsignal has several) to [`Error::Crypto`].
trait Cx<T> {
    fn cx(self) -> Result<T>;
}

impl<T, E: std::fmt::Display> Cx<T> for std::result::Result<T, E> {
    fn cx(self) -> Result<T> {
        self.map_err(|e| Error::Crypto(e.to_string()))
    }
}

impl From<event::EventError> for Error {
    fn from(_: event::EventError) -> Self {
        Error::Invalid("event")
    }
}

/// Server address and the pinned sealed-sender trust root (33-byte
/// serialized public key), shipped inside the app.
#[derive(Clone)]
pub struct ServerConfig {
    pub url: String,
    pub trust_root: Vec<u8>,
}

/// A message as the UI shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageView {
    pub id: MessageId,
    pub from_me: bool,
    pub sender_account: Option<Uuid>,
    pub sent_at: i64,
    pub received_at: i64,
    pub text: String,
    pub reply_to: Option<MessageId>,
    pub edited: bool,
    pub deleted: bool,
    /// (account, emoji)
    pub reactions: Vec<(Uuid, String)>,
}

/// What `receive` changed, for the UI to refresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update {
    Message {
        conversation: Uuid,
        id: MessageId,
    },
    Changed {
        conversation: Uuid,
        id: MessageId,
    },
    /// A group was joined, renamed or its members changed.
    Group {
        conversation: Uuid,
    },
    /// An envelope that could not be decrypted or parsed; it was dropped.
    Undecryptable,
}

const K_SERVER: &str = "server_url";
const K_ROOT: &str = "trust_root";
const K_ACCOUNT: &str = "account";
const K_DEVICE: &str = "device";
const K_SEED: &str = "auth_seed";
const K_ACCESS: &str = "access_token";
const K_REFRESH: &str = "refresh_token";
const K_NEXT_ID: &str = "next_key_id";

pub struct Core {
    store: EncryptedStore,
    net: net::Client,
    account: Uuid,
    device: Uuid,
    trust_root: PublicKey,
    cert: Option<SenderCertificate>,
    /// OpenMLS state, loaded from and saved to the encrypted store.
    mls: OpenMlsRustCrypto,
    /// Updates from a receive done inside a send (group catch-up), handed
    /// out by the next `receive`.
    missed: Vec<Update>,
}

impl std::fmt::Debug for Core {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Core").finish_non_exhaustive()
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn rng() -> rand::rngs::OsRng {
    OsRng
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.unwrap_err().fill(&mut b[..]);
    b
}

fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn unb64(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| Error::Invalid("base64 from server"))
}

fn account_of(sender: &str) -> Option<Uuid> {
    sender.split_once('.').and_then(|(a, _)| a.parse().ok())
}

/// A registration or sign-in waiting for the platform passkey. The app
/// shows `options` to the authenticator (`navigator.credentials.create` or
/// `.get` shape), then hands the answer to [`Enrolment::finish`]. Splitting
/// the two lets the UI run the passkey prompt on its own thread.
pub struct Enrolment {
    client: net::Client,
    server: ServerConfig,
    trust_root: PublicKey,
    identity: IdentityKeyPair,
    registration_id: u32,
    seed: Zeroizing<[u8; 32]>,
    ceremony_id: Uuid,
    new_account: bool,
}

impl std::fmt::Debug for Enrolment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Enrolment")
            .field("new_account", &self.new_account)
            .finish_non_exhaustive()
    }
}

impl Enrolment {
    /// Start creating an account (`new_account`) or adding this device to an
    /// existing one. Returns the WebAuthn options for the passkey prompt.
    pub async fn begin(
        server: &ServerConfig,
        username: &str,
        new_account: bool,
    ) -> Result<(Self, Value)> {
        let trust_root =
            PublicKey::deserialize(&server.trust_root).map_err(|_| Error::Invalid("trust root"))?;
        let client = net::Client::new(&server.url)?;
        let c = if new_account {
            client.register_start(username).await?
        } else {
            client.login_start(username).await?
        };
        let mut r = rng().unwrap_err();
        let identity = IdentityKeyPair::generate(&mut r);
        let registration_id: u32 = r.random_range(1..16380);
        Ok((
            Self {
                client,
                server: server.clone(),
                trust_root,
                identity,
                registration_id,
                seed: Zeroizing::new(random::<32>()),
                ceremony_id: c.ceremony_id,
                new_account,
            },
            c.options,
        ))
    }

    /// Finish with the authenticator's answer: the server verifies the
    /// passkey, then the encrypted store is created at `path` and prekeys
    /// are published.
    pub async fn finish(self, path: &Path, key: &StoreKey, credential: Value) -> Result<Core> {
        let identity_key = self.identity.identity_key().serialize();
        let signed = if self.new_account {
            self.client
                .register_finish(
                    self.ceremony_id,
                    credential,
                    &identity_key,
                    self.registration_id as i32,
                    &self.seed,
                )
                .await?
        } else {
            self.client
                .login_finish(
                    self.ceremony_id,
                    credential,
                    &identity_key,
                    self.registration_id as i32,
                    &self.seed,
                )
                .await?
        };
        let store = EncryptedStore::create(path, key, &self.identity, self.registration_id)?;
        store.meta_put(K_SERVER, self.server.url.as_bytes())?;
        store.meta_put(K_ROOT, &self.server.trust_root)?;
        store.meta_put(K_ACCOUNT, signed.account_id.as_bytes())?;
        store.meta_put(K_DEVICE, signed.device_id.as_bytes())?;
        store.meta_put(K_SEED, &self.seed[..])?;
        let mut core = Core {
            store,
            net: self.client,
            account: signed.account_id,
            device: signed.device_id,
            trust_root: self.trust_root,
            cert: None,
            mls: OpenMlsRustCrypto::default(),
            missed: Vec::new(),
        };
        core.save_session().await?;
        core.publish_prekeys(true).await?;
        core.publish_mls().await?;
        Ok(core)
    }
}

impl Core {
    /// Create a new account on this device: fresh identity key, passkey,
    /// prekeys. `path` is the SQLCipher file; `key` comes from the platform
    /// keystore.
    pub async fn register(
        path: &Path,
        key: &StoreKey,
        server: &ServerConfig,
        username: &str,
        passkey: &mut dyn Passkey,
    ) -> Result<Self> {
        Self::enrol(path, key, server, username, passkey, true).await
    }

    /// Add this device to an existing account by signing in with the
    /// account's passkey. The new device gets its own identity key.
    pub async fn sign_in(
        path: &Path,
        key: &StoreKey,
        server: &ServerConfig,
        username: &str,
        passkey: &mut dyn Passkey,
    ) -> Result<Self> {
        Self::enrol(path, key, server, username, passkey, false).await
    }

    async fn enrol(
        path: &Path,
        key: &StoreKey,
        server: &ServerConfig,
        username: &str,
        passkey: &mut dyn Passkey,
        new_account: bool,
    ) -> Result<Self> {
        let (pending, options) = Enrolment::begin(server, username, new_account).await?;
        let credential = if new_account {
            passkey.create(&options)
        } else {
            passkey.get(&options)
        }
        .map_err(Error::Passkey)?;
        pending.finish(path, key, credential).await
    }

    /// Open an existing local account.
    pub async fn open(path: &Path, key: &StoreKey) -> Result<Self> {
        let store = EncryptedStore::open(path, key)?;
        let get = |k: &str| -> Result<Vec<u8>> { store.meta_get(k)?.ok_or(Error::NotRegistered) };
        let url = String::from_utf8(get(K_SERVER)?).map_err(|_| Error::Invalid("server url"))?;
        let trust_root =
            PublicKey::deserialize(&get(K_ROOT)?).map_err(|_| Error::Invalid("trust root"))?;
        let account = Uuid::from_slice(&get(K_ACCOUNT)?).map_err(|_| Error::Invalid("account"))?;
        let device = Uuid::from_slice(&get(K_DEVICE)?).map_err(|_| Error::Invalid("device"))?;
        let seed: [u8; 32] = Zeroizing::new(get(K_SEED)?)
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid("seed"))?;
        let seed = Zeroizing::new(seed);
        let access = String::from_utf8(get(K_ACCESS)?).map_err(|_| Error::Invalid("token"))?;
        let refresh = String::from_utf8(get(K_REFRESH)?).map_err(|_| Error::Invalid("token"))?;
        let client = net::Client::new(&url)?;
        client
            .restore(net::Session::new(access, refresh), &seed)
            .await;
        let mls = OpenMlsRustCrypto::default();
        store.load_mls(mls.storage())?;
        Ok(Self {
            store,
            net: client,
            account,
            device,
            trust_root,
            cert: None,
            mls,
            missed: Vec::new(),
        })
    }

    pub fn account(&self) -> Uuid {
        self.account
    }

    pub fn device(&self) -> Uuid {
        self.device
    }

    /// Persist tokens after anything that may have rotated them.
    async fn save_session(&self) -> Result<()> {
        if let Some(s) = self.net.session().await {
            let (a, r) = s.export();
            self.store.meta_put(K_ACCESS, a.as_bytes())?;
            self.store.meta_put(K_REFRESH, r.as_bytes())?;
        } else {
            self.store.meta_delete(K_ACCESS)?;
            self.store.meta_delete(K_REFRESH)?;
        }
        Ok(())
    }

    async fn after<T>(&self, r: Result<T>) -> Result<T> {
        self.save_session().await?;
        r
    }

    // ------------------------------------------------------------------
    // Prekeys
    // ------------------------------------------------------------------

    fn next_key_id(&self, n: u32) -> Result<u32> {
        let cur = self
            .store
            .meta_get(K_NEXT_ID)?
            .and_then(|v| <[u8; 4]>::try_from(v.as_slice()).ok())
            .map(u32::from_be_bytes)
            .unwrap_or(1);
        // Key ids are 31-bit in libsignal's wire format; wrap well before.
        let next = if cur > 0x3fff_0000 { 1 } else { cur };
        self.store.meta_put(K_NEXT_ID, &(next + n).to_be_bytes())?;
        Ok(next)
    }

    async fn publish_prekeys(&mut self, initial: bool) -> Result<()> {
        let mut r = rng().unwrap_err();
        let ik = self.store.identity_store.get_identity_key_pair().await?;
        let mut upload = net::KeyUpload::default();
        let base = self.next_key_id(2 + 2 * PREKEY_BATCH)?;
        let ts = Timestamp::from_epoch_millis(now_ms() as u64);
        if initial {
            let spk = KeyPair::generate(&mut r);
            let sig = ik
                .private_key()
                .calculate_signature(&spk.public_key.serialize(), &mut r)
                .cx()?;
            let id = SignedPreKeyId::from(base);
            self.store
                .signed_pre_key_store
                .save_signed_pre_key(id, &SignedPreKeyRecord::new(id, ts, &spk, &sig))
                .await?;
            upload.signed_prekey = Some(net::SignedKey {
                key_id: base,
                public_key: b64(&spk.public_key.serialize()),
                signature: b64(&sig),
            });
            let lr = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut r);
            let lr_sig = ik
                .private_key()
                .calculate_signature(&lr.public_key.serialize(), &mut r)
                .cx()?;
            let lr_id = KyberPreKeyId::from(base + 1);
            self.store.save_last_resort_kyber_pre_key(
                lr_id,
                &KyberPreKeyRecord::new(lr_id, ts, &lr, &lr_sig),
            )?;
            upload.kyber_last_resort = Some(net::SignedKey {
                key_id: base + 1,
                public_key: b64(&lr.public_key.serialize()),
                signature: b64(&lr_sig),
            });
        }
        for i in 0..PREKEY_BATCH {
            let id = base + 2 + i;
            let k = KeyPair::generate(&mut r);
            self.store
                .pre_key_store
                .save_pre_key(
                    PreKeyId::from(id),
                    &PreKeyRecord::new(PreKeyId::from(id), &k),
                )
                .await?;
            upload.one_time_prekeys.push(net::OneTimeKey {
                key_id: id,
                public_key: b64(&k.public_key.serialize()),
            });

            let kid = base + 2 + PREKEY_BATCH + i;
            let kk = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut r);
            let ks = ik
                .private_key()
                .calculate_signature(&kk.public_key.serialize(), &mut r)
                .cx()?;
            let krec = KyberPreKeyRecord::new(KyberPreKeyId::from(kid), ts, &kk, &ks);
            self.store
                .kyber_pre_key_store
                .save_kyber_pre_key(KyberPreKeyId::from(kid), &krec)
                .await?;
            upload.kyber_one_time_prekeys.push(net::SignedKey {
                key_id: kid,
                public_key: b64(&kk.public_key.serialize()),
                signature: b64(&ks),
            });
        }
        // Kyber public keys are ~1.6 KB each: upload in chunks so every
        // request stays well under the server's body limit.
        let mut kyber = std::mem::take(&mut upload.kyber_one_time_prekeys);
        loop {
            let rest = kyber.split_off(kyber.len().min(KYBER_PER_UPLOAD));
            upload.kyber_one_time_prekeys = std::mem::replace(&mut kyber, rest);
            let res = self.net.upload_keys(&upload).await.map_err(Error::from);
            self.after(res).await?;
            if kyber.is_empty() {
                return Ok(());
            }
            upload.signed_prekey = None;
            upload.kyber_last_resort = None;
            upload.one_time_prekeys.clear();
        }
    }

    /// Top up one-time prekeys when the server is running low.
    pub async fn refill_prekeys(&mut self) -> Result<bool> {
        let c = self.net.key_counts().await.map_err(Error::from);
        let c = self.after(c).await?;
        if c.one_time_prekeys < PREKEY_LOW || c.kyber_one_time_prekeys < PREKEY_LOW {
            self.publish_prekeys(false).await?;
            return Ok(true);
        }
        Ok(false)
    }

    // ------------------------------------------------------------------
    // Sessions and devices of contacts
    // ------------------------------------------------------------------

    async fn ensure_cert(&mut self) -> Result<SenderCertificate> {
        let fresh = self
            .cert
            .as_ref()
            .and_then(|c| c.expiration().ok())
            .is_some_and(|exp| {
                exp.epoch_millis()
                    > (now_ms() as u64).saturating_add(Duration::from_secs(3600).as_millis() as u64)
            });
        if !fresh {
            let raw = self.net.sender_certificate().await.map_err(Error::from);
            let raw = self.after(raw).await?;
            let cert = SenderCertificate::deserialize(&raw.certificate)?;
            // Never use a certificate the pinned root does not vouch for.
            if !cert.validate(
                &self.trust_root,
                Timestamp::from_epoch_millis(now_ms() as u64),
            )? {
                return Err(Error::Crypto("sender certificate not trusted".into()));
            }
            if cert.sender_uuid()? != self.account.to_string() {
                return Err(Error::Crypto(
                    "sender certificate for another account".into(),
                ));
            }
            self.cert = Some(cert);
        }
        self.cert.clone().ok_or(Error::NotRegistered)
    }

    async fn local_address(&mut self) -> Result<ProtocolAddress> {
        let cert = self.ensure_cert().await?;
        Ok(ProtocolAddress::new(
            self.account.to_string(),
            cert.sender_device_id()?,
        ))
    }

    fn devices_key(account: Uuid) -> String {
        format!("devices:{account}")
    }

    /// Known devices of a contact: server device id -> libsignal device number.
    fn devices_of(&self, account: Uuid) -> Result<BTreeMap<Uuid, u32>> {
        Ok(self
            .store
            .meta_get(&Self::devices_key(account))?
            .and_then(|v| serde_json::from_slice(&v).ok())
            .unwrap_or_default())
    }

    fn set_devices(&self, account: Uuid, d: &BTreeMap<Uuid, u32>) -> Result<()> {
        let v = serde_json::to_vec(d).map_err(|_| Error::Invalid("devices"))?;
        self.store.meta_put(&Self::devices_key(account), &v)?;
        Ok(())
    }

    /// Fetch bundles and start sessions with `only` (or every device).
    async fn start_sessions(&mut self, to: Uuid, only: Option<&[Uuid]>) -> Result<()> {
        let local = self.local_address().await?;
        let b = self.net.bundles(to).await.map_err(Error::from);
        let b = self.after(b).await?;
        let mut known = self.devices_of(to)?;
        let mut r = rng().unwrap_err();
        for d in &b.devices {
            if only.is_some_and(|o| !o.contains(&d.device_id)) {
                continue;
            }
            let n = u32::try_from(d.device_number).map_err(|_| Error::Invalid("device number"))?;
            let did = DeviceId::new(u8::try_from(n).map_err(|_| Error::Invalid("device number"))?)
                .map_err(|_| Error::Invalid("device number"))?;
            let bundle = PreKeyBundle::new(
                d.registration_id as u32,
                did,
                match &d.one_time_prekey {
                    Some(o) => Some((
                        PreKeyId::from(o.key_id),
                        PublicKey::deserialize(&unb64(&o.public_key)?).cx()?,
                    )),
                    None => None,
                },
                SignedPreKeyId::from(d.signed_prekey.key_id),
                PublicKey::deserialize(&unb64(&d.signed_prekey.public_key)?).cx()?,
                unb64(&d.signed_prekey.signature)?,
                KyberPreKeyId::from(d.kyber_prekey.key_id),
                kem::PublicKey::deserialize(&unb64(&d.kyber_prekey.public_key)?).cx()?,
                unb64(&d.kyber_prekey.signature)?,
                IdentityKey::decode(&unb64(&d.identity_key)?)?,
            )?;
            let remote = ProtocolAddress::new(to.to_string(), did);
            // libsignal checks the prekey signatures against the identity key
            // and refuses a changed identity (untrusted) here.
            match libsignal_protocol::process_prekey_bundle(
                &remote,
                &local,
                &mut self.store.session_store,
                &mut self.store.identity_store,
                &bundle,
                SystemTime::now(),
                &mut r,
            )
            .await
            {
                Ok(()) => {}
                Err(SignalProtocolError::UntrustedIdentity(_)) => {
                    return Err(Error::IdentityChanged { account: to })
                }
                Err(e) => return Err(e.into()),
            }
            known.insert(d.device_id, n);
        }
        self.set_devices(to, &known)?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Sending
    // ------------------------------------------------------------------

    /// Send a text, optionally as a reply. Returns the new message id.
    pub async fn send_text(
        &mut self,
        to: Uuid,
        text: &str,
        reply_to: Option<MessageId>,
    ) -> Result<MessageId> {
        self.send_event(
            to,
            Kind::Text {
                body: text.to_owned(),
                reply_to,
            },
        )
        .await
    }

    /// Edit one of your own messages.
    pub async fn edit(&mut self, to: Uuid, target: MessageId, text: &str) -> Result<MessageId> {
        self.send_event(
            to,
            Kind::Edit {
                target,
                body: text.to_owned(),
            },
        )
        .await
    }

    /// Delete one of your own messages for everyone in the conversation.
    pub async fn delete_for_everyone(&mut self, to: Uuid, target: MessageId) -> Result<MessageId> {
        self.send_event(to, Kind::Delete { target }).await
    }

    /// React to a message (empty `emoji` removes your reaction).
    pub async fn react(&mut self, to: Uuid, target: MessageId, emoji: &str) -> Result<MessageId> {
        self.send_event(
            to,
            Kind::Reaction {
                target,
                emoji: emoji.to_owned(),
            },
        )
        .await
    }

    /// Delete a message only on this device.
    pub fn delete_for_me(&self, conversation: Uuid, id: MessageId) -> Result<bool> {
        Ok(self.store.delete_message(conversation.as_bytes(), &id)?)
    }

    /// Send an event without the local ownership check, as a malicious or
    /// buggy client would. Only for tests of the receiver's checks.
    #[cfg(feature = "test-hooks")]
    pub async fn send_unchecked(&mut self, to: Uuid, kind: Kind) -> Result<MessageId> {
        self.send_inner(to, kind, false).await
    }

    async fn send_event(&mut self, to: Uuid, kind: Kind) -> Result<MessageId> {
        self.send_inner(to, kind, true).await
    }

    async fn send_inner(&mut self, to: Uuid, kind: Kind, check: bool) -> Result<MessageId> {
        if self.is_group(to)? {
            if self.store.conversation_state(to.as_bytes())? == ConversationState::Blocked {
                return Err(Error::Invalid("conversation is blocked"));
            }
            return self.send_group_event(to, kind, check).await;
        }
        if to == self.account {
            return Err(Error::Invalid("sending to your own account"));
        }
        // Sending would otherwise accept (and so unblock) the conversation.
        if self.store.conversation_state(to.as_bytes())? == ConversationState::Blocked {
            return Err(Error::Invalid("conversation is blocked"));
        }
        let ev = Event {
            v: event::VERSION,
            id: random(),
            sent_at: now_ms(),
            kind,
        };
        let padded = ev.seal()?;
        // Edits, deletes and reactions must target a message we can see, and
        // edits/deletes only our own; checked locally before sending (the
        // receiver checks again).
        let me = self.local_address().await?.to_string();
        if check {
            self.check_own_target(to, &ev, &me)?;
        }

        let cert = self.ensure_cert().await?;
        for attempt in 0..3 {
            let mut devices = self.devices_of(to)?;
            if devices.is_empty() {
                self.start_sessions(to, None).await?;
                devices = self.devices_of(to)?;
            }
            let mut out = Vec::with_capacity(devices.len());
            let mut r = rng().unwrap_err();
            for (dev, n) in &devices {
                let did = DeviceId::new(*n as u8).map_err(|_| Error::Invalid("device number"))?;
                let addr = ProtocolAddress::new(to.to_string(), did);
                let ct = match sealed_sender_encrypt(
                    &addr,
                    &cert,
                    &padded,
                    &mut self.store.session_store,
                    &mut self.store.identity_store,
                    SystemTime::now(),
                    &mut r,
                )
                .await
                {
                    Ok(ct) => ct,
                    Err(SignalProtocolError::UntrustedIdentity(_)) => {
                        return Err(Error::IdentityChanged { account: to })
                    }
                    Err(SignalProtocolError::SessionNotFound(_)) => {
                        self.start_sessions(to, Some(&[*dev])).await?;
                        sealed_sender_encrypt(
                            &addr,
                            &cert,
                            &padded,
                            &mut self.store.session_store,
                            &mut self.store.identity_store,
                            SystemTime::now(),
                            &mut r,
                        )
                        .await?
                    }
                    Err(e) => return Err(e.into()),
                };
                out.push(net::Outgoing {
                    device_id: *dev,
                    payload: ct,
                });
            }
            let res = self.net.send(to, &ev.id, &out).await;
            self.save_session().await?;
            match res {
                Ok(()) => break,
                Err(net::Error::DeviceMismatch { missing, extra }) if attempt < 2 => {
                    let mut known = self.devices_of(to)?;
                    for e in &extra {
                        if let Some(n) = known.remove(e) {
                            let did = DeviceId::new(n as u8)
                                .map_err(|_| Error::Invalid("device number"))?;
                            self.store
                                .delete_session(&ProtocolAddress::new(to.to_string(), did))?;
                        }
                    }
                    self.set_devices(to, &known)?;
                    if !missing.is_empty() {
                        self.start_sessions(to, Some(&missing)).await?;
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        // Sending is consent to talk: the conversation is no longer a request.
        self.store.accept(to.as_bytes())?;
        self.apply(to, &me, ev.clone(), now_ms())?;
        Ok(ev.id)
    }

    /// Accept a contact's changed identity key after the user reviewed the
    /// new safety number. Sessions with the old key are dropped.
    pub fn accept_new_identity(&mut self, account: Uuid) -> Result<()> {
        let devices = self.devices_of(account)?;
        for n in devices.values() {
            let did = DeviceId::new(*n as u8).map_err(|_| Error::Invalid("device number"))?;
            let addr = ProtocolAddress::new(account.to_string(), did);
            self.store.delete_session(&addr)?;
        }
        self.store.meta_delete(&Self::devices_key(account))?;
        Ok(())
    }

    fn check_own_target(&self, conv: Uuid, ev: &Event, me: &str) -> Result<()> {
        let target = match &ev.kind {
            Kind::Text { .. } | Kind::GroupInfo { .. } => return Ok(()),
            Kind::Edit { target, .. } | Kind::Delete { target } | Kind::Reaction { target, .. } => {
                target
            }
        };
        let m = self
            .store
            .message(conv.as_bytes(), target, now_ms())?
            .ok_or(Error::Invalid("no such message"))?;
        let own = account_of(&m.sender) == account_of(me);
        match ev.kind {
            Kind::Edit { .. } | Kind::Delete { .. } if !own => {
                Err(Error::Invalid("not your message"))
            }
            _ => Ok(()),
        }
    }

    // ------------------------------------------------------------------
    // Receiving
    // ------------------------------------------------------------------

    /// Fetch, decrypt and store everything waiting on the server, then
    /// acknowledge it. Envelopes are acknowledged only after they are stored
    /// (or found permanently undecryptable), so a crash never loses a message.
    pub async fn receive(&mut self) -> Result<Vec<Update>> {
        let mut updates = std::mem::take(&mut self.missed);
        updates.extend(self.receive_inner().await?);
        Ok(updates)
    }

    async fn receive_inner(&mut self) -> Result<Vec<Update>> {
        let local = self.local_address().await?;
        let mut updates = Vec::new();
        loop {
            let batch = self.net.fetch().await.map_err(Error::from);
            let batch = self.after(batch).await?;
            if batch.is_empty() {
                break;
            }
            let full = batch.len() >= 100;
            let mut done = Vec::with_capacity(batch.len());
            for env in batch {
                if group::is_mls(&env.payload) {
                    updates.extend(self.receive_mls(&env.payload, env.received_at)?);
                    done.push(env.id);
                    continue;
                }
                let res = sealed_sender_decrypt(
                    &env.payload,
                    &self.trust_root,
                    Timestamp::from_epoch_millis(now_ms() as u64),
                    None,
                    local.name().to_owned(),
                    local.device_id(),
                    &mut self.store.identity_store,
                    &mut self.store.session_store,
                    &mut self.store.pre_key_store,
                    &self.store.signed_pre_key_store,
                    &mut self.store.kyber_pre_key_store,
                )
                .await;
                let upd = match res {
                    Ok(d) => {
                        let sender = format!("{}.{}", d.sender_uuid, u32::from(d.device_id));
                        match (Uuid::parse_str(&d.sender_uuid), Event::open(&d.message)) {
                            (Ok(from), Ok(ev)) if from != self.account => {
                                self.apply(from, &sender, ev, env.received_at)?
                            }
                            _ => Some(Update::Undecryptable),
                        }
                    }
                    Err(_) => Some(Update::Undecryptable),
                };
                updates.extend(upd);
                done.push(env.id);
            }
            let r = self.net.ack(&done).await.map_err(Error::from);
            self.after(r).await?;
            if !full {
                break;
            }
        }
        self.refill_prekeys().await?;
        self.refill_key_packages().await?;
        Ok(updates)
    }

    /// Apply one event to the conversation `conv`. Returns what changed.
    fn apply(
        &self,
        conv: Uuid,
        sender: &str,
        ev: Event,
        received_at: i64,
    ) -> Result<Option<Update>> {
        let c = conv.as_bytes();
        match ev.kind {
            Kind::Text { body, reply_to } => {
                let stored = StoredBody {
                    text: body,
                    reply_to,
                    ..Default::default()
                };
                let body = serde_json::to_vec(&stored).map_err(|_| Error::Invalid("body"))?;
                let new = self.store.insert_message(&StoredMessage {
                    conversation: c.to_vec(),
                    id: ev.id,
                    sender: sender.to_owned(),
                    sent_at: ev.sent_at,
                    received_at,
                    expires_at: None,
                    body,
                })?;
                Ok(new.then_some(Update::Message {
                    conversation: conv,
                    id: ev.id,
                }))
            }
            Kind::Edit { target, body } => self.modify(conv, target, sender, true, |b| {
                b.text = body;
                b.edits += 1;
            }),
            Kind::Delete { target } => self.modify(conv, target, sender, true, |b| {
                b.text.clear();
                b.reactions.clear();
                b.deleted = true;
            }),
            Kind::Reaction { target, emoji } => {
                let who = account_of(sender)
                    .map(|a| a.to_string())
                    .unwrap_or_default();
                self.modify(conv, target, sender, false, |b| {
                    b.reactions.retain(|(s, _)| s != &who);
                    if !emoji.is_empty() {
                        b.reactions.push((who.clone(), emoji));
                    }
                })
            }
            // Only meaningful inside a group; see `group::process`.
            Kind::GroupInfo { .. } => Ok(None),
        }
    }

    /// Change a stored message. With `own_only`, only the original sender's
    /// account may do it; anything else is ignored, never applied.
    fn modify(
        &self,
        conv: Uuid,
        target: MessageId,
        sender: &str,
        own_only: bool,
        f: impl FnOnce(&mut StoredBody),
    ) -> Result<Option<Update>> {
        let c = conv.as_bytes();
        let Some(m) = self.store.message(c, &target, now_ms())? else {
            return Ok(None);
        };
        if own_only && account_of(&m.sender) != account_of(sender) {
            return Ok(None);
        }
        let mut b: StoredBody = serde_json::from_slice(&m.body).unwrap_or_default();
        if b.deleted {
            return Ok(None);
        }
        f(&mut b);
        let body = serde_json::to_vec(&b).map_err(|_| Error::Invalid("body"))?;
        self.store.update_message_body(c, &target, &body)?;
        Ok(Some(Update::Changed {
            conversation: conv,
            id: target,
        }))
    }

    // ------------------------------------------------------------------
    // Reading
    // ------------------------------------------------------------------

    /// Messages of a conversation, newest first.
    pub fn messages(
        &self,
        conversation: Uuid,
        before: Option<(i64, MessageId)>,
        limit: u32,
    ) -> Result<Vec<MessageView>> {
        let before = before.map(|(sent_at, id)| Cursor { sent_at, id });
        let rows = self
            .store
            .messages(conversation.as_bytes(), before, limit, now_ms())?;
        Ok(rows.into_iter().map(|m| self.view(m)).collect())
    }

    fn view(&self, m: StoredMessage) -> MessageView {
        let b: StoredBody = serde_json::from_slice(&m.body).unwrap_or_default();
        let sender_account = account_of(&m.sender);
        MessageView {
            id: m.id,
            from_me: sender_account == Some(self.account),
            sender_account,
            sent_at: m.sent_at,
            received_at: m.received_at,
            text: b.text,
            reply_to: b.reply_to,
            edited: b.edits > 0,
            deleted: b.deleted,
            reactions: b
                .reactions
                .into_iter()
                .filter_map(|(s, e)| Some((s.parse().ok()?, e)))
                .collect(),
        }
    }

    /// Conversations, most recent first, with their request state.
    pub fn conversations(&self, limit: u32) -> Result<Vec<(Uuid, i64, ConversationState)>> {
        self.store
            .conversations(limit)?
            .into_iter()
            .filter_map(|(c, t)| Uuid::from_slice(&c).ok().map(|u| (u, t, c)))
            .map(|(u, t, c)| Ok((u, t, self.store.conversation_state(&c)?)))
            .collect()
    }

    /// Find someone by exact username. The name is remembered on this device
    /// only, as the contact's label; the server learns only that a lookup
    /// happened (and rate-limits it).
    pub async fn find_user(&self, username: &str) -> Result<Option<Uuid>> {
        let r = self
            .net
            .lookup_username(username)
            .await
            .map_err(Error::from);
        let found = self.after(r).await?;
        if let Some(account) = found {
            self.store.meta_put(
                &Self::name_key(account),
                username.to_ascii_lowercase().as_bytes(),
            )?;
        }
        Ok(found)
    }

    /// The username this device knows for `account`, if any.
    pub fn contact_name(&self, account: Uuid) -> Result<Option<String>> {
        Ok(self
            .store
            .meta_get(&Self::name_key(account))?
            .and_then(|v| String::from_utf8(v).ok()))
    }

    fn name_key(account: Uuid) -> String {
        format!("name:{account}")
    }

    /// Request, accepted or blocked.
    pub fn conversation_state(&self, conversation: Uuid) -> Result<ConversationState> {
        Ok(self.store.conversation_state(conversation.as_bytes())?)
    }

    pub fn accept(&self, conversation: Uuid) -> Result<()> {
        Ok(self.store.accept(conversation.as_bytes())?)
    }

    pub fn block(&self, conversation: Uuid) -> Result<()> {
        Ok(self.store.block(conversation.as_bytes())?)
    }

    pub async fn sign_out(&mut self) -> Result<()> {
        let r = self.net.logout().await.map_err(Error::from);
        self.after(r).await
    }
}
