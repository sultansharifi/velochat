//! Groups over MLS (Phase 2).
//!
//! Trust chain: each device has an MLS Ed25519 signature key, vouched for
//! by its libsignal identity key over [`VOUCH_CONTEXT`] and published with
//! its KeyPackages. Before adding someone, the adder checks identity key ->
//! MLS key -> KeyPackage, that the credential names the expected account
//! and device, and that the identity key is the one this device already
//! knows for that contact (a changed key stops the add, like a 1:1 send).
//!
//! Delivery: every MLS message (commit, Welcome, application message) goes
//! through `POST /v1/groups/{id}/messages` with no account credentials. The
//! MLS exporter secret of the current epoch ("group token") authorises the
//! write, so the server orders commits per group without learning which
//! member wrote. Group ids are 16 random bytes and double as the local
//! conversation id.
//!
//! Joiners trust the member list in the Welcome as the adder built it; they
//! do not re-check the other members' vouches yet (see TECHNICAL_DEBT.md).

use std::collections::{BTreeMap, BTreeSet};

use libsignal_protocol::{DeviceId, IdentityKey, IdentityKeyStore as _, ProtocolAddress};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use rand::TryRngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use velochat_client_store::ConversationState;

use crate::event::{self, Event, Kind, MessageId};
use crate::net;
use crate::{b64, now_ms, random, rng, unb64, Core, Cx as _, Error, Result, Update};

pub(crate) const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
/// Domain separation for the identity key's signature over the MLS key.
pub const VOUCH_CONTEXT: &[u8] = b"velochat-mls-signature-key-v1";
/// Exporter label of the secret that authorises writes to a group.
const DS_TOKEN_LABEL: &str = "velochat-ds-token";
/// KeyPackages published per upload; refilled below [`MLS_LOW`].
pub const MLS_BATCH: usize = 20;
pub const MLS_LOW: i64 = 5;
/// Members (accounts, including yourself) per group, from the server's
/// per-send limit.
pub const MAX_GROUP_MEMBERS: usize = net::MAX_GROUP_ACCOUNTS;

const K_MLS_PUB: &str = "mls_signature_key";
const K_GROUPS: &str = "groups";
const K_SENT: &str = "mls_sent";
/// Hashes of our own recent group sends, to skip their echoes.
const SENT_KEEP: usize = 256;

/// A group as the UI shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupView {
    pub id: Uuid,
    pub name: String,
    /// Member accounts, yourself included, sorted.
    pub members: Vec<Uuid>,
    /// False once you were removed.
    pub active: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct GroupMeta {
    name: String,
}

fn group_key(id: Uuid) -> String {
    format!("group:{id}")
}

/// Leaf credential: "<account>:<device id>".
fn member_name(account: Uuid, device: Uuid) -> String {
    format!("{account}:{device}")
}

fn parse_member(c: &Credential) -> Option<(Uuid, Uuid)> {
    let s = std::str::from_utf8(c.serialized_content()).ok()?;
    let (a, d) = s.split_once(':')?;
    Some((a.parse().ok()?, d.parse().ok()?))
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build()
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build()
}

/// MLS wire messages start with protocol version 1 (0x0001); sealed-sender
/// envelopes start with a non-zero version byte.
pub(crate) fn is_mls(payload: &[u8]) -> bool {
    payload.len() > 2 && payload[0] == 0 && payload[1] == 1
}

/// What a commit changes in the member list.
enum Change {
    Add(Vec<KeyPackage>),
    /// Every leaf of this account.
    Remove(Uuid),
}

/// A change made concrete against the current epoch.
enum Step {
    Add(Vec<KeyPackage>),
    Remove(Vec<LeafNodeIndex>),
}

impl Step {
    fn is_empty(&self) -> bool {
        match self {
            Step::Add(k) => k.is_empty(),
            Step::Remove(l) => l.is_empty(),
        }
    }
}

impl Core {
    // ------------------------------------------------------------------
    // MLS identity and KeyPackages
    // ------------------------------------------------------------------

    fn mls_signer(&self) -> Result<Option<SignatureKeyPair>> {
        let Some(public) = self.store.meta_get(K_MLS_PUB)? else {
            return Ok(None);
        };
        Ok(SignatureKeyPair::read(
            self.mls.storage(),
            &public,
            SignatureScheme::ED25519,
        ))
    }

    fn signer(&self) -> Result<SignatureKeyPair> {
        self.mls_signer()?
            .ok_or(Error::Invalid("MLS keys not published yet"))
    }

    fn credential(&self, signer: &SignatureKeyPair) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(member_name(self.account, self.device).into_bytes())
                .into(),
            signature_key: signer.public().into(),
        }
    }

    pub(crate) fn save_mls(&self) -> Result<()> {
        self.store.save_mls(self.mls.storage())?;
        Ok(())
    }

    /// Publish KeyPackages (and, the first time, the vouched MLS key and a
    /// last-resort KeyPackage) so others can add this device to groups.
    pub(crate) async fn publish_mls(&mut self) -> Result<()> {
        let (signer, vouch) = match self.mls_signer()? {
            Some(s) => (s, None),
            None => {
                let s = SignatureKeyPair::new(SignatureScheme::ED25519).cx()?;
                s.store(self.mls.storage()).cx()?;
                let ik = self.store.identity_store.get_identity_key_pair().await?;
                let mut msg = VOUCH_CONTEXT.to_vec();
                msg.extend_from_slice(s.public());
                let sig = ik
                    .private_key()
                    .calculate_signature(&msg, &mut rng().unwrap_err())
                    .cx()?;
                let v = (b64(s.public()), b64(&sig));
                (s, Some(v))
            }
        };
        let cred = self.credential(&signer);
        let kp = |last: bool| -> Result<String> {
            let mut b = KeyPackage::builder();
            if last {
                b = b.mark_as_last_resort();
            }
            let bundle = b.build(SUITE, &self.mls, &signer, cred.clone()).cx()?;
            Ok(b64(&bundle.key_package().tls_serialize_detached().cx()?))
        };
        let upload = net::MlsUpload {
            signature_key: vouch.as_ref().map(|v| v.0.clone()),
            signature: vouch.as_ref().map(|v| v.1.clone()),
            last_resort: if vouch.is_some() {
                Some(kp(true)?)
            } else {
                None
            },
            key_packages: (0..MLS_BATCH).map(|_| kp(false)).collect::<Result<_>>()?,
        };
        // Private keys first: never publish a KeyPackage this device could
        // not open after a crash.
        self.save_mls()?;
        let r = self.net.upload_mls(&upload).await.map_err(Error::from);
        self.after(r).await?;
        if vouch.is_some() {
            self.store.meta_put(K_MLS_PUB, signer.public())?;
        }
        Ok(())
    }

    /// Publish the MLS key if this device never did, and top up KeyPackages
    /// when the server is running low.
    pub async fn refill_key_packages(&mut self) -> Result<bool> {
        if self.mls_signer()?.is_none() {
            self.publish_mls().await?;
            return Ok(true);
        }
        let n = self.net.mls_key_package_count().await.map_err(Error::from);
        if self.after(n).await? < MLS_LOW {
            self.publish_mls().await?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Claim and verify one KeyPackage per device of `account` (except this
    /// device). Refuses the whole account if any device fails a check.
    async fn member_key_packages(&mut self, account: Uuid) -> Result<Vec<KeyPackage>> {
        let r = self.net.claim_key_packages(account).await;
        let found = match self.after(r.map_err(Error::from)).await {
            Ok(f) => f,
            Err(Error::Net(net::Error::Api { status: 404, .. })) => {
                return Err(Error::Invalid("member has no MLS keys yet"))
            }
            Err(e) => return Err(e),
        };
        if found.account_id != account {
            return Err(Error::Crypto("KeyPackages for another account".into()));
        }
        let mut out = Vec::new();
        for m in &found.devices {
            if account == self.account && m.device_id == self.device {
                continue;
            }
            let ik = IdentityKey::decode(&unb64(&m.identity_key)?)?;
            self.check_known_identity(account, m.device_number, &ik)
                .await?;
            out.push(verify_member(account, m, &ik)?);
        }
        Ok(out)
    }

    /// The identity key must match what this device already trusts for that
    /// contact device (first use records it, as a 1:1 session would).
    async fn check_known_identity(
        &mut self,
        account: Uuid,
        number: i16,
        ik: &IdentityKey,
    ) -> Result<()> {
        if account == self.account {
            return Ok(());
        }
        let n = u8::try_from(number).map_err(|_| Error::Invalid("device number"))?;
        let did = DeviceId::new(n).map_err(|_| Error::Invalid("device number"))?;
        let addr = ProtocolAddress::new(account.to_string(), did);
        match self.store.identity_store.get_identity(&addr).await? {
            Some(known) if &known != ik => Err(Error::IdentityChanged { account }),
            Some(_) => Ok(()),
            None => {
                self.store.identity_store.save_identity(&addr, ik).await?;
                Ok(())
            }
        }
    }

    // ------------------------------------------------------------------
    // Groups
    // ------------------------------------------------------------------

    fn group_ids(&self) -> Result<Vec<Uuid>> {
        Ok(self
            .store
            .meta_get(K_GROUPS)?
            .and_then(|v| serde_json::from_slice(&v).ok())
            .unwrap_or_default())
    }

    fn remember_group(&self, id: Uuid, name: &str) -> Result<()> {
        let mut ids = self.group_ids()?;
        if !ids.contains(&id) {
            ids.push(id);
            let v = serde_json::to_vec(&ids).map_err(|_| Error::Invalid("groups"))?;
            self.store.meta_put(K_GROUPS, &v)?;
        }
        self.set_group_name(id, name)
    }

    fn set_group_name(&self, id: Uuid, name: &str) -> Result<()> {
        let v = serde_json::to_vec(&GroupMeta {
            name: name.to_owned(),
        })
        .map_err(|_| Error::Invalid("group"))?;
        self.store.meta_put(&group_key(id), &v)?;
        Ok(())
    }

    pub fn is_group(&self, conversation: Uuid) -> Result<bool> {
        Ok(self.store.meta_get(&group_key(conversation))?.is_some())
    }

    fn load_group(&self, id: Uuid) -> Result<MlsGroup> {
        MlsGroup::load(self.mls.storage(), &GroupId::from_slice(id.as_bytes()))
            .cx()?
            .ok_or(Error::Invalid("no such group"))
    }

    /// Groups this device is (or was) in.
    pub fn groups(&self) -> Result<Vec<GroupView>> {
        self.group_ids()?
            .into_iter()
            .filter_map(|id| self.group(id).transpose())
            .collect()
    }

    pub fn group(&self, id: Uuid) -> Result<Option<GroupView>> {
        let Some(meta) = self.store.meta_get(&group_key(id))? else {
            return Ok(None);
        };
        let meta: GroupMeta = serde_json::from_slice(&meta).unwrap_or_default();
        let g = self.load_group(id)?;
        let members: BTreeSet<Uuid> = g
            .members()
            .filter_map(|m| parse_member(&m.credential).map(|(a, _)| a))
            .collect();
        Ok(Some(GroupView {
            id,
            name: meta.name,
            members: members.into_iter().collect(),
            active: g.is_active(),
        }))
    }

    /// Create a group named `name` with `members` (other accounts; every
    /// device of each, and your own other devices, are added). Returns the
    /// group's conversation id.
    pub async fn create_group(&mut self, name: &str, members: &[Uuid]) -> Result<Uuid> {
        let name = name.trim();
        if name.is_empty() || name.len() > event::MAX_GROUP_NAME {
            return Err(Error::Invalid("group name"));
        }
        let accounts: BTreeSet<Uuid> = members.iter().copied().collect();
        if accounts.contains(&self.account) || accounts.len() + 1 > MAX_GROUP_MEMBERS {
            return Err(Error::Invalid("group members"));
        }
        self.refill_key_packages().await?;
        let signer = self.signer()?;
        let id = Uuid::from_bytes(random());
        let group = MlsGroup::new_with_group_id(
            &self.mls,
            &signer,
            &create_config(),
            GroupId::from_slice(id.as_bytes()),
            self.credential(&signer),
        )
        .cx()?;
        let t0 = token(&self.mls, &group)?;
        self.save_mls()?;
        let r = self.net.create_group(id.as_bytes(), &sha(&t0)).await;
        self.after(r.map_err(Error::from)).await?;
        self.remember_group(id, name)?;
        self.store.accept(id.as_bytes())?;

        let mut kps = self.member_key_packages(self.account).await?;
        for a in &accounts {
            kps.extend(self.member_key_packages(*a).await?);
        }
        if !kps.is_empty() {
            self.commit(id, Change::Add(kps)).await?;
        }
        self.send_group_event(id, Kind::GroupInfo { name: name.into() }, false)
            .await?;
        Ok(id)
    }

    /// Add accounts (all their devices) to a group you are in.
    pub async fn add_group_members(&mut self, id: Uuid, accounts: &[Uuid]) -> Result<()> {
        let view = self.group(id)?.ok_or(Error::Invalid("no such group"))?;
        let new: BTreeSet<Uuid> = accounts
            .iter()
            .copied()
            .filter(|a| !view.members.contains(a))
            .collect();
        if new.is_empty() {
            return Ok(());
        }
        if new.contains(&self.account) || view.members.len() + new.len() > MAX_GROUP_MEMBERS {
            return Err(Error::Invalid("group members"));
        }
        let mut kps = Vec::new();
        for a in &new {
            kps.extend(self.member_key_packages(*a).await?);
        }
        self.commit(id, Change::Add(kps)).await?;
        // Newcomers learn the name from the next group message.
        self.send_group_event(id, Kind::GroupInfo { name: view.name }, false)
            .await?;
        Ok(())
    }

    /// Remove an account (all its devices) from a group.
    pub async fn remove_group_member(&mut self, id: Uuid, account: Uuid) -> Result<()> {
        if account == self.account {
            return Err(Error::Invalid("leaving is not supported yet"));
        }
        self.commit(id, Change::Remove(account)).await
    }

    /// Rename a group; every member sees the new name.
    pub async fn rename_group(&mut self, id: Uuid, name: &str) -> Result<()> {
        let name = name.trim();
        if name.is_empty() || name.len() > event::MAX_GROUP_NAME {
            return Err(Error::Invalid("group name"));
        }
        self.send_group_event(id, Kind::GroupInfo { name: name.into() }, false)
            .await?;
        self.set_group_name(id, name)
    }

    /// Recipients for a group send: every device of every member leaf,
    /// this device included (it gets its own echo, which is skipped).
    fn recipients(group: &MlsGroup) -> Vec<net::GroupRecipient> {
        let mut by: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
        for m in group.members() {
            if let Some((a, d)) = parse_member(&m.credential) {
                by.entry(a).or_default().insert(d);
            }
        }
        by.into_iter()
            .map(|(account, d)| net::GroupRecipient {
                account,
                devices: d.into_iter().collect(),
            })
            .collect()
    }

    /// Send MLS bytes to `recipients`. A device the server knows but the
    /// group does not (a member's new device) is listed anyway, so the
    /// server accepts the send; it cannot read it. Devices or accounts that
    /// are gone are dropped.
    async fn deliver(
        &mut self,
        id: Uuid,
        token: &[u8; 32],
        commit: Option<net::GroupCommit>,
        payload: &[u8],
        mut recipients: Vec<net::GroupRecipient>,
    ) -> Result<i64> {
        let idem: [u8; 16] = random();
        self.remember_sent(payload)?;
        for attempt in 0..3 {
            let r = self
                .net
                .group_send(id.as_bytes(), token, commit, payload, &idem, &recipients)
                .await;
            match r {
                Ok(epoch) => return Ok(epoch),
                Err(net::Error::GroupMismatch { accounts }) if attempt < 2 => {
                    for m in accounts {
                        let Some(r) = recipients.iter_mut().find(|r| r.account == m.account) else {
                            continue;
                        };
                        if m.gone {
                            r.devices.clear();
                        }
                        r.devices.retain(|d| !m.extra_devices.contains(d));
                        r.devices.extend(m.missing_devices);
                    }
                    recipients.retain(|r| !r.devices.is_empty());
                    if recipients.is_empty() {
                        return Err(Error::Invalid("no group recipients"));
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(Error::Invalid("group device list keeps changing"))
    }

    /// Make and send a commit, then the Welcome for added devices. On a
    /// stale epoch, catch up with the group and build the commit again.
    async fn commit(&mut self, id: Uuid, change: Change) -> Result<()> {
        for _ in 0..3 {
            let signer = self.signer()?;
            let mut g = self.load_group(id)?;
            if !g.is_active() {
                return Err(Error::Invalid("you are no longer in this group"));
            }
            let current = token(&self.mls, &g)?;
            let recipients = Self::recipients(&g);
            let epoch = g.epoch().as_u64() as i64;
            // After catching up, someone else may already have made part of
            // this change.
            let in_group: BTreeSet<(Uuid, Uuid)> = g
                .members()
                .filter_map(|m| parse_member(&m.credential))
                .collect();
            let step = match &change {
                Change::Add(kps) => Step::Add(
                    kps.iter()
                        .filter(|k| {
                            parse_member(k.leaf_node().credential())
                                .is_some_and(|m| !in_group.contains(&m))
                        })
                        .cloned()
                        .collect(),
                ),
                Change::Remove(account) => Step::Remove(
                    g.members()
                        .filter(|m| parse_member(&m.credential).is_some_and(|(a, _)| a == *account))
                        .map(|m| m.index)
                        .collect(),
                ),
            };
            if step.is_empty() {
                return Ok(());
            }
            let (commit, welcome) = match &step {
                Step::Add(kps) => {
                    let (c, w, _) = g.add_members(&self.mls, &signer, kps).cx()?;
                    (c, Some(w))
                }
                Step::Remove(leaves) => {
                    let (c, _, _) = g.remove_members(&self.mls, &signer, leaves).cx()?;
                    (c, None)
                }
            };
            let next = g
                .pending_commit()
                .ok_or(Error::Crypto("no pending commit".into()))?
                .export_secret(self.mls.crypto(), DS_TOKEN_LABEL, &[], 32)
                .cx()?;
            let next: [u8; 32] = next
                .as_slice()
                .try_into()
                .map_err(|_| Error::Crypto("token".into()))?;
            self.save_mls()?;
            let bytes = commit.tls_serialize_detached().cx()?;
            let c = Some(net::GroupCommit {
                epoch,
                next_token_hash: sha(&next),
            });
            match self.deliver(id, &current, c, &bytes, recipients).await {
                Ok(_) => {
                    g.merge_pending_commit(&self.mls).cx()?;
                    self.save_mls()?;
                    if let Some(w) = welcome {
                        let joiners = match &step {
                            Step::Add(kps) => joiner_recipients(kps),
                            Step::Remove(_) => Vec::new(),
                        };
                        let w = w.tls_serialize_detached().cx()?;
                        self.deliver(id, &next, None, &w, joiners).await?;
                    }
                    return Ok(());
                }
                Err(Error::Net(net::Error::StaleEpoch { .. })) => {
                    g.clear_pending_commit(self.mls.storage()).cx()?;
                    self.save_mls()?;
                    self.catch_up().await?;
                }
                Err(e) => {
                    g.clear_pending_commit(self.mls.storage()).cx()?;
                    self.save_mls()?;
                    return Err(e);
                }
            }
        }
        Err(Error::Invalid("group is busy, try again"))
    }

    /// Receive now, keeping the updates for the next `receive` call.
    async fn catch_up(&mut self) -> Result<()> {
        let u = Box::pin(self.receive_inner()).await?;
        self.missed.extend(u);
        Ok(())
    }

    /// Encrypt and send an event to a group.
    pub(crate) async fn send_group_event(
        &mut self,
        id: Uuid,
        kind: Kind,
        check: bool,
    ) -> Result<MessageId> {
        let ev = Event {
            v: event::VERSION,
            id: random(),
            sent_at: now_ms(),
            kind,
        };
        let padded = ev.seal()?;
        let me = format!("{}.{}", self.account, self.device);
        if check {
            self.check_own_target(id, &ev, &me)?;
        }
        for _ in 0..3 {
            let signer = self.signer()?;
            let mut g = self.load_group(id)?;
            if !g.is_active() {
                return Err(Error::Invalid("you are no longer in this group"));
            }
            let t = token(&self.mls, &g)?;
            let msg = g
                .create_message(&self.mls, &signer, &padded)
                .cx()?
                .tls_serialize_detached()
                .cx()?;
            self.save_mls()?;
            let recipients = Self::recipients(&g);
            match self.deliver(id, &t, None, &msg, recipients).await {
                Ok(_) => {
                    self.store.accept(id.as_bytes())?;
                    if !matches!(ev.kind, Kind::GroupInfo { .. }) {
                        self.apply(id, &me, ev.clone(), now_ms())?;
                    }
                    return Ok(ev.id);
                }
                Err(Error::Net(net::Error::StaleEpoch { .. })) => self.catch_up().await?,
                Err(e) => return Err(e),
            }
        }
        Err(Error::Invalid("group is busy, try again"))
    }

    fn sent_hashes(&self) -> Result<Vec<String>> {
        Ok(self
            .store
            .meta_get(K_SENT)?
            .and_then(|v| serde_json::from_slice(&v).ok())
            .unwrap_or_default())
    }

    fn remember_sent(&self, payload: &[u8]) -> Result<()> {
        let mut h = self.sent_hashes()?;
        h.push(hex::encode(sha(payload)));
        let skip = h.len().saturating_sub(SENT_KEEP);
        let v = serde_json::to_vec(&h[skip..]).map_err(|_| Error::Invalid("sent"))?;
        self.store.meta_put(K_SENT, &v)?;
        Ok(())
    }

    /// True (and forgotten) if this is the echo of our own send.
    fn take_own_echo(&self, payload: &[u8]) -> Result<bool> {
        let mut h = self.sent_hashes()?;
        let me = hex::encode(sha(payload));
        let Some(i) = h.iter().position(|x| *x == me) else {
            return Ok(false);
        };
        h.remove(i);
        let v = serde_json::to_vec(&h).map_err(|_| Error::Invalid("sent"))?;
        self.store.meta_put(K_SENT, &v)?;
        Ok(true)
    }

    /// Process one MLS envelope. Returns the update for the UI, if any.
    /// Messages for groups we are not in, and Welcomes we cannot use (a
    /// device the adder listed only to satisfy the server), are dropped
    /// silently.
    pub(crate) fn receive_mls(
        &mut self,
        payload: &[u8],
        received_at: i64,
    ) -> Result<Option<Update>> {
        if self.take_own_echo(payload)? {
            return Ok(None);
        }
        let Ok(msg) = MlsMessageIn::tls_deserialize_exact(payload) else {
            return Ok(Some(Update::Undecryptable));
        };
        match msg.extract() {
            MlsMessageBodyIn::Welcome(w) => self.join(w),
            MlsMessageBodyIn::PrivateMessage(m) => self.process(m.into(), received_at),
            MlsMessageBodyIn::PublicMessage(m) => self.process(m.into(), received_at),
            _ => Ok(Some(Update::Undecryptable)),
        }
    }

    fn join(&mut self, w: Welcome) -> Result<Option<Update>> {
        // Not for us (a device listed only to satisfy the server).
        let Ok(processed) = ProcessedWelcome::new_from_welcome(&self.mls, &join_config(), w) else {
            return Ok(None);
        };
        let gid = processed.unverified_group_info().group_id().clone();
        let Ok(id) = Uuid::from_slice(gid.as_slice()) else {
            return Ok(Some(Update::Undecryptable));
        };
        let blocked = |c: Uuid| -> Result<bool> {
            Ok(self.store.conversation_state(c.as_bytes())? == ConversationState::Blocked)
        };
        // A blocked group stays blocked.
        if blocked(id)? {
            return Ok(None);
        }
        match MlsGroup::load(self.mls.storage(), &gid) {
            // Added back after a removal: drop the old, inactive state.
            Ok(Some(mut old)) if !old.is_active() => old.delete(self.mls.storage()).cx()?,
            Ok(None) => {}
            // Still an active member: a second Welcome is ignored.
            _ => return Ok(None),
        }
        let Ok(staged) = processed.into_staged_welcome(&self.mls, None) else {
            return Ok(Some(Update::Undecryptable));
        };
        let inviter = parse_member(staged.welcome_sender().cx()?.credential()).map(|(a, _)| a);
        let Some(inviter) = inviter else {
            return Ok(Some(Update::Undecryptable));
        };
        // Someone you blocked cannot pull you into a group.
        if blocked(inviter)? {
            return Ok(None);
        }
        let g = staged.into_group(&self.mls).cx()?;
        if g.members().any(|m| parse_member(&m.credential).is_none()) {
            return Ok(Some(Update::Undecryptable));
        }
        self.save_mls()?;
        // A group you were added to is a request until you accept or write
        // (as with a 1:1 conversation from a stranger), unless one of your
        // own devices added you.
        if !self.is_group(id)? {
            self.remember_group(id, "")?;
        }
        if inviter == self.account {
            self.store.accept(id.as_bytes())?;
        }
        Ok(Some(Update::Group { conversation: id }))
    }

    fn process(&mut self, m: ProtocolMessage, received_at: i64) -> Result<Option<Update>> {
        let Ok(id) = Uuid::from_slice(m.group_id().as_slice()) else {
            return Ok(None);
        };
        let Ok(Some(mut g)) = MlsGroup::load(self.mls.storage(), m.group_id()) else {
            return Ok(None);
        };
        let p = match g.process_message(&self.mls, m) {
            Ok(p) => p,
            Err(_) => return Ok(Some(Update::Undecryptable)),
        };
        let sender = parse_member(p.credential());
        let upd = match p.into_content() {
            ProcessedMessageContent::ApplicationMessage(a) => {
                self.save_mls()?;
                let Some((account, device)) = sender else {
                    return Ok(Some(Update::Undecryptable));
                };
                if account == self.account && device == self.device {
                    return Ok(None);
                }
                if self.store.conversation_state(id.as_bytes())? == ConversationState::Blocked {
                    return Ok(None);
                }
                let Ok(ev) = Event::open(&a.into_bytes()) else {
                    return Ok(Some(Update::Undecryptable));
                };
                if let Kind::GroupInfo { name } = &ev.kind {
                    self.set_group_name(id, name)?;
                    return Ok(Some(Update::Group { conversation: id }));
                }
                self.apply(id, &format!("{account}.{device}"), ev, received_at)?
            }
            ProcessedMessageContent::StagedCommitMessage(c) => {
                g.merge_staged_commit(&self.mls, *c).cx()?;
                self.save_mls()?;
                Some(Update::Group { conversation: id })
            }
            // Proposals are not used yet; nothing to show.
            _ => {
                self.save_mls()?;
                None
            }
        };
        Ok(upd)
    }
}

/// The group token of `g`'s current epoch.
fn token(mls: &openmls_rust_crypto::OpenMlsRustCrypto, g: &MlsGroup) -> Result<[u8; 32]> {
    let t = g
        .export_secret(mls.crypto(), DS_TOKEN_LABEL, &[], 32)
        .cx()?;
    t.as_slice()
        .try_into()
        .map_err(|_| Error::Crypto("token".into()))
}

/// Recipients of a Welcome: the devices whose KeyPackages were added.
fn joiner_recipients(kps: &[KeyPackage]) -> Vec<net::GroupRecipient> {
    let mut by: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
    for kp in kps {
        if let Some((a, d)) = parse_member(kp.leaf_node().credential()) {
            by.entry(a).or_default().insert(d);
        }
    }
    by.into_iter()
        .map(|(account, d)| net::GroupRecipient {
            account,
            devices: d.into_iter().collect(),
        })
        .collect()
}

/// Identity key vouches for the MLS key, the KeyPackage is valid and
/// signed by that key, and its credential names this account and device.
fn verify_member(account: Uuid, m: &net::MlsMember, ik: &IdentityKey) -> Result<KeyPackage> {
    let sig_key = unb64(&m.signature_key)?;
    let mut msg = VOUCH_CONTEXT.to_vec();
    msg.extend_from_slice(&sig_key);
    if !ik
        .public_key()
        .verify_signature(&msg, &unb64(&m.signature)?)
    {
        return Err(Error::Crypto(
            "identity key does not vouch for this MLS key".into(),
        ));
    }
    let kp = KeyPackageIn::tls_deserialize_exact(unb64(&m.key_package)?.as_slice())
        .cx()?
        .validate(
            openmls_rust_crypto::OpenMlsRustCrypto::default().crypto(),
            ProtocolVersion::Mls10,
        )
        .cx()?;
    if kp.leaf_node().signature_key().as_slice() != sig_key.as_slice() {
        return Err(Error::Crypto(
            "KeyPackage not signed by the vouched MLS key".into(),
        ));
    }
    if parse_member(kp.leaf_node().credential()) != Some((account, m.device_id)) {
        return Err(Error::Crypto("KeyPackage names another device".into()));
    }
    Ok(kp)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use libsignal_protocol::IdentityKeyPair;
    use openmls_rust_crypto::OpenMlsRustCrypto;

    /// A device as the directory would return it: KeyPackage for
    /// `named` (account, device), vouched by `ik`.
    fn member(ik: &IdentityKeyPair, device: Uuid, named: (Uuid, Uuid)) -> net::MlsMember {
        let mls = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
        let cred = CredentialWithKey {
            credential: BasicCredential::new(member_name(named.0, named.1).into_bytes()).into(),
            signature_key: signer.public().into(),
        };
        let kp = KeyPackage::builder()
            .build(SUITE, &mls, &signer, cred)
            .unwrap()
            .key_package()
            .tls_serialize_detached()
            .unwrap();
        let mut msg = VOUCH_CONTEXT.to_vec();
        msg.extend_from_slice(signer.public());
        let sig = ik
            .private_key()
            .calculate_signature(&msg, &mut rng().unwrap_err())
            .unwrap();
        net::MlsMember {
            device_id: device,
            device_number: 1,
            identity_key: b64(&ik.identity_key().serialize()),
            signature_key: b64(signer.public()),
            signature: b64(&sig),
            key_package: b64(&kp),
        }
    }

    #[test]
    fn verify_member_accepts_the_vouched_key_package() {
        let ik = IdentityKeyPair::generate(&mut rng().unwrap_err());
        let (a, d) = (Uuid::new_v4(), Uuid::new_v4());
        let m = member(&ik, d, (a, d));
        assert!(verify_member(a, &m, ik.identity_key()).is_ok());
    }

    #[test]
    fn verify_member_rejects_a_key_the_identity_did_not_vouch_for() {
        let ik = IdentityKeyPair::generate(&mut rng().unwrap_err());
        let other = IdentityKeyPair::generate(&mut rng().unwrap_err());
        let (a, d) = (Uuid::new_v4(), Uuid::new_v4());
        // The server swaps in a KeyPackage vouched by another identity.
        let m = member(&other, d, (a, d));
        assert!(verify_member(a, &m, ik.identity_key()).is_err());
        // Or keeps the vouch but swaps the KeyPackage.
        let mut m = member(&ik, d, (a, d));
        m.key_package = member(&ik, d, (a, d)).key_package;
        assert!(verify_member(a, &m, ik.identity_key()).is_err());
    }

    #[test]
    fn verify_member_rejects_a_credential_for_another_device() {
        let ik = IdentityKeyPair::generate(&mut rng().unwrap_err());
        let (a, d) = (Uuid::new_v4(), Uuid::new_v4());
        let m = member(&ik, d, (a, Uuid::new_v4()));
        assert!(verify_member(a, &m, ik.identity_key()).is_err());
        let m = member(&ik, d, (Uuid::new_v4(), d));
        assert!(verify_member(a, &m, ik.identity_key()).is_err());
    }

    #[test]
    fn mls_and_sealed_sender_payloads_are_told_apart() {
        assert!(is_mls(&[0, 1, 0, 2]));
        assert!(!is_mls(&[0x22, 1, 2]));
        assert!(!is_mls(&[0x11, 0, 1]));
        assert!(!is_mls(&[0, 1]));
    }
}
