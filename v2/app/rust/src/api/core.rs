//! The API the Flutter app calls. Everything here is a thin wrapper over
//! `velochat-client-core`; keys, sessions and ciphertext never cross into
//! Dart. Dart sees ids as strings, messages as [`MessageItem`]s and errors as
//! [`AppError`].
//!
//! `Core` is single-threaded (the store uses `Rc`), so it lives on one
//! actor thread with its own current-thread runtime. Every call below sends
//! a job to that thread and awaits the answer, so calls are serialized and
//! the UI thread never blocks.

use std::path::PathBuf;

use base64::Engine as _;
use serde_json::Value;

use crate::actor::{db_path, info, item, key, msg_id, read, run, state_name, uuid, with_core};

/// An error the UI can act on. `code` is stable; `detail` is for logs and
/// never contains message content or keys.
#[derive(Debug, Clone)]
pub struct AppError {
    /// One of: identity_changed, passkey, signed_out, rate_limited,
    /// network, not_found, invalid, exists, no_account, internal.
    pub code: String,
    /// For identity_changed: the contact's account id.
    pub account: Option<String>,
    pub detail: String,
}

impl AppError {
    pub(crate) fn new(code: &str, detail: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            account: None,
            detail: detail.into(),
        }
    }
}

pub(crate) type R<T> = Result<T, AppError>;

#[derive(Debug, Clone)]
pub struct AccountInfo {
    pub account: String,
    pub device: String,
}

#[derive(Debug, Clone)]
pub struct ConversationItem {
    /// The other person's account id, or the group id.
    pub id: String,
    /// Username if this device looked it up, or the group name.
    pub name: Option<String>,
    pub is_group: bool,
    pub last_at: i64,
    /// request, accepted or blocked.
    pub state: String,
    /// Newest message text, for the list preview.
    pub preview: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Reaction {
    pub account: String,
    pub emoji: String,
}

#[derive(Debug, Clone)]
pub struct MessageItem {
    /// 32 hex chars.
    pub id: String,
    pub from_me: bool,
    /// Sender's account id (shown in groups).
    pub sender: Option<String>,
    pub sent_at: i64,
    pub received_at: i64,
    pub text: String,
    pub reply_to: Option<String>,
    pub edited: bool,
    pub deleted: bool,
    pub reactions: Vec<Reaction>,
}

#[derive(Debug, Clone)]
pub struct GroupMember {
    pub account: String,
    /// Username, if this device knows it.
    pub name: Option<String>,
    pub is_me: bool,
}

#[derive(Debug, Clone)]
pub struct GroupInfo {
    pub id: String,
    pub name: String,
    pub members: Vec<GroupMember>,
    /// False once you were removed from the group.
    pub active: bool,
}

#[derive(Debug, Clone)]
pub struct ReceiveResult {
    /// Conversations with new or changed messages.
    pub changed: Vec<String>,
    /// Envelopes that could not be decrypted (dropped).
    pub undecryptable: u32,
}

// ----------------------------------------------------------------------
// API
// ----------------------------------------------------------------------

#[flutter_rust_bridge::frb(init)]
pub fn init_app() {
    flutter_rust_bridge::setup_default_user_utils();
}

/// A fresh random 32-byte key for the local database. The app saves it in
/// the platform keystore (Android Keystore / Keychain / libsecret).
#[flutter_rust_bridge::frb(sync)]
pub fn new_store_key() -> R<Vec<u8>> {
    let k = velochat_client_store::StoreKey::generate()
        .map_err(|e| AppError::new("internal", e.to_string()))?;
    Ok(k.as_bytes().to_vec())
}

/// Whether this device already has an account database in `dir`.
#[flutter_rust_bridge::frb(sync)]
pub fn has_account(dir: String) -> bool {
    db_path(&dir).exists()
}

/// Open the local account. Fails with `no_account` if there is none.
pub async fn open_account(dir: String, store_key: Vec<u8>) -> R<AccountInfo> {
    let k = key(store_key)?;
    run(move |s| async move {
        let core = velochat_client_core::Core::open(&db_path(&dir), &k).await?;
        let i = info(&core);
        s.borrow_mut().core = Some(core);
        Ok(i)
    })
    .await
}

/// Step 1 of sign-up (`new_account`) or adding this device to an account.
/// Returns WebAuthn options JSON for the platform passkey prompt.
/// `trust_root` is the server's sealed-sender root key, base64.
pub async fn begin_enrolment(
    dir: String,
    server_url: String,
    trust_root: String,
    username: String,
    new_account: bool,
) -> R<String> {
    if db_path(&dir).exists() {
        return Err(AppError::new(
            "exists",
            "this device already has an account",
        ));
    }
    // velochat-certgen prints URL-safe base64 without padding; accept the
    // standard alphabet too.
    let t = trust_root.trim();
    let trust_root = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(t.trim_end_matches('='))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(t))
        .map_err(|_| AppError::new("invalid", "trust root"))?;
    let cfg = velochat_client_core::ServerConfig {
        url: server_url,
        trust_root,
    };
    run(move |s| async move {
        let (pending, options) =
            velochat_client_core::Enrolment::begin(&cfg, &username, new_account).await?;
        s.borrow_mut().pending = Some(pending);
        Ok(options.to_string())
    })
    .await
}

/// Step 2: the passkey answer (WebAuthn JSON) from the platform.
pub async fn finish_enrolment(
    dir: String,
    store_key: Vec<u8>,
    credential: String,
) -> R<AccountInfo> {
    let k = key(store_key)?;
    let cred: Value =
        serde_json::from_str(&credential).map_err(|_| AppError::new("passkey", "bad answer"))?;
    run(move |s| async move {
        let pending = s
            .borrow_mut()
            .pending
            .take()
            .ok_or_else(|| AppError::new("invalid", "no sign-up in progress"))?;
        std::fs::create_dir_all(&dir).map_err(|e| AppError::new("internal", e.to_string()))?;
        let core = pending.finish(&db_path(&dir), &k, cred).await?;
        let i = info(&core);
        s.borrow_mut().core = Some(core);
        Ok(i)
    })
    .await
}

/// Forget a sign-up that the user cancelled.
pub async fn cancel_enrolment() -> R<()> {
    run(|s| async move {
        s.borrow_mut().pending = None;
        Ok(())
    })
    .await
}

/// Exact username lookup. Returns the account id, or None.
pub async fn find_user(username: String) -> R<Option<String>> {
    run(move |s| async move {
        with_core(&s, |c| async move {
            let r = c.find_user(&username).await;
            (
                c,
                r.map(|o| o.map(|u| u.to_string())).map_err(AppError::from),
            )
        })
        .await
    })
    .await
}

/// Conversations and groups, most recent first. Groups without messages
/// yet come last.
pub async fn conversations(limit: u32) -> R<Vec<ConversationItem>> {
    run(move |s| async move {
        read(&s, |c| {
            let label = |id| -> Result<(Option<String>, bool), velochat_client_core::Error> {
                Ok(match c.group(id)? {
                    Some(g) => ((!g.name.is_empty()).then_some(g.name), true),
                    None => (c.contact_name(id)?, false),
                })
            };
            let mut out = c
                .conversations(limit)?
                .into_iter()
                .map(|(id, last_at, st)| {
                    let preview = c.messages(id, None, 1)?.into_iter().next().map(|m| {
                        if m.deleted {
                            String::new()
                        } else {
                            m.text
                        }
                    });
                    let (name, is_group) = label(id)?;
                    Ok(ConversationItem {
                        id: id.to_string(),
                        name,
                        is_group,
                        last_at,
                        state: state_name(st),
                        preview,
                    })
                })
                .collect::<Result<Vec<_>, velochat_client_core::Error>>()
                .map_err(AppError::from)?;
            for g in c.groups()? {
                let id = g.id.to_string();
                if out.iter().any(|x| x.id == id) {
                    continue;
                }
                out.push(ConversationItem {
                    id,
                    name: (!g.name.is_empty()).then_some(g.name),
                    is_group: true,
                    last_at: 0,
                    state: state_name(c.conversation_state(g.id)?),
                    preview: None,
                });
            }
            Ok(out)
        })
    })
    .await
}

/// Create a group with these member accounts (ids from `find_user`).
pub async fn create_group(name: String, members: Vec<String>) -> R<String> {
    let members = members.iter().map(|m| uuid(m)).collect::<R<Vec<_>>>()?;
    run(move |s| async move {
        with_core(&s, |mut c| async move {
            let r = c.create_group(&name, &members).await;
            (c, r.map(|id| id.to_string()).map_err(AppError::from))
        })
        .await
    })
    .await
}

pub async fn group_info(id: String) -> R<Option<GroupInfo>> {
    let id = uuid(&id)?;
    run(move |s| async move {
        read(&s, |c| {
            let Some(g) = c.group(id)? else {
                return Ok(None);
            };
            let members = g
                .members
                .iter()
                .map(|a| {
                    Ok(GroupMember {
                        account: a.to_string(),
                        name: c.contact_name(*a)?,
                        is_me: *a == c.account(),
                    })
                })
                .collect::<R<Vec<_>>>()?;
            Ok(Some(GroupInfo {
                id: g.id.to_string(),
                name: g.name,
                members,
                active: g.active,
            }))
        })
    })
    .await
}

pub async fn add_group_members(id: String, members: Vec<String>) -> R<()> {
    let id = uuid(&id)?;
    let members = members.iter().map(|m| uuid(m)).collect::<R<Vec<_>>>()?;
    run(move |s| async move {
        with_core(&s, |mut c| async move {
            let r = c.add_group_members(id, &members).await;
            (c, r.map_err(AppError::from))
        })
        .await
    })
    .await
}

pub async fn remove_group_member(id: String, account: String) -> R<()> {
    let id = uuid(&id)?;
    let account = uuid(&account)?;
    run(move |s| async move {
        with_core(&s, |mut c| async move {
            let r = c.remove_group_member(id, account).await;
            (c, r.map_err(AppError::from))
        })
        .await
    })
    .await
}

pub async fn rename_group(id: String, name: String) -> R<()> {
    let id = uuid(&id)?;
    run(move |s| async move {
        with_core(&s, |mut c| async move {
            let r = c.rename_group(id, &name).await;
            (c, r.map_err(AppError::from))
        })
        .await
    })
    .await
}

/// Messages, newest first. Pass the last item's `sent_at` and `id` to page.
pub async fn messages(
    conversation: String,
    before_sent_at: Option<i64>,
    before_id: Option<String>,
    limit: u32,
) -> R<Vec<MessageItem>> {
    let conv = uuid(&conversation)?;
    let before = match (before_sent_at, before_id) {
        (Some(t), Some(id)) => Some((t, msg_id(&id)?)),
        _ => None,
    };
    run(move |s| async move {
        read(&s, |c| {
            Ok(c.messages(conv, before, limit)?
                .into_iter()
                .map(item)
                .collect())
        })
    })
    .await
}

/// The username this device knows for `account`.
pub async fn contact_name(account: String) -> R<Option<String>> {
    let a = uuid(&account)?;
    run(move |s| async move { read(&s, |c| Ok(c.contact_name(a)?)) }).await
}

pub async fn send_text(to: String, text: String, reply_to: Option<String>) -> R<String> {
    let to = uuid(&to)?;
    let reply_to = reply_to.as_deref().map(msg_id).transpose()?;
    run(move |s| async move {
        with_core(&s, |mut c| async move {
            let r = c.send_text(to, &text, reply_to).await;
            (c, r.map(hex::encode).map_err(AppError::from))
        })
        .await
    })
    .await
}

pub async fn edit_message(to: String, target: String, text: String) -> R<()> {
    let to = uuid(&to)?;
    let target = msg_id(&target)?;
    run(move |s| async move {
        with_core(&s, |mut c| async move {
            let r = c.edit(to, target, &text).await;
            (c, r.map(|_| ()).map_err(AppError::from))
        })
        .await
    })
    .await
}

pub async fn delete_for_everyone(to: String, target: String) -> R<()> {
    let to = uuid(&to)?;
    let target = msg_id(&target)?;
    run(move |s| async move {
        with_core(&s, |mut c| async move {
            let r = c.delete_for_everyone(to, target).await;
            (c, r.map(|_| ()).map_err(AppError::from))
        })
        .await
    })
    .await
}

pub async fn delete_for_me(conversation: String, target: String) -> R<()> {
    let conv = uuid(&conversation)?;
    let target = msg_id(&target)?;
    run(move |s| async move { read(&s, |c| Ok(c.delete_for_me(conv, target).map(|_| ())?)) }).await
}

/// Set (or with an empty string, remove) your reaction.
pub async fn react(to: String, target: String, emoji: String) -> R<()> {
    let to = uuid(&to)?;
    let target = msg_id(&target)?;
    run(move |s| async move {
        with_core(&s, |mut c| async move {
            let r = c.react(to, target, &emoji).await;
            (c, r.map(|_| ()).map_err(AppError::from))
        })
        .await
    })
    .await
}

/// Fetch, decrypt and store waiting messages.
pub async fn receive() -> R<ReceiveResult> {
    run(|s| async move {
        with_core(&s, |mut c| async move {
            let r = c.receive().await.map(|ups| {
                let mut out = ReceiveResult {
                    changed: Vec::new(),
                    undecryptable: 0,
                };
                for u in ups {
                    match u {
                        velochat_client_core::Update::Message { conversation, .. }
                        | velochat_client_core::Update::Changed { conversation, .. }
                        | velochat_client_core::Update::Group { conversation } => {
                            let id = conversation.to_string();
                            if !out.changed.contains(&id) {
                                out.changed.push(id);
                            }
                        }
                        velochat_client_core::Update::Undecryptable => out.undecryptable += 1,
                    }
                }
                out
            });
            (c, r.map_err(AppError::from))
        })
        .await
    })
    .await
}

pub async fn accept_conversation(conversation: String) -> R<()> {
    let conv = uuid(&conversation)?;
    run(move |s| async move { read(&s, |c| Ok(c.accept(conv)?)) }).await
}

pub async fn block_conversation(conversation: String) -> R<()> {
    let conv = uuid(&conversation)?;
    run(move |s| async move { read(&s, |c| Ok(c.block(conv)?)) }).await
}

/// After the user reviewed a changed safety number.
pub async fn accept_new_identity(account: String) -> R<()> {
    let a = uuid(&account)?;
    run(move |s| async move {
        let mut st = s.borrow_mut();
        let c = st
            .core
            .as_mut()
            .ok_or_else(|| AppError::new("no_account", "not signed in"))?;
        Ok(c.accept_new_identity(a)?)
    })
    .await
}

/// Sign this device out on the server and delete the local database. The
/// app deletes the store key from the keystore afterwards.
pub async fn sign_out_and_wipe(dir: String) -> R<()> {
    run(move |s| async move {
        let core = s.borrow_mut().core.take();
        if let Some(mut c) = core {
            // Wipe locally even if the server is unreachable.
            let _ = c.sign_out().await;
        }
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let p = PathBuf::from(format!("{}{suffix}", db_path(&dir).display()));
            if p.exists() {
                std::fs::remove_file(&p).map_err(|e| AppError::new("internal", e.to_string()))?;
            }
        }
        Ok(())
    })
    .await
}
