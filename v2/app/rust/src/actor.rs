//! The actor thread that owns `Core` (see `api::core`).

use std::cell::RefCell;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::{mpsc, Mutex, OnceLock};

use uuid::Uuid;
use velochat_client_core::event::MessageId;
use velochat_client_core::{Core, Enrolment, Error, MessageView};
use velochat_client_store::{ConversationState, StoreKey};
use zeroize::Zeroizing;

use crate::api::core::{AccountInfo, AppError, MessageItem, Reaction, R};

const DB_FILE: &str = "velochat.db";

impl From<Error> for AppError {
    fn from(e: Error) -> Self {
        use velochat_client_core::net::Error as N;
        match &e {
            Error::IdentityChanged { account } => Self {
                code: "identity_changed".into(),
                account: Some(account.to_string()),
                detail: e.to_string(),
            },
            Error::Passkey(_) => Self::new("passkey", e.to_string()),
            Error::NotRegistered => Self::new("no_account", e.to_string()),
            Error::Invalid(_) => Self::new("invalid", e.to_string()),
            Error::Net(n) => match n {
                N::SignedOut => Self::new("signed_out", e.to_string()),
                N::RateLimited => Self::new("rate_limited", e.to_string()),
                N::Network(_) => Self::new("network", e.to_string()),
                N::Invalid(_) => Self::new("invalid", e.to_string()),
                N::Api { status: 404, .. } => Self::new("not_found", e.to_string()),
                N::Api { status: 409, .. } => Self::new("exists", e.to_string()),
                _ => Self::new("network", e.to_string()),
            },
            _ => Self::new("internal", e.to_string()),
        }
    }
}

// ----------------------------------------------------------------------
// Actor
// ----------------------------------------------------------------------

#[derive(Default)]
pub(crate) struct State {
    pub(crate) core: Option<Core>,
    pub(crate) pending: Option<Enrolment>,
}

pub(crate) type Shared = Rc<RefCell<State>>;
type Job = Box<dyn FnOnce(Shared) -> Pin<Box<dyn Future<Output = ()>>> + Send>;

pub(crate) fn actor() -> &'static Mutex<mpsc::Sender<Job>> {
    static TX: OnceLock<Mutex<mpsc::Sender<Job>>> = OnceLock::new();
    TX.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("velochat-core".into())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                let state: Shared = Rc::default();
                while let Ok(job) = rx.recv() {
                    rt.block_on(job(state.clone()));
                }
            })
            .ok();
        Mutex::new(tx)
    })
}

/// Run `f` on the actor thread and wait for its result.
pub(crate) async fn run<T, F, Fut>(f: F) -> R<T>
where
    T: Send + 'static,
    F: FnOnce(Shared) -> Fut + Send + 'static,
    Fut: Future<Output = R<T>> + 'static,
{
    let (tx, rx) = tokio::sync::oneshot::channel();
    let job: Job = Box::new(move |s| {
        Box::pin(async move {
            let _ = tx.send(f(s).await);
        })
    });
    actor()
        .lock()
        .map_err(|_| AppError::new("internal", "actor lock"))?
        .send(job)
        .map_err(|_| AppError::new("internal", "core thread stopped"))?;
    rx.await
        .map_err(|_| AppError::new("internal", "core thread stopped"))?
}

/// Take the core out for an async call (the RefCell is never borrowed
/// across an await), then put it back.
pub(crate) async fn with_core<T, F, Fut>(s: &Shared, f: F) -> R<T>
where
    F: FnOnce(Core) -> Fut,
    Fut: Future<Output = (Core, R<T>)>,
{
    let core = s
        .borrow_mut()
        .core
        .take()
        .ok_or_else(|| AppError::new("no_account", "not signed in"))?;
    let (core, r) = f(core).await;
    s.borrow_mut().core = Some(core);
    r
}

pub(crate) fn read<T>(s: &Shared, f: impl FnOnce(&Core) -> R<T>) -> R<T> {
    let st = s.borrow();
    let core = st
        .core
        .as_ref()
        .ok_or_else(|| AppError::new("no_account", "not signed in"))?;
    f(core)
}

// ----------------------------------------------------------------------
// Helpers
// ----------------------------------------------------------------------

pub(crate) fn key(bytes: Vec<u8>) -> R<StoreKey> {
    let b = Zeroizing::new(bytes);
    let arr: [u8; 32] = b
        .as_slice()
        .try_into()
        .map_err(|_| AppError::new("invalid", "store key must be 32 bytes"))?;
    Ok(StoreKey::from_bytes(arr))
}

pub(crate) fn db_path(dir: &str) -> PathBuf {
    Path::new(dir).join(DB_FILE)
}

pub(crate) fn uuid(s: &str) -> R<Uuid> {
    s.parse().map_err(|_| AppError::new("invalid", "id"))
}

pub(crate) fn msg_id(s: &str) -> R<MessageId> {
    let v = hex::decode(s).map_err(|_| AppError::new("invalid", "message id"))?;
    v.try_into()
        .map_err(|_| AppError::new("invalid", "message id"))
}

pub(crate) fn info(c: &Core) -> AccountInfo {
    AccountInfo {
        account: c.account().to_string(),
        device: c.device().to_string(),
    }
}

pub(crate) fn item(m: MessageView) -> MessageItem {
    MessageItem {
        id: hex::encode(m.id),
        from_me: m.from_me,
        sender: m.sender_account.map(|a| a.to_string()),
        sent_at: m.sent_at,
        received_at: m.received_at,
        text: m.text,
        reply_to: m.reply_to.map(hex::encode),
        edited: m.edited,
        deleted: m.deleted,
        reactions: m
            .reactions
            .into_iter()
            .map(|(a, e)| Reaction {
                account: a.to_string(),
                emoji: e,
            })
            .collect(),
    }
}

pub(crate) fn state_name(s: ConversationState) -> String {
    match s {
        ConversationState::Request => "request",
        ConversationState::Accepted => "accepted",
        ConversationState::Blocked => "blocked",
    }
    .into()
}
