//! Message history: the decrypted messages a device keeps, inside the same
//! SQLCipher database as its keys.
//!
//! The server keeps nothing once a message is delivered, so this is the only
//! copy. Bodies are opaque bytes chosen by the app (its serialized message
//! content); this crate does not interpret them. Attachments are not stored
//! here: a body refers to an attachment file encrypted with its own key.
//!
//! Disappearing messages: a message with `expires_at` is never returned
//! after that time, and is deleted on [`EncryptedStore::purge_expired`] and
//! whenever the store is opened, so an app killed before its timer fired
//! still loses the message on the next start. `secure_delete` is on, so a
//! deleted message's page content is overwritten before the page is reused.

use rusqlite::{params, OptionalExtension, Row};

use crate::{EncryptedStore, StoreError};

/// Largest body accepted (64 KiB), the same bound as the delivery API.
pub const MAX_BODY: usize = 64 * 1024;

/// One message in a conversation.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredMessage {
    /// Conversation: the contact's account id, or the MLS group id.
    pub conversation: Vec<u8>,
    /// Sender-chosen message id; with `conversation`, unique.
    pub id: [u8; 16],
    /// Sender address (`account.device`).
    pub sender: String,
    /// Milliseconds since the epoch, by the sender's clock.
    pub sent_at: i64,
    /// Milliseconds since the epoch, by this device's clock.
    pub received_at: i64,
    /// When the message disappears (milliseconds since the epoch).
    pub expires_at: Option<i64>,
    pub body: Vec<u8>,
}

impl std::fmt::Debug for StoredMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print message content or who sent it.
        f.debug_struct("StoredMessage")
            .field("sent_at", &self.sent_at)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// Position to page back from: the oldest message of the previous page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    pub sent_at: i64,
    pub id: [u8; 16],
}

impl StoredMessage {
    pub fn cursor(&self) -> Cursor {
        Cursor {
            sent_at: self.sent_at,
            id: self.id,
        }
    }
}

fn from_row(r: &Row<'_>) -> rusqlite::Result<StoredMessage> {
    let id: Vec<u8> = r.get(1)?;
    let id: [u8; 16] = id.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Blob,
            "message id is not 16 bytes".into(),
        )
    })?;
    Ok(StoredMessage {
        conversation: r.get(0)?,
        id,
        sender: r.get(2)?,
        sent_at: r.get(3)?,
        received_at: r.get(4)?,
        expires_at: r.get(5)?,
        body: r.get(6)?,
    })
}

const COLUMNS: &str = "conversation, id, sender, sent_at, received_at, expires_at, body";

pub(crate) const SCHEMA_V3: &str = "begin;
     create table messages (
         conversation blob not null,
         id blob not null check (length(id) = 16),
         sender text not null,
         sent_at integer not null,
         received_at integer not null,
         expires_at integer,
         body blob not null,
         primary key (conversation, id)
     ) without rowid;
     create index messages_by_time on messages (conversation, sent_at desc, id desc);
     create index messages_by_expiry on messages (expires_at) where expires_at is not null;
     pragma user_version = 3;
     commit;";

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

impl EncryptedStore {
    /// Store a received or sent message. Returns false, and changes nothing,
    /// when a message with the same id is already in the conversation: a
    /// duplicate delivery never overwrites what was stored first.
    pub fn insert_message(&self, m: &StoredMessage) -> Result<bool, StoreError> {
        if m.body.len() > MAX_BODY {
            return Err(StoreError::TooLarge);
        }
        // Messages from a blocked conversation never reach the store.
        if self.state_of(&m.conversation)? == crate::ConversationState::Blocked {
            return Ok(false);
        }
        let n = self.conn.execute(
            "insert into messages (conversation, id, sender, sent_at, received_at, expires_at, body)
             values (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             on conflict (conversation, id) do nothing",
            params![
                m.conversation,
                m.id.as_slice(),
                m.sender,
                m.sent_at,
                m.received_at,
                m.expires_at,
                m.body
            ],
        )?;
        Ok(n == 1)
    }

    /// Up to `limit` messages of a conversation, newest first, older than
    /// `before` when given. Messages past `expires_at` (at `now_ms`) are
    /// never returned, even before they are purged.
    pub fn messages(
        &self,
        conversation: &[u8],
        before: Option<Cursor>,
        limit: u32,
        now_ms: i64,
    ) -> Result<Vec<StoredMessage>, StoreError> {
        let (sent_at, id) = match before {
            Some(c) => (c.sent_at, c.id.to_vec()),
            None => (i64::MAX, vec![0xff; 16]),
        };
        let mut stmt = self.conn.prepare(&format!(
            "select {COLUMNS} from messages
             where conversation = ?1
               and (sent_at, id) < (?2, ?3)
               and (expires_at is null or expires_at > ?4)
             order by sent_at desc, id desc
             limit ?5"
        ))?;
        let rows = stmt
            .query_map(params![conversation, sent_at, id, now_ms, limit], from_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// One message, unless it has expired.
    pub fn message(
        &self,
        conversation: &[u8],
        id: &[u8; 16],
        now_ms: i64,
    ) -> Result<Option<StoredMessage>, StoreError> {
        Ok(self
            .conn
            .query_row(
                &format!(
                    "select {COLUMNS} from messages
                     where conversation = ?1 and id = ?2
                       and (expires_at is null or expires_at > ?3)"
                ),
                params![conversation, id.as_slice(), now_ms],
                from_row,
            )
            .optional()?)
    }

    /// Delete one message ("delete for me"). Returns whether it existed.
    pub fn delete_message(&self, conversation: &[u8], id: &[u8; 16]) -> Result<bool, StoreError> {
        Ok(self.conn.execute(
            "delete from messages where conversation = ?1 and id = ?2",
            params![conversation, id.as_slice()],
        )? == 1)
    }

    /// Delete a whole conversation's history. Returns messages deleted.
    pub fn delete_conversation(&self, conversation: &[u8]) -> Result<usize, StoreError> {
        Ok(self.conn.execute(
            "delete from messages where conversation = ?1",
            [conversation],
        )?)
    }

    /// Delete every message whose `expires_at` is at or before `now_ms`.
    pub fn purge_expired(&self, now_ms: i64) -> Result<usize, StoreError> {
        Ok(self.conn.execute(
            "delete from messages where expires_at is not null and expires_at <= ?1",
            [now_ms],
        )?)
    }

    /// The next time a message expires, to schedule the app's timer.
    pub fn next_expiry(&self) -> Result<Option<i64>, StoreError> {
        Ok(self.conn.query_row(
            "select min(expires_at) from messages where expires_at is not null",
            [],
            |r| r.get(0),
        )?)
    }
}
