//! Small key-value table for the client core's own state (account and
//! device ids, session tokens, the device auth key seed, server settings),
//! plus in-place message updates for edits and deletions. Everything is
//! inside the SQLCipher database like the rest of the store.

use rusqlite::{params, OptionalExtension};

use crate::StoreError;

pub(crate) const SCHEMA_V6: &str = "begin;
     create table core_kv (k text primary key, v blob not null) without rowid;
     pragma user_version = 6;
     commit;";

/// Longest value accepted in `core_kv`.
pub const MAX_META: usize = 64 * 1024;

impl crate::EncryptedStore {
    pub fn meta_get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .conn
            .query_row("select v from core_kv where k = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    pub fn meta_put(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        if value.len() > MAX_META {
            return Err(StoreError::TooLarge);
        }
        self.conn.execute(
            "insert into core_kv (k, v) values (?1, ?2)
             on conflict (k) do update set v = excluded.v",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn meta_delete(&self, key: &str) -> Result<(), StoreError> {
        self.conn
            .execute("delete from core_kv where k = ?1", [key])?;
        Ok(())
    }

    /// Replace a stored message's body (edit, delete-for-everyone, reaction
    /// summary). Returns whether the message exists.
    pub fn update_message_body(
        &self,
        conversation: &[u8],
        id: &[u8; 16],
        body: &[u8],
    ) -> Result<bool, StoreError> {
        if body.len() > crate::MAX_BODY {
            return Err(StoreError::TooLarge);
        }
        Ok(self.conn.execute(
            "update messages set body = ?3 where conversation = ?1 and id = ?2",
            params![conversation, id.as_slice(), body],
        )? == 1)
    }

    /// Conversations with at least one message, most recent first:
    /// (conversation, newest sent_at).
    pub fn conversations(&self, limit: u32) -> Result<Vec<(Vec<u8>, i64)>, StoreError> {
        let mut stmt = self.conn.prepare(
            "select conversation, max(sent_at) as t from messages
             group by conversation order by t desc limit ?1",
        )?;
        let rows = stmt
            .query_map([limit], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

impl crate::EncryptedStore {
    /// Forget the session with one remote device (it was unlinked). The
    /// next message to that address needs a fresh prekey bundle.
    pub fn delete_session(
        &self,
        address: &libsignal_protocol::ProtocolAddress,
    ) -> Result<bool, StoreError> {
        Ok(self.conn.execute(
            "delete from sessions where address = ?1",
            [crate::addr(address)],
        )? == 1)
    }
}
