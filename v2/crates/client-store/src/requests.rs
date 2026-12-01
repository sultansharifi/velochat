//! Message requests and blocking (Phase 3).
//!
//! A conversation the user has not accepted is a *request*: the app shows
//! it apart from the chat list, without read receipts or typing
//! indicators, and does not share this account's profile key with it, so
//! a stranger learns nothing (not even the profile name) until the user
//! accepts. Starting a conversation or replying accepts it.
//!
//! Blocking deletes the conversation's history and drops every later
//! message from it before it reaches the store. The app should also
//! rotate its unidentified-delivery access key and profile key (the
//! blocked contact may hold the old ones) so it can no longer send sealed
//! messages or read the profile.

use rusqlite::{params, OptionalExtension};

use crate::{history, StoreError};

pub(crate) const SCHEMA_V5: &str = "begin;
     create table conversations (
         conversation blob primary key,
         state integer not null check (state in (0, 1, 2)),
         updated_at integer not null
     ) without rowid;
     -- Conversations that existed before requests are already accepted.
     insert into conversations (conversation, state, updated_at)
         select distinct conversation, 1, 0 from messages;
     pragma user_version = 5;
     commit;";

/// Where a conversation stands with the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConversationState {
    /// Messages arrived but the user has not accepted (the default).
    Request,
    Accepted,
    /// Messages are dropped on arrival.
    Blocked,
}

impl ConversationState {
    fn code(self) -> i64 {
        match self {
            Self::Request => 0,
            Self::Accepted => 1,
            Self::Blocked => 2,
        }
    }

    fn from_code(c: i64) -> Self {
        match c {
            1 => Self::Accepted,
            2 => Self::Blocked,
            _ => Self::Request,
        }
    }
}

impl crate::EncryptedStore {
    pub(crate) fn state_of(&self, conversation: &[u8]) -> Result<ConversationState, StoreError> {
        let c: Option<i64> = self
            .conn
            .query_row(
                "select state from conversations where conversation = ?1",
                [conversation],
                |r| r.get(0),
            )
            .optional()?;
        Ok(c.map_or(ConversationState::Request, ConversationState::from_code))
    }

    fn set_state(&self, conversation: &[u8], s: ConversationState) -> Result<(), StoreError> {
        self.conn.execute(
            "insert into conversations (conversation, state, updated_at) values (?1, ?2, ?3)
             on conflict (conversation) do update set state = excluded.state, updated_at = excluded.updated_at",
            params![conversation, s.code(), history::now_ms()],
        )?;
        Ok(())
    }

    /// The conversation's state; one never seen is a request.
    pub fn conversation_state(&self, conversation: &[u8]) -> Result<ConversationState, StoreError> {
        self.state_of(conversation)
    }

    /// Accept a request, or start a conversation the user initiated.
    pub fn accept(&self, conversation: &[u8]) -> Result<(), StoreError> {
        self.set_state(conversation, ConversationState::Accepted)
    }

    /// Block: delete the history and drop every later message.
    pub fn block(&self, conversation: &[u8]) -> Result<(), StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "delete from messages where conversation = ?1",
            [conversation],
        )?;
        tx.execute(
            "insert into conversations (conversation, state, updated_at) values (?1, 2, ?2)
             on conflict (conversation) do update set state = 2, updated_at = excluded.updated_at",
            params![conversation, history::now_ms()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Unblock. The conversation is accepted (the user chose to hear from it).
    pub fn unblock(&self, conversation: &[u8]) -> Result<(), StoreError> {
        self.set_state(conversation, ConversationState::Accepted)
    }

    /// Delete a request without blocking: if the sender writes again it
    /// shows as a new request.
    pub fn delete_request(&self, conversation: &[u8]) -> Result<(), StoreError> {
        if self.state_of(conversation)? != ConversationState::Request {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "delete from messages where conversation = ?1",
            [conversation],
        )?;
        tx.execute(
            "delete from conversations where conversation = ?1",
            [conversation],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Pending requests that hold at least one message, newest first.
    pub fn message_requests(&self, limit: u32) -> Result<Vec<Vec<u8>>, StoreError> {
        let mut stmt = self.conn.prepare(
            "select m.conversation from messages m
             left join conversations c on c.conversation = m.conversation
             where coalesce(c.state, 0) = 0
             group by m.conversation
             order by max(m.sent_at) desc
             limit ?1",
        )?;
        let rows = stmt
            .query_map([limit], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}
