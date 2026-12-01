//! Database side of passkey sign-up and sign-in (migration 0004).
//!
//! WebAuthn ceremony state is kept server-side, single use, for at most
//! five minutes. Everything stored here is public-key material or random
//! challenges; no secrets.

use serde_json::Value;
use sqlx::Row;
use uuid::Uuid;

use crate::sessions::{SessionStore, StoreError, TokenPair};

/// A new device's public keys, supplied by the client.
pub struct NewDevice {
    /// Signal identity public key (32–64 bytes).
    pub identity_key: Vec<u8>,
    pub registration_id: i32,
    /// Ed25519 key that signs refresh requests (32 bytes).
    pub auth_key: Vec<u8>,
}

pub struct Ceremony {
    pub state: Value,
    pub account_id: Uuid,
    pub username: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeremonyKind {
    Register,
    Login,
    /// A fresh assertion before deleting the account.
    Delete,
}

impl CeremonyKind {
    fn as_str(self) -> &'static str {
        match self {
            CeremonyKind::Register => "register",
            CeremonyKind::Login => "login",
            CeremonyKind::Delete => "delete",
        }
    }
}

/// Result of a username lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    Found(Uuid),
    NotFound,
    /// The requester's hourly or daily lookup quota is used up.
    Limited,
}

#[derive(Debug, thiserror::Error)]
pub enum SignUpError {
    #[error("username already taken")]
    UsernameTaken,
    #[error("rejected by database constraint")]
    Invalid,
    #[error(transparent)]
    Store(#[from] StoreError),
}

fn db_code(e: &sqlx::Error) -> Option<String> {
    match e {
        sqlx::Error::Database(d) => d.code().map(|c| c.into_owned()),
        _ => None,
    }
}

impl SessionStore {
    pub async fn create_ceremony(
        &self,
        kind: CeremonyKind,
        state: &Value,
        account: Uuid,
        username: Option<&str>,
    ) -> Result<Uuid, StoreError> {
        let row = sqlx::query("select auth.create_ceremony($1, $2, $3, $4)")
            .bind(kind.as_str())
            .bind(state)
            .bind(account)
            .bind(username)
            .fetch_one(self.pool())
            .await?;
        Ok(row.try_get(0)?)
    }

    /// Consume a ceremony. Returns `None` if unknown, expired, of another
    /// kind, or already used; in every case it can never be used again.
    pub async fn take_ceremony(
        &self,
        id: Uuid,
        kind: CeremonyKind,
    ) -> Result<Option<Ceremony>, StoreError> {
        let row = sqlx::query("select state, account_id, username from auth.take_ceremony($1, $2)")
            .bind(id)
            .bind(kind.as_str())
            .fetch_optional(self.pool())
            .await?;
        Ok(match row {
            Some(r) => Some(Ceremony {
                state: r.try_get(0)?,
                account_id: r.try_get(1)?,
                username: r.try_get(2)?,
            }),
            None => None,
        })
    }

    pub async fn username_exists(&self, username: &str) -> Result<bool, StoreError> {
        let row =
            sqlx::query("select exists (select 1 from identity.accounts where username = $1)")
                .bind(username)
                .fetch_one(self.pool())
                .await?;
        Ok(row.try_get(0)?)
    }

    /// Create account, passkey, first device and session atomically.
    pub async fn register_account(
        &self,
        account: Uuid,
        username: &str,
        credential_id: &[u8],
        credential: &Value,
        device: &NewDevice,
    ) -> Result<(Uuid, TokenPair), SignUpError> {
        let pair = SessionStore::pair()?;
        let res = sqlx::query("select auth.register_account($1, $2, $3, $4, $5, $6, $7, $8, $9)")
            .bind(account)
            .bind(username)
            .bind(credential_id)
            .bind(credential)
            .bind(&device.identity_key)
            .bind(device.registration_id)
            .bind(&device.auth_key)
            .bind(&pair.refresh.hash.0[..])
            .bind(&pair.access.hash.0[..])
            .fetch_one(self.pool())
            .await;
        match res {
            Ok(row) => Ok((row.try_get(0).map_err(StoreError::from)?, pair)),
            Err(e) => match db_code(&e).as_deref() {
                Some("23505") => Err(SignUpError::UsernameTaken),
                Some("23514") => Err(SignUpError::Invalid),
                _ => Err(StoreError::from(e).into()),
            },
        }
    }

    /// Stored passkeys of an active account, for a login ceremony.
    pub async fn login_passkeys(
        &self,
        username: &str,
    ) -> Result<(Option<Uuid>, Vec<Value>), StoreError> {
        let rows = sqlx::query("select account_id, credential from auth.login_passkeys($1)")
            .bind(username)
            .fetch_all(self.pool())
            .await?;
        let mut account = None;
        let mut creds = Vec::with_capacity(rows.len());
        for r in rows {
            account = Some(r.try_get::<Uuid, _>(0)?);
            creds.push(r.try_get::<Value, _>(1)?);
        }
        Ok((account, creds))
    }

    /// Resolve an exact username for `requester`, counting against its
    /// lookup quota. `Ok(None)` if no such active account.
    pub async fn lookup_username(
        &self,
        requester: Uuid,
        username: &str,
    ) -> Result<Lookup, StoreError> {
        let res = sqlx::query("select identity.lookup_username($1, $2)")
            .bind(requester)
            .bind(username)
            .fetch_one(self.pool())
            .await;
        match res {
            Ok(row) => Ok(match row.try_get::<Option<Uuid>, _>(0)? {
                Some(id) => Lookup::Found(id),
                None => Lookup::NotFound,
            }),
            Err(e) if db_code(&e).as_deref() == Some("VL429") => Ok(Lookup::Limited),
            Err(e) => Err(e.into()),
        }
    }

    /// Everything the database holds about the account, as one JSON
    /// document (migration 0015). `None` if the account does not exist.
    pub async fn export_account(&self, account: Uuid) -> Result<Option<Value>, StoreError> {
        let row = sqlx::query("select auth.export_account($1)")
            .bind(account)
            .fetch_one(self.pool())
            .await?;
        Ok(row.try_get(0)?)
    }

    /// The channel part of the data export (migration 0016).
    pub async fn export_channels(&self, account: Uuid) -> Result<Value, StoreError> {
        let row = sqlx::query("select channels.export_for($1)")
            .bind(account)
            .fetch_one(self.pool())
            .await?;
        Ok(row.try_get(0)?)
    }

    /// Stored passkeys of an active account, by id (for account deletion).
    pub async fn account_passkeys(&self, account: Uuid) -> Result<Vec<Value>, StoreError> {
        let rows = sqlx::query("select credential from auth.account_passkeys($1)")
            .bind(account)
            .fetch_all(self.pool())
            .await?;
        rows.iter()
            .map(|r| r.try_get::<Value, _>(0).map_err(StoreError::from))
            .collect()
    }

    /// Delete the account and everything that names it, after a verified
    /// assertion with `credential_id`. Returns `false` if the account is
    /// gone or the credential is not one of its passkeys.
    pub async fn delete_account(
        &self,
        account: Uuid,
        credential_id: &[u8],
    ) -> Result<bool, StoreError> {
        let row = sqlx::query("select auth.delete_account($1, $2)")
            .bind(account)
            .bind(credential_id)
            .fetch_one(self.pool())
            .await?;
        Ok(row.try_get(0)?)
    }

    /// Store the updated passkey and register a new device with a session.
    /// Returns `None` if the passkey does not belong to the account.
    pub async fn login_new_device(
        &self,
        account: Uuid,
        credential_id: &[u8],
        credential: &Value,
        device: &NewDevice,
    ) -> Result<Option<(Uuid, TokenPair)>, StoreError> {
        let pair = SessionStore::pair()?;
        let res = sqlx::query("select auth.login_new_device($1, $2, $3, $4, $5, $6, $7, $8)")
            .bind(account)
            .bind(credential_id)
            .bind(credential)
            .bind(&device.identity_key)
            .bind(device.registration_id)
            .bind(&device.auth_key)
            .bind(&pair.refresh.hash.0[..])
            .bind(&pair.access.hash.0[..])
            .fetch_one(self.pool())
            .await;
        match res {
            Ok(row) => Ok(Some((row.try_get(0)?, pair))),
            Err(e) if db_code(&e).as_deref() == Some("28000") => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}
