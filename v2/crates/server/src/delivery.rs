//! Message delivery store (migration 0006), running as `delivery_svc`.
//!
//! Envelopes are opaque ciphertext produced by clients. The server stores
//! no sender and cannot read payloads; it only checks that a sender covers
//! every active device of the recipient account.

use sqlx::postgres::PgPool;
use sqlx::Row;
use uuid::Uuid;

use crate::sessions::{connect_pool, StoreError};

#[derive(Clone)]
pub struct DeliveryStore {
    pool: PgPool,
}

pub struct Envelope {
    pub id: Uuid,
    pub payload: Vec<u8>,
    /// Unix seconds when the server stored it.
    pub received_at: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum SendError {
    #[error("sender device is not active")]
    SenderInactive,
    #[error("no such recipient")]
    NoRecipient,
    #[error("device list does not match the recipient's devices")]
    Mismatch {
        missing: Vec<Uuid>,
        extra: Vec<Uuid>,
    },
    #[error("recipient queue is full")]
    QueueFull,
    #[error("rejected: bad sizes or lists")]
    Invalid,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl DeliveryStore {
    pub fn connect_lazy(url: &str, role: Option<String>) -> Result<Self, StoreError> {
        Ok(Self {
            pool: connect_pool(url, role)?,
        })
    }

    pub async fn send(
        &self,
        sender: Uuid,
        recipient: Uuid,
        devices: &[Uuid],
        payloads: &[Vec<u8>],
        idempotency: &[u8],
    ) -> Result<(), SendError> {
        let res = sqlx::query("select missing, extra from delivery.send($1, $2, $3, $4, $5)")
            .bind(sender)
            .bind(recipient)
            .bind(devices)
            .bind(payloads)
            .bind(idempotency)
            .fetch_one(&self.pool)
            .await;
        outcome(res)
    }

    /// Send proving only knowledge of the recipient's unidentified access
    /// key (its SHA-256 is compared). `SenderInactive` here means "denied".
    pub async fn send_unidentified(
        &self,
        recipient: Uuid,
        access_key_hash: &[u8],
        devices: &[Uuid],
        payloads: &[Vec<u8>],
        idempotency: &[u8],
    ) -> Result<(), SendError> {
        let res = sqlx::query(
            "select missing, extra from delivery.send_unidentified($1, $2, $3, $4, $5)",
        )
        .bind(recipient)
        .bind(access_key_hash)
        .bind(devices)
        .bind(payloads)
        .bind(idempotency)
        .fetch_one(&self.pool)
        .await;
        outcome(res)
    }

    /// Set the caller's account access key hash. Returns false if the
    /// device is no longer active.
    pub async fn set_access_key(&self, device: Uuid, hash: &[u8]) -> Result<bool, StoreError> {
        let res = sqlx::query("select delivery.set_access_key($1, $2)")
            .bind(device)
            .bind(hash)
            .execute(&self.pool)
            .await;
        match res {
            Ok(_) => Ok(true),
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("28000") => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn fetch(&self, device: Uuid, limit: i32) -> Result<Vec<Envelope>, StoreError> {
        let rows = sqlx::query(
            "select id, payload, extract(epoch from created_at)::bigint \
             from delivery.fetch($1, $2)",
        )
        .bind(device)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                Ok(Envelope {
                    id: r.try_get(0)?,
                    payload: r.try_get(1)?,
                    received_at: r.try_get(2)?,
                })
            })
            .collect::<Result<_, sqlx::Error>>()
            .map_err(StoreError::from)
    }

    /// Register the device's FCM/APNs token. Returns false if the device
    /// is no longer active.
    pub async fn set_push_token(
        &self,
        device: Uuid,
        platform: &str,
        token: &str,
    ) -> Result<bool, StoreError> {
        let res = sqlx::query("select delivery.set_push_token($1, $2, $3)")
            .bind(device)
            .bind(platform)
            .bind(token)
            .execute(&self.pool)
            .await;
        match res {
            Ok(_) => Ok(true),
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("28000") => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn clear_push_token(&self, device: Uuid) -> Result<(), StoreError> {
        sqlx::query("select delivery.clear_push_token($1)")
            .bind(device)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn drop_push_token(&self, platform: &str, token: &str) -> Result<(), StoreError> {
        sqlx::query("select delivery.drop_push_token($1, $2)")
            .bind(platform)
            .bind(token)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// (platform, token) of the active devices among `devices`.
    pub async fn push_targets(
        &self,
        devices: &[Uuid],
    ) -> Result<Vec<(String, String)>, StoreError> {
        let rows = sqlx::query("select platform, token from delivery.push_targets($1)")
            .bind(devices)
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter()
            .map(|r| Ok((r.try_get(0)?, r.try_get(1)?)))
            .collect::<Result<_, sqlx::Error>>()
            .map_err(StoreError::from)
    }

    pub async fn ack(&self, device: Uuid, ids: &[Uuid]) -> Result<i64, StoreError> {
        let row = sqlx::query("select delivery.ack($1, $2)")
            .bind(device)
            .bind(ids)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get(0)?)
    }
}

fn outcome(res: Result<sqlx::postgres::PgRow, sqlx::Error>) -> Result<(), SendError> {
    match res {
        Ok(row) => {
            let missing: Vec<Uuid> = row.try_get(0).map_err(StoreError::from)?;
            let extra: Vec<Uuid> = row.try_get(1).map_err(StoreError::from)?;
            if missing.is_empty() && extra.is_empty() {
                Ok(())
            } else {
                Err(SendError::Mismatch { missing, extra })
            }
        }
        Err(sqlx::Error::Database(e)) => match e.code().as_deref() {
            Some("28000") => Err(SendError::SenderInactive),
            Some("P0002") => Err(SendError::NoRecipient),
            Some("54000") => Err(SendError::QueueFull),
            Some("23514") | Some("22023") => Err(SendError::Invalid),
            _ => Err(StoreError::from(sqlx::Error::Database(e)).into()),
        },
        Err(e) => Err(StoreError::from(e).into()),
    }
}

/// One recipient account of a group send and the devices listed for it.
pub struct Recipient {
    pub account: Uuid,
    pub devices: Vec<Uuid>,
}

/// Why one recipient account of a group send did not match.
pub struct AccountMismatch {
    pub account: Uuid,
    pub missing: Vec<Uuid>,
    pub extra: Vec<Uuid>,
    /// The account no longer exists or has no active devices.
    pub gone: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum GroupError {
    #[error("group access denied")]
    Denied,
    #[error("group already exists")]
    Exists,
    #[error("commit is for an old epoch; current is {0}")]
    StaleEpoch(i64),
    #[error("recipient devices do not match")]
    Mismatch(Vec<AccountMismatch>),
    #[error("a recipient queue is full")]
    QueueFull,
    #[error("rejected: bad sizes or lists")]
    Invalid,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl std::fmt::Debug for AccountMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountMismatch")
            .field("missing", &self.missing.len())
            .field("extra", &self.extra.len())
            .field("gone", &self.gone)
            .finish()
    }
}

fn group_db_error(e: sqlx::Error) -> GroupError {
    match &e {
        sqlx::Error::Database(d) => match d.code().as_deref() {
            Some("28000") => GroupError::Denied,
            Some("23505") => GroupError::Exists,
            Some("54000") => GroupError::QueueFull,
            Some("23514") | Some("22023") => GroupError::Invalid,
            _ => GroupError::Store(e.into()),
        },
        _ => GroupError::Store(e.into()),
    }
}

impl DeliveryStore {
    pub async fn create_group(&self, group_id: &[u8], token_hash: &[u8]) -> Result<(), GroupError> {
        sqlx::query("select delivery.create_group($1, $2)")
            .bind(group_id)
            .bind(token_hash)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(group_db_error)
    }

    /// Authorise with the group token (and order the commit, if any), then
    /// store `payload` for every listed device, all in one transaction.
    /// Returns the group's epoch after the send.
    pub async fn group_send(
        &self,
        group_id: &[u8],
        token_hash: &[u8],
        commit: Option<(i64, &[u8])>,
        payload: &[u8],
        recipients: &[Recipient],
        idempotency: &[u8],
    ) -> Result<i64, GroupError> {
        let mut tx = self.pool.begin().await.map_err(group_db_error)?;
        let row =
            sqlx::query("select accepted, epoch from delivery.group_authorize($1, $2, $3, $4)")
                .bind(group_id)
                .bind(token_hash)
                .bind(commit.map(|c| c.0))
                .bind(commit.map(|c| c.1))
                .fetch_one(&mut *tx)
                .await
                .map_err(group_db_error)?;
        let accepted: bool = row.try_get(0).map_err(group_db_error)?;
        let epoch: i64 = row.try_get(1).map_err(group_db_error)?;
        if !accepted {
            return Err(GroupError::StaleEpoch(epoch));
        }
        let mut mismatches = Vec::new();
        for r in recipients {
            let payloads: Vec<&[u8]> = r.devices.iter().map(|_| payload).collect();
            let mut sp = sqlx::Acquire::begin(&mut *tx)
                .await
                .map_err(group_db_error)?;
            let res =
                sqlx::query("select missing, extra from delivery.deliver(null, $1, $2, $3, $4)")
                    .bind(r.account)
                    .bind(&r.devices)
                    .bind(&payloads)
                    .bind(idempotency)
                    .fetch_one(&mut *sp)
                    .await;
            match res {
                Ok(row) => {
                    let missing: Vec<Uuid> = row.try_get(0).map_err(group_db_error)?;
                    let extra: Vec<Uuid> = row.try_get(1).map_err(group_db_error)?;
                    sp.commit().await.map_err(group_db_error)?;
                    if !missing.is_empty() || !extra.is_empty() {
                        mismatches.push(AccountMismatch {
                            account: r.account,
                            missing,
                            extra,
                            gone: false,
                        });
                    }
                }
                Err(sqlx::Error::Database(d)) if d.code().as_deref() == Some("P0002") => {
                    sp.rollback().await.map_err(group_db_error)?;
                    mismatches.push(AccountMismatch {
                        account: r.account,
                        missing: Vec::new(),
                        extra: r.devices.clone(),
                        gone: true,
                    });
                }
                Err(e) => return Err(group_db_error(e)),
            }
        }
        if !mismatches.is_empty() {
            // Dropping the transaction rolls back the epoch change too.
            return Err(GroupError::Mismatch(mismatches));
        }
        tx.commit().await.map_err(group_db_error)?;
        Ok(epoch)
    }
}
