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
