//! Session store backed by the `auth` schema (migration 0002).
//!
//! All state changes go through the SQL functions in that migration, which
//! do rotation and reuse detection atomically under row locks.

use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use sqlx::{Executor, Row};
use uuid::Uuid;

use crate::tokens::{self, NewToken, TokenHash};

pub const ACCESS_TTL_SECS: u64 = 15 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Principal {
    pub account_id: Uuid,
    pub device_id: Uuid,
    pub family_id: Uuid,
}

pub struct TokenPair {
    pub access: NewToken,
    pub refresh: NewToken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshOutcome {
    Rotated,
    Invalid,
    Expired,
    Revoked,
    /// A used token was presented again; the family is now revoked.
    Reused,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error")]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Rng(#[from] tokens::RngError),
    #[error("device is not active for this account")]
    DeviceInactive,
    #[error("unexpected result from database")]
    Unexpected,
}

/// A lazily connecting pool. If `role` is set, every connection runs
/// `SET ROLE` so it holds only that role's privileges.
pub(crate) fn connect_pool(url: &str, role: Option<String>) -> Result<PgPool, StoreError> {
    let opts: PgConnectOptions = url.parse()?;
    Ok(PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(5))
        .after_connect(move |conn, _| {
            let role = role.clone();
            Box::pin(async move {
                if let Some(r) = role {
                    // `r` is validated as [a-z][a-z0-9_]* in Config.
                    conn.execute(format!("set role \"{r}\"").as_str()).await?;
                }
                Ok(())
            })
        })
        .connect_lazy_with(opts))
}

#[derive(Clone)]
pub struct SessionStore {
    pool: PgPool,
}

impl SessionStore {
    /// Connect lazily. If `role` is set, every connection runs `SET ROLE`
    /// so the service holds only that role's privileges.
    pub fn connect_lazy(url: &str, role: Option<String>) -> Result<Self, StoreError> {
        Ok(Self {
            pool: connect_pool(url, role)?,
        })
    }

    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    pub(crate) fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub(crate) fn pair() -> Result<TokenPair, StoreError> {
        Ok(TokenPair {
            access: tokens::mint()?,
            refresh: tokens::mint()?,
        })
    }

    /// Start a session for an already-authenticated device.
    pub async fn start(&self, account: Uuid, device: Uuid) -> Result<TokenPair, StoreError> {
        let pair = Self::pair()?;
        let res = sqlx::query("select auth.start_session($1, $2, $3, $4)")
            .bind(account)
            .bind(device)
            .bind(&pair.refresh.hash.0[..])
            .bind(&pair.access.hash.0[..])
            .execute(&self.pool)
            .await;
        match res {
            Ok(_) => Ok(pair),
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("28000") => {
                Err(StoreError::DeviceInactive)
            }
            Err(e) => Err(e.into()),
        }
    }

    pub async fn refresh(
        &self,
        presented: TokenHash,
    ) -> Result<(RefreshOutcome, Option<TokenPair>), StoreError> {
        let pair = Self::pair()?;
        let row = sqlx::query("select auth.rotate_refresh($1, $2, $3)")
            .bind(&presented.0[..])
            .bind(&pair.refresh.hash.0[..])
            .bind(&pair.access.hash.0[..])
            .fetch_one(&self.pool)
            .await?;
        let status: String = row.try_get(0)?;
        let outcome = match status.as_str() {
            "ok" => RefreshOutcome::Rotated,
            "invalid" => RefreshOutcome::Invalid,
            "expired" => RefreshOutcome::Expired,
            "revoked" => RefreshOutcome::Revoked,
            "reused" => RefreshOutcome::Reused,
            _ => return Err(StoreError::Unexpected),
        };
        if outcome == RefreshOutcome::Reused {
            self.audit("session.refresh_reuse", None, None).await;
        }
        Ok((
            outcome,
            (outcome == RefreshOutcome::Rotated).then_some(pair),
        ))
    }

    /// Public auth key of the device owning this refresh token, if any.
    pub async fn refresh_auth_key(
        &self,
        presented: TokenHash,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let row = sqlx::query("select auth.refresh_auth_key($1)")
            .bind(&presented.0[..])
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get(0)?)
    }

    pub async fn audit_event(&self, event: &str) {
        self.audit(event, None, None).await;
    }

    pub async fn authenticate(&self, access: TokenHash) -> Result<Option<Principal>, StoreError> {
        let row = sqlx::query("select account_id, device_id, family_id from auth.authenticate($1)")
            .bind(&access.0[..])
            .fetch_optional(&self.pool)
            .await?;
        Ok(match row {
            Some(r) => Some(Principal {
                account_id: r.try_get(0)?,
                device_id: r.try_get(1)?,
                family_id: r.try_get(2)?,
            }),
            None => None,
        })
    }

    pub async fn logout(&self, p: &Principal) -> Result<(), StoreError> {
        sqlx::query("select auth.revoke_family($1, 'logout')")
            .bind(p.family_id)
            .execute(&self.pool)
            .await?;
        self.audit("session.logout", Some(p.account_id), Some(p.device_id))
            .await;
        Ok(())
    }

    pub async fn logout_all(&self, p: &Principal) -> Result<(), StoreError> {
        sqlx::query("select auth.revoke_account($1)")
            .bind(p.account_id)
            .execute(&self.pool)
            .await?;
        self.audit("session.logout_all", Some(p.account_id), Some(p.device_id))
            .await;
        Ok(())
    }

    /// Best effort: an audit failure is logged but does not fail the request.
    async fn audit(&self, event: &str, account: Option<Uuid>, device: Option<Uuid>) {
        let res = sqlx::query(
            "insert into audit.events (event_type, account_id, device_id) values ($1, $2, $3)",
        )
        .bind(event)
        .bind(account)
        .bind(device)
        .execute(&self.pool)
        .await;
        if res.is_err() {
            tracing::error!(event, "audit write failed");
        }
    }
}
