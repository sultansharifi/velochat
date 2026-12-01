//! Public channels and moderation, database side (migration 0016).
//!
//! Runs on its own pool as `channels_svc`. Channels are not end-to-end
//! encrypted; see `channels_api.rs` for what that means for the API.

use serde::Serialize;
use sqlx::postgres::PgPool;
use sqlx::Row;
use uuid::Uuid;

use crate::sessions::{connect_pool, StoreError};

/// Reasons a post can be reported or removed for (matches the database).
pub const REASONS: [&str; 6] = [
    "spam",
    "violence",
    "sexual_minors",
    "illegal",
    "harassment",
    "other",
];

#[derive(Clone)]
pub struct ChannelStore {
    pool: PgPool,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Channel {
    pub id: Uuid,
    pub handle: String,
    pub title: String,
    pub about: String,
    pub created_at_us: i64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Post {
    pub id: Uuid,
    pub body: String,
    /// Microseconds since the Unix epoch; pass back as `before` to page.
    pub created_at_us: i64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct QueueItem {
    pub post_id: Uuid,
    pub channel_id: Uuid,
    pub handle: String,
    pub body: String,
    pub reports: i64,
    pub reasons: Vec<String>,
}

/// A channel as a community lists it.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Listed {
    pub id: Uuid,
    pub handle: String,
    pub title: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Created {
    Ok(Uuid),
    HandleTaken,
    Limited,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Published {
    Ok(Uuid),
    NotAllowed,
    Limited,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reported {
    Ok,
    NotFound,
    Limited,
}

fn db_code(e: &sqlx::Error) -> Option<String> {
    match e {
        sqlx::Error::Database(d) => d.code().map(|c| c.into_owned()),
        _ => None,
    }
}

impl ChannelStore {
    pub fn connect_lazy(url: &str, role: Option<String>) -> Result<Self, StoreError> {
        Ok(Self {
            pool: connect_pool(url, role)?,
        })
    }

    pub async fn create(
        &self,
        owner: Uuid,
        handle: &str,
        title: &str,
        about: &str,
    ) -> Result<Created, StoreError> {
        let r = sqlx::query("select channels.create_channel($1, $2, $3, $4)")
            .bind(owner)
            .bind(handle)
            .bind(title)
            .bind(about)
            .fetch_one(&self.pool)
            .await;
        match r {
            Ok(row) => Ok(Created::Ok(row.try_get(0)?)),
            Err(e) => match db_code(&e).as_deref() {
                Some("23505") => Ok(Created::HandleTaken),
                Some("VL429") => Ok(Created::Limited),
                _ => Err(e.into()),
            },
        }
    }

    pub async fn by_handle(&self, handle: &str) -> Result<Option<Channel>, StoreError> {
        let row = sqlx::query(
            "select id, handle, title, about, \
                    (extract(epoch from created_at) * 1000000)::bigint \
             from channels.channel_by_handle($1)",
        )
        .bind(handle)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| {
            Ok(Channel {
                id: r.try_get(0)?,
                handle: r.try_get(1)?,
                title: r.try_get(2)?,
                about: r.try_get(3)?,
                created_at_us: r.try_get(4)?,
            })
        })
        .transpose()
    }

    pub async fn posts(
        &self,
        channel: Uuid,
        before_us: Option<i64>,
        limit: i32,
    ) -> Result<Vec<Post>, StoreError> {
        let rows = sqlx::query(
            "select id, body, (extract(epoch from created_at) * 1000000)::bigint \
             from channels.read_posts($1, \
                  case when $2::bigint is null then null \
                       else to_timestamp($2::bigint / 1000000.0) end, $3)",
        )
        .bind(channel)
        .bind(before_us)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(Post {
                    id: r.try_get(0)?,
                    body: r.try_get(1)?,
                    created_at_us: r.try_get(2)?,
                })
            })
            .collect()
    }

    pub async fn publish(
        &self,
        admin: Uuid,
        channel: Uuid,
        body: &str,
    ) -> Result<Published, StoreError> {
        let r = sqlx::query("select channels.publish($1, $2, $3)")
            .bind(admin)
            .bind(channel)
            .bind(body)
            .fetch_one(&self.pool)
            .await;
        match r {
            Ok(row) => Ok(match row.try_get::<Option<Uuid>, _>(0)? {
                Some(id) => Published::Ok(id),
                None => Published::NotAllowed,
            }),
            Err(e) if db_code(&e).as_deref() == Some("VL429") => Ok(Published::Limited),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn delete_post(&self, admin: Uuid, post: Uuid) -> Result<bool, StoreError> {
        let row = sqlx::query("select channels.delete_post($1, $2)")
            .bind(admin)
            .bind(post)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get(0)?)
    }

    pub async fn set_admin(
        &self,
        owner: Uuid,
        channel: Uuid,
        target: Uuid,
        make_admin: bool,
    ) -> Result<bool, StoreError> {
        let row = sqlx::query("select channels.set_admin($1, $2, $3, $4)")
            .bind(owner)
            .bind(channel)
            .bind(target)
            .bind(make_admin)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get(0)?)
    }

    pub async fn report(
        &self,
        reporter: Uuid,
        post: Uuid,
        reason: &str,
    ) -> Result<Reported, StoreError> {
        let r = sqlx::query("select channels.report($1, $2, $3)")
            .bind(reporter)
            .bind(post)
            .bind(reason)
            .fetch_one(&self.pool)
            .await;
        match r {
            // A repeat report by the same account is accepted silently.
            Ok(row) => Ok(if row.try_get::<bool, _>(0)? || self.visible(post).await? {
                Reported::Ok
            } else {
                Reported::NotFound
            }),
            Err(e) if db_code(&e).as_deref() == Some("VL429") => Ok(Reported::Limited),
            Err(e) => Err(e.into()),
        }
    }

    async fn visible(&self, post: Uuid) -> Result<bool, StoreError> {
        let row = sqlx::query(
            "select exists (select 1 from channels.posts p \
               join channels.channels c on c.id = p.channel_id \
               where p.id = $1 and p.removed_at is null and c.suspended_at is null)",
        )
        .bind(post)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.try_get(0)?)
    }

    pub async fn is_moderator(&self, account: Uuid) -> Result<bool, StoreError> {
        let row = sqlx::query("select channels.is_moderator($1)")
            .bind(account)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get(0)?)
    }

    /// Open reports. Caller must have checked `is_moderator`.
    pub async fn queue(&self, moderator: Uuid, limit: i32) -> Result<Vec<QueueItem>, StoreError> {
        let rows = sqlx::query(
            "select post_id, channel_id, handle, body, reports, reasons \
             from channels.mod_queue($1, $2)",
        )
        .bind(moderator)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(QueueItem {
                    post_id: r.try_get(0)?,
                    channel_id: r.try_get(1)?,
                    handle: r.try_get(2)?,
                    body: r.try_get(3)?,
                    reports: r.try_get(4)?,
                    reasons: r.try_get(5)?,
                })
            })
            .collect()
    }

    /// `remove`, `dismiss` or `suspend`. Caller must have checked
    /// `is_moderator`. False if the post does not exist.
    pub async fn moderate(
        &self,
        moderator: Uuid,
        post: Uuid,
        action: &str,
        reason: Option<&str>,
    ) -> Result<bool, StoreError> {
        let row = sqlx::query("select channels.moderate($1, $2, $3, $4)")
            .bind(moderator)
            .bind(post)
            .bind(action)
            .bind(reason)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get(0)?)
    }

    // Communities (migration 0017) ----------------------------------------

    pub async fn create_community(
        &self,
        owner: Uuid,
        handle: &str,
        title: &str,
        about: &str,
    ) -> Result<Created, StoreError> {
        let r = sqlx::query("select channels.create_community($1, $2, $3, $4)")
            .bind(owner)
            .bind(handle)
            .bind(title)
            .bind(about)
            .fetch_one(&self.pool)
            .await;
        match r {
            Ok(row) => Ok(Created::Ok(row.try_get(0)?)),
            Err(e) => match db_code(&e).as_deref() {
                Some("23505") => Ok(Created::HandleTaken),
                Some("VL429") => Ok(Created::Limited),
                _ => Err(e.into()),
            },
        }
    }

    pub async fn community_by_handle(&self, handle: &str) -> Result<Option<Channel>, StoreError> {
        let row = sqlx::query(
            "select id, handle, title, about, \
                    (extract(epoch from created_at) * 1000000)::bigint \
             from channels.community_by_handle($1)",
        )
        .bind(handle)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| {
            Ok(Channel {
                id: r.try_get(0)?,
                handle: r.try_get(1)?,
                title: r.try_get(2)?,
                about: r.try_get(3)?,
                created_at_us: r.try_get(4)?,
            })
        })
        .transpose()
    }

    pub async fn community_channels(&self, community: Uuid) -> Result<Vec<Listed>, StoreError> {
        let rows = sqlx::query("select id, handle, title from channels.community_list($1)")
            .bind(community)
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|r| {
                Ok(Listed {
                    id: r.try_get(0)?,
                    handle: r.try_get(1)?,
                    title: r.try_get(2)?,
                })
            })
            .collect()
    }

    /// Add (`list` true) or take out a channel. False if not allowed.
    pub async fn community_channel(
        &self,
        account: Uuid,
        community: Uuid,
        channel: Uuid,
        list: bool,
    ) -> Result<bool, StoreError> {
        let q = if list {
            "select channels.community_add_channel($1, $2, $3)"
        } else {
            "select channels.community_remove_channel($1, $2, $3)"
        };
        let row = sqlx::query(q)
            .bind(account)
            .bind(community)
            .bind(channel)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get(0)?)
    }

    /// Caller must have checked `is_moderator`. False if already suspended.
    pub async fn suspend_community(
        &self,
        moderator: Uuid,
        community: Uuid,
        reason: &str,
    ) -> Result<bool, StoreError> {
        let row = sqlx::query("select channels.suspend_community($1, $2, $3)")
            .bind(moderator)
            .bind(community)
            .bind(reason)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get(0)?)
    }
}
