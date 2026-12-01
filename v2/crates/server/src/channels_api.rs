//! Public channels with moderation (Phase 4). **Not end-to-end encrypted.**
//!
//! Every route needs a session (bearer). Every channel and post object
//! carries `"e2ee": false` so the apps can label channels as public and
//! readable by the server; private chats and groups never use these routes.
//!
//! * `POST   /v1/channels`                         create `{handle, title, about?}`
//! * `GET    /v1/channels/{handle}`                channel info
//! * `GET    /v1/channels/{handle}/posts`          `?before=<created_at_us>&limit=<1..100>`
//! * `POST   /v1/channels/{handle}/posts`          admins publish `{body}`
//! * `PUT    /v1/channels/{handle}/admins/{acct}`  owner adds an admin
//! * `DELETE /v1/channels/{handle}/admins/{acct}`  owner removes an admin
//! * `DELETE /v1/channel-posts/{id}`               admins delete a post
//! * `POST   /v1/channel-posts/{id}/report`        `{reason}` (once per post)
//! * `GET    /v1/moderation/queue`                 instance moderators only
//! * `POST   /v1/moderation/posts/{id}`            `{action: remove|dismiss|suspend, reason?}`
//!
//! Communities (groups of channels, also public):
//!
//! * `POST   /v1/communities`                            create `{handle, title, about?}`
//! * `GET    /v1/communities/{handle}`                   info and its channels
//! * `PUT    /v1/communities/{handle}/channels/{channel}` owner lists a channel it also owns
//! * `DELETE /v1/communities/{handle}/channels/{channel}` community or channel owner takes it out
//! * `POST   /v1/moderation/communities/{handle}`        `{reason}`: moderators suspend
//!
//! The server keeps no record of who reads or follows a channel and no
//! author per post. Reports carry a reason category only, never text.
//! Moderators are added by the operator in the database, never via the API.
//! Everything a non-member must not learn answers 404.

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::app::AppState;
use crate::channels::{ChannelStore, Created, Published, Reported, REASONS};
use crate::error::ApiError;
use crate::session_api::principal;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/channels", post(create))
        .route("/v1/channels/{handle}", get(info))
        .route("/v1/channels/{handle}/posts", get(read).post(publish))
        .route(
            "/v1/channels/{handle}/admins/{account}",
            put(add_admin).delete(remove_admin),
        )
        .route("/v1/channel-posts/{id}", axum::routing::delete(delete_post))
        .route("/v1/channel-posts/{id}/report", post(report))
        .route("/v1/moderation/queue", get(queue))
        .route("/v1/moderation/posts/{id}", post(moderate))
        .route("/v1/communities", post(create_community))
        .route("/v1/communities/{handle}", get(community_info))
        .route(
            "/v1/communities/{handle}/channels/{channel}",
            put(list_channel).delete(unlist_channel),
        )
        .route(
            "/v1/moderation/communities/{handle}",
            post(suspend_community),
        )
}

fn store(state: &AppState) -> Result<&ChannelStore, ApiError> {
    state.channels.as_ref().ok_or(ApiError::Unavailable)
}

fn internal(e: impl std::fmt::Display) -> ApiError {
    tracing::error!(error = %e, "channel store failed");
    ApiError::Internal
}

/// The handle rule from the database: `[a-z][a-z0-9_]{4,31}`.
pub fn valid_handle(h: &str) -> bool {
    let b = h.as_bytes();
    (5..=32).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn text_ok(s: &str, min: usize, max: usize) -> bool {
    let n = s.chars().count();
    (min..=max).contains(&n) && !s.chars().any(|c| c.is_control() && c != '\n')
}

async fn channel_id(store: &ChannelStore, handle: &str) -> Result<Uuid, ApiError> {
    if !valid_handle(handle) {
        return Err(ApiError::NotFound);
    }
    store
        .by_handle(handle)
        .await
        .map_err(internal)?
        .map(|c| c.id)
        .ok_or(ApiError::NotFound)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRequest {
    handle: String,
    title: String,
    #[serde(default)]
    about: String,
}

async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<CreateRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    if !valid_handle(&req.handle) || !text_ok(&req.title, 1, 128) || !text_ok(&req.about, 0, 1024) {
        return Err(ApiError::BadRequest);
    }
    match store
        .create(p.account_id, &req.handle, &req.title, &req.about)
        .await
        .map_err(internal)?
    {
        Created::Ok(id) => Ok((
            StatusCode::CREATED,
            Json(json!({"id": id, "handle": req.handle, "e2ee": false})),
        )),
        Created::HandleTaken => Err(ApiError::HandleTaken),
        Created::Limited => Err(ApiError::RateLimited),
    }
}

async fn info(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(handle): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let store = store(&state)?;
    principal(&state, &headers).await?;
    if !valid_handle(&handle) {
        return Err(ApiError::NotFound);
    }
    let c = store
        .by_handle(&handle)
        .await
        .map_err(internal)?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(json!({
        "id": c.id, "handle": c.handle, "title": c.title, "about": c.about,
        "created_at_us": c.created_at_us, "e2ee": false,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    before: Option<i64>,
    limit: Option<i32>,
}

async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(handle): Path<String>,
    page: Result<Query<Page>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<Value>, ApiError> {
    let store = store(&state)?;
    principal(&state, &headers).await?;
    let Query(page) = page.map_err(|_| ApiError::BadRequest)?;
    let limit = page.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) || page.before.is_some_and(|b| b <= 0) {
        return Err(ApiError::BadRequest);
    }
    let cid = channel_id(store, &handle).await?;
    let posts = store
        .posts(cid, page.before, limit)
        .await
        .map_err(internal)?;
    let posts: Vec<Value> = posts
        .into_iter()
        .map(|p| json!({"id": p.id, "body": p.body, "created_at_us": p.created_at_us, "e2ee": false}))
        .collect();
    Ok(Json(json!({"posts": posts, "e2ee": false})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishRequest {
    body: String,
}

async fn publish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(handle): Path<String>,
    body: Result<Json<PublishRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    if !text_ok(&req.body, 1, 4096) {
        return Err(ApiError::BadRequest);
    }
    let cid = channel_id(store, &handle).await?;
    match store
        .publish(p.account_id, cid, &req.body)
        .await
        .map_err(internal)?
    {
        Published::Ok(id) => Ok((StatusCode::CREATED, Json(json!({"id": id, "e2ee": false})))),
        Published::NotAllowed => Err(ApiError::Forbidden),
        Published::Limited => Err(ApiError::RateLimited),
    }
}

async fn set_admin(
    state: AppState,
    headers: HeaderMap,
    handle: String,
    account: Uuid,
    make_admin: bool,
) -> Result<StatusCode, ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    let cid = channel_id(store, &handle).await?;
    if store
        .set_admin(p.account_id, cid, account, make_admin)
        .await
        .map_err(internal)?
    {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::Forbidden)
    }
}

async fn add_admin(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((handle, account)): Path<(String, Uuid)>,
) -> Result<StatusCode, ApiError> {
    set_admin(state, headers, handle, account, true).await
}

async fn remove_admin(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((handle, account)): Path<(String, Uuid)>,
) -> Result<StatusCode, ApiError> {
    set_admin(state, headers, handle, account, false).await
}

async fn delete_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    if store
        .delete_post(p.account_id, id)
        .await
        .map_err(internal)?
    {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportRequest {
    reason: String,
}

async fn report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: Result<Json<ReportRequest>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    if !REASONS.contains(&req.reason.as_str()) {
        return Err(ApiError::BadRequest);
    }
    match store
        .report(p.account_id, id, &req.reason)
        .await
        .map_err(internal)?
    {
        Reported::Ok => Ok(StatusCode::NO_CONTENT),
        Reported::NotFound => Err(ApiError::NotFound),
        Reported::Limited => Err(ApiError::RateLimited),
    }
}

/// Moderator routes answer 404 to everyone else, so they cannot be probed.
async fn moderator(state: &AppState, headers: &HeaderMap) -> Result<Uuid, ApiError> {
    let store = store(state)?;
    let p = principal(state, headers).await?;
    if store.is_moderator(p.account_id).await.map_err(internal)? {
        Ok(p.account_id)
    } else {
        Err(ApiError::NotFound)
    }
}

async fn queue(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, ApiError> {
    let m = moderator(&state, &headers).await?;
    let items = store(&state)?.queue(m, 50).await.map_err(internal)?;
    Ok(Json(json!({ "items": items })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModerateRequest {
    action: String,
    reason: Option<String>,
}

async fn moderate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: Result<Json<ModerateRequest>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let m = moderator(&state, &headers).await?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    let reason_ok = req.reason.as_deref().is_some_and(|r| REASONS.contains(&r));
    let ok = match req.action.as_str() {
        "dismiss" => req.reason.is_none() || reason_ok,
        "remove" | "suspend" => reason_ok,
        _ => false,
    };
    if !ok {
        return Err(ApiError::BadRequest);
    }
    if store(&state)?
        .moderate(m, id, &req.action, req.reason.as_deref())
        .await
        .map_err(internal)?
    {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound)
    }
}

async fn create_community(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<CreateRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    if !valid_handle(&req.handle) || !text_ok(&req.title, 1, 128) || !text_ok(&req.about, 0, 1024) {
        return Err(ApiError::BadRequest);
    }
    match store
        .create_community(p.account_id, &req.handle, &req.title, &req.about)
        .await
        .map_err(internal)?
    {
        Created::Ok(id) => Ok((
            StatusCode::CREATED,
            Json(json!({"id": id, "handle": req.handle, "e2ee": false})),
        )),
        Created::HandleTaken => Err(ApiError::HandleTaken),
        Created::Limited => Err(ApiError::RateLimited),
    }
}

async fn community_id(store: &ChannelStore, handle: &str) -> Result<Uuid, ApiError> {
    if !valid_handle(handle) {
        return Err(ApiError::NotFound);
    }
    store
        .community_by_handle(handle)
        .await
        .map_err(internal)?
        .map(|c| c.id)
        .ok_or(ApiError::NotFound)
}

async fn community_info(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(handle): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let store = store(&state)?;
    principal(&state, &headers).await?;
    if !valid_handle(&handle) {
        return Err(ApiError::NotFound);
    }
    let c = store
        .community_by_handle(&handle)
        .await
        .map_err(internal)?
        .ok_or(ApiError::NotFound)?;
    let channels: Vec<Value> = store
        .community_channels(c.id)
        .await
        .map_err(internal)?
        .into_iter()
        .map(|l| json!({"id": l.id, "handle": l.handle, "title": l.title, "e2ee": false}))
        .collect();
    Ok(Json(json!({
        "id": c.id, "handle": c.handle, "title": c.title, "about": c.about,
        "created_at_us": c.created_at_us, "channels": channels, "e2ee": false,
    })))
}

async fn community_channel(
    state: AppState,
    headers: HeaderMap,
    handle: String,
    channel: String,
    list: bool,
) -> Result<StatusCode, ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    let comm = community_id(store, &handle).await?;
    let chan = channel_id(store, &channel).await?;
    if store
        .community_channel(p.account_id, comm, chan, list)
        .await
        .map_err(internal)?
    {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::Forbidden)
    }
}

async fn list_channel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((handle, channel)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    community_channel(state, headers, handle, channel, true).await
}

async fn unlist_channel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((handle, channel)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    community_channel(state, headers, handle, channel, false).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuspendRequest {
    reason: String,
}

async fn suspend_community(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(handle): Path<String>,
    body: Result<Json<SuspendRequest>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let m = moderator(&state, &headers).await?;
    let Json(req) = body.map_err(|_| ApiError::BadRequest)?;
    if !REASONS.contains(&req.reason.as_str()) {
        return Err(ApiError::BadRequest);
    }
    let store = store(&state)?;
    let comm = community_id(store, &handle).await?;
    if store
        .suspend_community(m, comm, &req.reason)
        .await
        .map_err(internal)?
    {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_follow_the_database_rule() {
        for ok in ["olga_news", "a1234", "abcdefghijklmnopqrstuvwxyz_01234"] {
            assert!(valid_handle(ok), "{ok}");
        }
        for bad in [
            "abcd",
            "1abcd",
            "_abcd",
            "Olga_news",
            "olga-news",
            "olga news",
            "ölga_news",
            "abcdefghijklmnopqrstuvwxyz_012345",
            "../etc",
        ] {
            assert!(!valid_handle(bad), "{bad}");
        }
    }

    #[test]
    fn text_limits_count_characters_and_refuse_control_codes() {
        assert!(text_ok("سلام", 1, 4));
        assert!(!text_ok("سلام!", 1, 4));
        assert!(text_ok("line one\nline two", 1, 100));
        assert!(!text_ok("bell\u{7}", 1, 100));
        assert!(!text_ok("", 1, 100));
        assert!(text_ok("", 0, 100));
    }
}
