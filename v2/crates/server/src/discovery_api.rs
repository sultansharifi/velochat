//! Username discovery (Phase 3, SR-V04).
//!
//! * `GET /v1/username/{name}` (bearer) → `{account_id}`, 404 or 429
//!
//! Exact match only. The answer is the account id and nothing else: the
//! profile is readable only with its profile key, shared end to end, and
//! the app then fetches prekeys to start a session. Every lookup counts
//! against the caller's quota (30 per hour, 100 per day; migration 0014),
//! found or not, so probing for names costs as much as finding them.
//! Malformed names answer 404 without touching the database or the quota.

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use uuid::Uuid;

use crate::app::AppState;
use crate::error::ApiError;
use crate::passkey_api::valid_username;
use crate::passkeys::Lookup;
use crate::session_api::{principal, store};

pub fn routes() -> Router<AppState> {
    Router::new().route("/v1/username/{name}", get(lookup))
}

#[derive(Serialize)]
struct Found {
    account_id: Uuid,
}

/// Usernames are stored lower-case; accept what a user types in any case.
fn normalize(name: &str) -> Option<String> {
    let n = name.to_ascii_lowercase();
    valid_username(&n).then_some(n)
}

async fn lookup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<Found>, ApiError> {
    let store = store(&state)?;
    let p = principal(&state, &headers).await?;
    let Some(name) = normalize(&name) else {
        return Err(ApiError::NotFound);
    };
    match store.lookup_username(p.account_id, &name).await {
        Ok(Lookup::Found(account_id)) => Ok(Json(Found { account_id })),
        Ok(Lookup::NotFound) => Err(ApiError::NotFound),
        Ok(Lookup::Limited) => Err(ApiError::RateLimited),
        Err(e) => {
            tracing::error!(error = %e, "username lookup failed");
            Err(ApiError::Internal)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::normalize;

    #[test]
    fn names_are_lowercased_and_checked() {
        assert_eq!(normalize("Carla_Found").as_deref(), Some("carla_found"));
        assert_eq!(normalize("carla").as_deref(), Some("carla"));
        for bad in [
            "", "abc", "carla%", "carla_*", "1carla", "ca rla", "càrla", "../x",
        ] {
            assert_eq!(normalize(bad), None, "{bad}");
        }
    }
}
