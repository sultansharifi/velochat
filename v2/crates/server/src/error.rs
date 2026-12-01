//! Uniform JSON errors. Internal details never reach the client.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

#[derive(Serialize)]
struct Body {
    error: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiError {
    NotFound,
    PayloadTooLarge,
    Timeout,
    RateLimited,
    Internal,
    BadRequest,
    Unauthorized,
    Conflict,
    DuplicateKeyId,
    QueueFull,
    GroupExists,
    Unavailable,
    Forbidden,
    HandleTaken,
}

impl ApiError {
    pub fn status(self) -> StatusCode {
        match self {
            ApiError::NotFound => StatusCode::NOT_FOUND,
            ApiError::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            ApiError::Timeout => StatusCode::REQUEST_TIMEOUT,
            ApiError::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            ApiError::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            ApiError::BadRequest => StatusCode::BAD_REQUEST,
            ApiError::Unauthorized => StatusCode::UNAUTHORIZED,
            ApiError::Conflict => StatusCode::CONFLICT,
            ApiError::DuplicateKeyId => StatusCode::CONFLICT,
            ApiError::QueueFull => StatusCode::TOO_MANY_REQUESTS,
            ApiError::GroupExists => StatusCode::CONFLICT,
            ApiError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            ApiError::Forbidden => StatusCode::FORBIDDEN,
            ApiError::HandleTaken => StatusCode::CONFLICT,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            ApiError::NotFound => "not_found",
            ApiError::PayloadTooLarge => "payload_too_large",
            ApiError::Timeout => "timeout",
            ApiError::RateLimited => "rate_limited",
            ApiError::Internal => "internal_error",
            ApiError::BadRequest => "bad_request",
            ApiError::Unauthorized => "invalid_token",
            ApiError::Conflict => "username_taken",
            ApiError::DuplicateKeyId => "duplicate_key_id",
            ApiError::QueueFull => "recipient_queue_full",
            ApiError::GroupExists => "group_exists",
            ApiError::Unavailable => "unavailable",
            ApiError::Forbidden => "forbidden",
            ApiError::HandleTaken => "handle_taken",
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut res = (self.status(), Json(Body { error: self.code() })).into_response();
        if self == ApiError::Unauthorized {
            res.headers_mut().insert(
                axum::http::header::WWW_AUTHENTICATE,
                axum::http::HeaderValue::from_static("Bearer"),
            );
        }
        res
    }
}
