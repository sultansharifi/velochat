//! Router and hardened middleware stack.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, MatchedPath, Request, State};
use axum::http::{header, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::client_ip::client_ip;
use crate::config::Config;
use crate::delivery::DeliveryStore;
use crate::error::ApiError;
use crate::keys::KeyStore;
use crate::rate_limit::RateLimiter;
use crate::sender_cert::SenderCertIssuer;
use crate::sessions::{SessionStore, StoreError};
use webauthn_rs::{Webauthn, WebauthnBuilder};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub limiter: Arc<RateLimiter>,
    /// `None` when no database is configured: session routes answer 503.
    pub sessions: Option<SessionStore>,
    /// Prekey directory pool (`keys_svc`). `None` without a database.
    pub keys: Option<KeyStore>,
    /// Message delivery pool (`delivery_svc`). `None` without a database.
    pub delivery: Option<DeliveryStore>,
    /// Public channels pool (`channels_svc`). `None` without a database.
    pub channels: Option<crate::channels::ChannelStore>,
    /// `None` without sealed-sender keys: the certificate route answers 503.
    pub sender_certs: Option<Arc<SenderCertIssuer>>,
    /// `None` when no relying party is configured: passkey routes answer 503.
    pub webauthn: Option<Arc<Webauthn>>,
    /// `None` without `VELOCHAT_ATTACHMENT_DIR`: attachment routes answer 503.
    pub attachments: Option<Arc<crate::attachments::AttachmentStore>>,
    /// `None` without `VELOCHAT_BACKUP_DIR`: backup routes answer 503.
    pub backups: Option<Arc<crate::backups::BackupStore>>,
    /// `None` without FCM/APNs credentials: no wake-ups are sent.
    pub pusher: Option<Arc<crate::push::Pusher>>,
}

impl AppState {
    /// Build state from config. Connects to the database lazily if configured.
    pub fn new(config: Config) -> Result<Self, StoreError> {
        let sessions = match &config.database_url {
            Some(url) => Some(SessionStore::connect_lazy(
                url.expose(),
                config.db_role.clone(),
            )?),
            None => None,
        };
        let keys = match &config.database_url {
            Some(url) => Some(KeyStore::connect_lazy(
                url.expose(),
                config.keys_db_role.clone(),
            )?),
            None => None,
        };
        let delivery = match &config.database_url {
            Some(url) => Some(DeliveryStore::connect_lazy(
                url.expose(),
                config.delivery_db_role.clone(),
            )?),
            None => None,
        };
        let channels = match &config.database_url {
            Some(url) => Some(crate::channels::ChannelStore::connect_lazy(
                url.expose(),
                config.channels_db_role.clone(),
            )?),
            None => None,
        };
        let mut state = Self::with_sessions(config, sessions);
        state.keys = keys;
        state.delivery = delivery;
        state.channels = channels;
        Ok(state)
    }

    pub fn with_sessions(config: Config, sessions: Option<SessionStore>) -> Self {
        let limiter = RateLimiter::per_minute(config.rate_limit_per_minute);
        // Config validation already built this once, so failure is not
        // expected; if it happens the passkey routes stay disabled (503).
        let webauthn = config.webauthn.as_ref().and_then(|w| {
            WebauthnBuilder::new(&w.rp_id, &w.rp_origin)
                .and_then(|b| b.rp_name("Velochat").build())
                .map(Arc::new)
                .map_err(|_| tracing::error!("cannot build WebAuthn relying party"))
                .ok()
        });
        let attachments = config.attachment_dir.as_ref().map(|dir| {
            Arc::new(crate::attachments::AttachmentStore::new(
                dir.clone(),
                config.attachment_ttl,
            ))
        });
        let backups = config.backup_dir.as_ref().map(|dir| {
            Arc::new(crate::backups::BackupStore::new(
                dir.clone(),
                config.backup_ttl,
            ))
        });
        let sender_certs = config
            .sender_cert
            .as_ref()
            .and_then(SenderCertIssuer::from_config)
            .map(Arc::new);
        Self {
            config: Arc::new(config),
            limiter: Arc::new(limiter),
            sessions,
            keys: None,
            delivery: None,
            channels: None,
            sender_certs,
            webauthn,
            attachments,
            backups,
            pusher: None,
        }
    }
}

#[derive(Serialize)]
struct Health {
    status: &'static str,
}

async fn healthz() -> Json<Health> {
    Json(Health { status: "ok" })
}

async fn not_found() -> ApiError {
    ApiError::NotFound
}

/// Put the matched route template (never the raw path) on the request span.
async fn record_route(req: Request, next: Next) -> Response {
    if let Some(p) = req.extensions().get::<MatchedPath>() {
        tracing::Span::current().record("route", p.as_str());
    }
    next.run(req).await
}

async fn rate_limit(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let Some(peer) = peer else {
        // Without a peer address we cannot attribute the request: fail closed.
        return ApiError::Internal.into_response();
    };
    let ip = client_ip(peer, req.headers(), &state.config.trusted_proxies);
    if !state.limiter.check(ip) {
        return ApiError::RateLimited.into_response();
    }
    next.run(req).await
}

/// Map bare status codes produced by tower layers to the JSON error shape.
async fn normalize_errors(req: Request, next: Next) -> Response {
    let res = next.run(req).await;
    let mapped = match res.status() {
        StatusCode::PAYLOAD_TOO_LARGE => Some(ApiError::PayloadTooLarge),
        StatusCode::REQUEST_TIMEOUT => Some(ApiError::Timeout),
        StatusCode::INTERNAL_SERVER_ERROR
            if res
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|v| v != "application/json")
                .unwrap_or(true) =>
        {
            Some(ApiError::Internal)
        }
        _ => None,
    };
    match mapped {
        Some(e) => {
            let mut new = e.into_response();
            if let Some(id) = res.headers().get("x-request-id") {
                new.headers_mut().insert("x-request-id", id.clone());
            }
            new
        }
        None => res,
    }
}

fn security_headers() -> Vec<(HeaderName, HeaderValue)> {
    vec![
        (
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=63072000; includeSubDomains"),
        ),
        (
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ),
        (
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ),
        (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
        (
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
        ),
        (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            HeaderValue::from_static("same-origin"),
        ),
    ]
}

/// CORS for the configured web app origins only. Auth is a bearer header,
/// never cookies, so credentials mode stays off. Unlisted origins get no
/// CORS headers and the browser blocks the response.
fn cors(origins: &[url::Url]) -> CorsLayer {
    let list: Vec<HeaderValue> = origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o.origin().ascii_serialization().as_str()).ok())
        .collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(list))
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            HeaderName::from_static(crate::delivery_api::ACCESS_KEY_HEADER),
            HeaderName::from_static(crate::delivery_api::GROUP_TOKEN_HEADER),
        ])
        .expose_headers([HeaderName::from_static("x-request-id")])
        .max_age(std::time::Duration::from_secs(600))
}

pub fn router(state: AppState) -> Router {
    let x_request_id = HeaderName::from_static("x-request-id");
    let cfg = state.config.clone();

    let mut app = Router::new()
        .route("/healthz", get(healthz))
        .merge(crate::session_api::routes())
        .merge(crate::passkey_api::routes())
        .merge(crate::keys_api::routes())
        .merge(crate::delivery_api::routes())
        .merge(crate::mls_api::routes())
        .merge(crate::profile_api::routes())
        .merge(crate::push_api::routes())
        .merge(crate::discovery_api::routes())
        .merge(crate::account_api::routes())
        .merge(crate::calls::routes())
        .merge(crate::call_rooms::routes())
        .merge(crate::channels_api::routes())
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(cfg.max_body_bytes))
        .layer(tower_http::limit::RequestBodyLimitLayer::new(
            cfg.max_body_bytes,
        ))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            cfg.request_timeout,
        ))
        // Attachments are the only large bodies: their own limit and timeout.
        .merge(
            crate::attachments::routes()
                .layer(DefaultBodyLimit::max(crate::attachments::MAX_BLOB))
                .layer(tower_http::limit::RequestBodyLimitLayer::new(
                    crate::attachments::MAX_BLOB,
                ))
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    cfg.attachment_timeout,
                )),
        )
        // Encrypted backups: up to 64 MiB each, same timeout as attachments.
        .merge(
            crate::backups::routes()
                .layer(DefaultBodyLimit::max(crate::backups::MAX_BACKUP))
                .layer(tower_http::limit::RequestBodyLimitLayer::new(
                    crate::backups::MAX_BACKUP,
                ))
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    cfg.attachment_timeout,
                )),
        )
        // Runs after routing, so the matched route template is known.
        .route_layer(middleware::from_fn(record_route))
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit));

    for (name, value) in security_headers() {
        app = app.layer(SetResponseHeaderLayer::overriding(name, value));
    }
    app = app.layer(cors(&cfg.allowed_origins));

    app.layer(middleware::from_fn(normalize_errors))
        .layer(
            // Log method, route template, status and latency only. The raw
            // path is never logged: it can name accounts, groups, usernames
            // or channels (`/v1/username/{name}`, `/v1/groups/{group_id}/..`),
            // which is metadata the server should not keep. Bodies, headers
            // and query strings are never logged either.
            TraceLayer::new_for_http().make_span_with(|req: &Request<Body>| {
                let id = req
                    .headers()
                    .get("x-request-id")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("-")
                    .to_owned();
                tracing::info_span!("request", method = %req.method(), route = tracing::field::Empty, request_id = %id)
            }),
        )
        .layer(PropagateRequestIdLayer::new(x_request_id.clone()))
        .layer(SetRequestIdLayer::new(x_request_id, MakeRequestUuid))
        .layer(CatchPanicLayer::custom(|_| ApiError::Internal.into_response()))
        .with_state(state)
}
