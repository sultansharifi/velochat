use std::net::SocketAddr;

use tracing_subscriber::EnvFilter;
use velochat_server::app::{router, AppState};
use velochat_server::config::Config;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_current_span(true)
        .init();

    let config = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "invalid configuration");
            std::process::exit(2);
        }
    };
    let bind = config.bind;
    let state = match AppState::new(config) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "invalid database configuration");
            std::process::exit(2);
        }
    };
    if state.sessions.is_none() {
        tracing::warn!("VELOCHAT_DATABASE_URL not set: session endpoints will answer 503");
    }
    if state.config.db_role.is_some() && state.config.keys_db_role.is_none() {
        tracing::warn!(
            "VELOCHAT_KEYS_DB_ROLE not set: prekey pool runs with the login role's privileges"
        );
    }
    if state.config.db_role.is_some() && state.config.delivery_db_role.is_none() {
        tracing::warn!(
            "VELOCHAT_DELIVERY_DB_ROLE not set: delivery pool runs with the login role's privileges"
        );
    }
    if state.config.db_role.is_some() && state.config.channels_db_role.is_none() {
        tracing::warn!(
            "VELOCHAT_CHANNELS_DB_ROLE not set: channels pool runs with the login role's privileges"
        );
    }
    if state.sender_certs.is_none() {
        tracing::warn!(
            "VELOCHAT_SERVER_CERTIFICATE/VELOCHAT_SENDER_CERT_KEY not set: sender certificates answer 503"
        );
    }
    if state.webauthn.is_none() {
        tracing::warn!(
            "VELOCHAT_RP_ID/VELOCHAT_RP_ORIGIN not set: passkey endpoints will answer 503"
        );
    }
    let mut state = state;
    match build_pusher(&state.config) {
        Ok(Some(p)) => {
            tracing::info!(pusher = ?p, "push wake-ups enabled");
            state.pusher = Some(std::sync::Arc::new(p));
        }
        Ok(None) => {
            tracing::warn!("no FCM/APNs credentials: devices are not woken (apps must poll)")
        }
        Err(e) => {
            tracing::error!(error = %e, "invalid push configuration");
            std::process::exit(2);
        }
    }
    match &state.attachments {
        None => {
            tracing::warn!("VELOCHAT_ATTACHMENT_DIR not set: attachment endpoints will answer 503")
        }
        Some(store) => {
            let store = store.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
                loop {
                    tick.tick().await;
                    match store.sweep(std::time::SystemTime::now()).await {
                        Ok(n) => tracing::info!(removed = n, "attachment sweep"),
                        Err(e) => tracing::error!(error = %e, "attachment sweep failed"),
                    }
                }
            });
        }
    }
    match &state.backups {
        None => tracing::warn!("VELOCHAT_BACKUP_DIR not set: backup endpoints will answer 503"),
        Some(store) => {
            let store = store.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
                loop {
                    tick.tick().await;
                    match store.sweep(std::time::SystemTime::now()).await {
                        Ok(n) => tracing::info!(removed = n, "backup sweep"),
                        Err(e) => tracing::error!(error = %e, "backup sweep failed"),
                    }
                }
            });
        }
    }
    let app = router(state);

    let listener = match tokio::net::TcpListener::bind(bind).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, %bind, "cannot bind");
            std::process::exit(1);
        }
    };
    tracing::info!(%bind, "listening");

    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("shutting down");
    });
    if let Err(e) = server.await {
        tracing::error!(error = %e, "server error");
        std::process::exit(1);
    }
}

fn build_pusher(
    cfg: &Config,
) -> Result<Option<velochat_server::push::Pusher>, velochat_server::push::PushConfigError> {
    use velochat_server::push::{self, ApnsConfig, FcmConfig, PushConfigError, Pusher};
    let fcm = match &cfg.fcm_service_account_file {
        None => None,
        Some(path) => {
            let json = std::fs::read_to_string(path)
                .map_err(|_| PushConfigError::Read("VELOCHAT_FCM_SERVICE_ACCOUNT_FILE"))?;
            Some(FcmConfig::from_service_account(&json, push::FCM_BASE)?)
        }
    };
    let apns = match &cfg.apns {
        None => None,
        Some(a) => {
            let pem = std::fs::read_to_string(&a.key_file)
                .map_err(|_| PushConfigError::Read("VELOCHAT_APNS_KEY_FILE"))?;
            let base = if a.sandbox {
                push::APNS_SANDBOX
            } else {
                push::APNS_PRODUCTION
            };
            Some(ApnsConfig::new(
                &pem, &a.key_id, &a.team_id, &a.topic, base,
            )?)
        }
    };
    if fcm.is_none() && apns.is_none() {
        return Ok(None);
    }
    Pusher::new(fcm, apns).map(Some)
}
