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
