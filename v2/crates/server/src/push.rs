//! Content-free push wake-ups through FCM (Android) and APNs (iOS).
//!
//! After a delivery the server wakes the recipient devices. The push carries
//! nothing about the message: no sender, no conversation, no text, no count,
//! only a constant marker. The app wakes, fetches its envelopes over the
//! normal authenticated API, decrypts them and shows its own notification.
//! On iOS the visible alert is a constant localisation key ("new message")
//! that the app's notification service extension replaces with the
//! decrypted content; if the extension cannot run, the user sees only the
//! constant text.
//!
//! Credentials are read from files at start-up (never from the database or
//! logs): the FCM service-account JSON and the APNs `.p8` signing key.
//! Without them the matching platform is simply not woken.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::Mutex;
use uuid::Uuid;

/// The only payload field: a constant, so a push says nothing.
pub const MARKER_KEY: &str = "v";
pub const MARKER_VALUE: &str = "1";
/// iOS alert text key, localised on the device ("New message").
pub const APNS_ALERT_LOC_KEY: &str = "NEW_MESSAGE";

const FCM_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";

#[derive(Debug, thiserror::Error)]
pub enum PushConfigError {
    #[error("cannot read {0}")]
    Read(&'static str),
    #[error("{0} is invalid")]
    Invalid(&'static str),
}

/// FCM credentials and endpoint.
pub struct FcmConfig {
    pub project_id: String,
    pub client_email: String,
    pub token_uri: String,
    key: EncodingKey,
    /// `https://fcm.googleapis.com` in production.
    pub send_base: String,
}

impl std::fmt::Debug for FcmConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FcmConfig")
            .field("project_id", &self.project_id)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct ServiceAccount {
    #[serde(rename = "type")]
    kind: String,
    project_id: String,
    client_email: String,
    private_key: String,
    token_uri: String,
}

impl FcmConfig {
    /// Parse a Google service-account JSON file's contents.
    pub fn from_service_account(json: &str, send_base: &str) -> Result<Self, PushConfigError> {
        let sa: ServiceAccount = serde_json::from_str(json)
            .map_err(|_| PushConfigError::Invalid("FCM service account"))?;
        if sa.kind != "service_account" || sa.project_id.is_empty() || sa.client_email.is_empty() {
            return Err(PushConfigError::Invalid("FCM service account"));
        }
        if !(sa.token_uri.starts_with("https://") || sa.token_uri.starts_with("http://127.0.0.1")) {
            return Err(PushConfigError::Invalid("FCM token_uri"));
        }
        let key = EncodingKey::from_rsa_pem(sa.private_key.as_bytes())
            .map_err(|_| PushConfigError::Invalid("FCM private key"))?;
        Ok(Self {
            project_id: sa.project_id,
            client_email: sa.client_email,
            token_uri: sa.token_uri,
            key,
            send_base: send_base.trim_end_matches('/').to_owned(),
        })
    }
}

/// APNs token-based (`.p8`) credentials and endpoint.
pub struct ApnsConfig {
    pub team_id: String,
    pub key_id: String,
    /// The app's bundle id.
    pub topic: String,
    key: EncodingKey,
    /// `https://api.push.apple.com` (or the sandbox) in production.
    pub base: String,
}

impl std::fmt::Debug for ApnsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApnsConfig")
            .field("topic", &self.topic)
            .finish_non_exhaustive()
    }
}

pub const APNS_PRODUCTION: &str = "https://api.push.apple.com";
pub const APNS_SANDBOX: &str = "https://api.sandbox.push.apple.com";
pub const FCM_BASE: &str = "https://fcm.googleapis.com";

fn ident(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

impl ApnsConfig {
    pub fn new(
        p8_pem: &str,
        key_id: &str,
        team_id: &str,
        topic: &str,
        base: &str,
    ) -> Result<Self, PushConfigError> {
        if !ident(key_id, 10) {
            return Err(PushConfigError::Invalid("VELOCHAT_APNS_KEY_ID"));
        }
        if !ident(team_id, 10) {
            return Err(PushConfigError::Invalid("VELOCHAT_APNS_TEAM_ID"));
        }
        if topic.is_empty()
            || !topic
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(PushConfigError::Invalid("VELOCHAT_APNS_TOPIC"));
        }
        let key = EncodingKey::from_ec_pem(p8_pem.as_bytes())
            .map_err(|_| PushConfigError::Invalid("APNs key"))?;
        Ok(Self {
            team_id: team_id.to_owned(),
            key_id: key_id.to_owned(),
            topic: topic.to_owned(),
            key,
            base: base.trim_end_matches('/').to_owned(),
        })
    }
}

/// Result of one wake-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Sent,
    /// The provider says the token is dead: drop it.
    Unregistered,
    Failed,
    /// No credentials for this platform.
    NotConfigured,
}

struct Cached {
    value: String,
    valid_until: SystemTime,
}

pub struct Pusher {
    http: reqwest::Client,
    fcm: Option<FcmConfig>,
    apns: Option<ApnsConfig>,
    fcm_token: Mutex<Option<Cached>>,
    apns_jwt: Mutex<Option<Cached>>,
}

impl std::fmt::Debug for Pusher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pusher")
            .field("fcm", &self.fcm.is_some())
            .field("apns", &self.apns.is_some())
            .finish()
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// FCM message body: the token and a constant marker, nothing else.
pub fn fcm_body(token: &str) -> serde_json::Value {
    json!({
        "message": {
            "token": token,
            "data": { MARKER_KEY: MARKER_VALUE },
            "android": { "priority": "HIGH", "ttl": "3600s", "collapse_key": "wake" }
        }
    })
}

/// APNs body: a constant alert key and mutable-content, so the app's
/// notification service extension can fetch and show the real message.
pub fn apns_body() -> serde_json::Value {
    json!({
        "aps": {
            "alert": { "loc-key": APNS_ALERT_LOC_KEY },
            "mutable-content": 1,
            "sound": "default"
        },
        MARKER_KEY: MARKER_VALUE
    })
}

#[derive(Serialize)]
struct FcmClaims<'a> {
    iss: &'a str,
    scope: &'a str,
    aud: &'a str,
    iat: u64,
    exp: u64,
}

#[derive(Serialize)]
struct ApnsClaims<'a> {
    iss: &'a str,
    iat: u64,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: u64,
}

impl Pusher {
    pub fn new(fcm: Option<FcmConfig>, apns: Option<ApnsConfig>) -> Result<Self, PushConfigError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .https_only(false)
            .build()
            .map_err(|_| PushConfigError::Invalid("HTTP client"))?;
        Ok(Self {
            http,
            fcm,
            apns,
            fcm_token: Mutex::new(None),
            apns_jwt: Mutex::new(None),
        })
    }

    pub fn is_configured(&self) -> bool {
        self.fcm.is_some() || self.apns.is_some()
    }

    pub async fn wake(&self, platform: &str, token: &str) -> Outcome {
        match platform {
            "fcm" => self.wake_fcm(token).await,
            "apns" => self.wake_apns(token).await,
            _ => Outcome::Failed,
        }
    }

    async fn fcm_access_token(&self, cfg: &FcmConfig) -> Option<String> {
        let mut cached = self.fcm_token.lock().await;
        if let Some(c) = cached.as_ref() {
            if c.valid_until > SystemTime::now() {
                return Some(c.value.clone());
            }
        }
        let iat = now_secs();
        let claims = FcmClaims {
            iss: &cfg.client_email,
            scope: FCM_SCOPE,
            aud: &cfg.token_uri,
            iat,
            exp: iat + 3600,
        };
        let jwt = jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &cfg.key).ok()?;
        let res = self
            .http
            .post(&cfg.token_uri)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", jwt.as_str()),
            ])
            .send()
            .await
            .ok()?;
        if !res.status().is_success() {
            tracing::warn!(status = res.status().as_u16(), "FCM token exchange refused");
            return None;
        }
        let t: TokenResponse = res.json().await.ok()?;
        // Refresh a minute early.
        let life = t.expires_in.saturating_sub(60).max(1);
        *cached = Some(Cached {
            value: t.access_token.clone(),
            valid_until: SystemTime::now() + Duration::from_secs(life),
        });
        Some(t.access_token)
    }

    async fn wake_fcm(&self, token: &str) -> Outcome {
        let Some(cfg) = &self.fcm else {
            return Outcome::NotConfigured;
        };
        let Some(access) = self.fcm_access_token(cfg).await else {
            return Outcome::Failed;
        };
        let url = format!(
            "{}/v1/projects/{}/messages:send",
            cfg.send_base, cfg.project_id
        );
        let res = self
            .http
            .post(url)
            .bearer_auth(access)
            .json(&fcm_body(token))
            .send()
            .await;
        match res {
            Ok(r) if r.status().is_success() => Outcome::Sent,
            Ok(r) => {
                let status = r.status().as_u16();
                let body = r.text().await.unwrap_or_default();
                // FCM v1: 404 UNREGISTERED, or 400 INVALID_ARGUMENT for a bad token.
                if status == 404 || (status == 400 && body.contains("registration token")) {
                    Outcome::Unregistered
                } else {
                    if status == 401 {
                        *self.fcm_token.lock().await = None;
                    }
                    tracing::warn!(status, "FCM send failed");
                    Outcome::Failed
                }
            }
            Err(_) => Outcome::Failed,
        }
    }

    async fn apns_jwt(&self, cfg: &ApnsConfig) -> Option<String> {
        let mut cached = self.apns_jwt.lock().await;
        if let Some(c) = cached.as_ref() {
            if c.valid_until > SystemTime::now() {
                return Some(c.value.clone());
            }
        }
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(cfg.key_id.clone());
        let claims = ApnsClaims {
            iss: &cfg.team_id,
            iat: now_secs(),
        };
        let jwt = jsonwebtoken::encode(&header, &claims, &cfg.key).ok()?;
        // Apple accepts a token for an hour and rejects refreshing more
        // often than every 20 minutes: reuse it for 50.
        *cached = Some(Cached {
            value: jwt.clone(),
            valid_until: SystemTime::now() + Duration::from_secs(50 * 60),
        });
        Some(jwt)
    }

    async fn wake_apns(&self, token: &str) -> Outcome {
        let Some(cfg) = &self.apns else {
            return Outcome::NotConfigured;
        };
        if !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Outcome::Unregistered;
        }
        let Some(jwt) = self.apns_jwt(cfg).await else {
            return Outcome::Failed;
        };
        let res = self
            .http
            .post(format!("{}/3/device/{}", cfg.base, token))
            .header("authorization", format!("bearer {jwt}"))
            .header("apns-topic", &cfg.topic)
            .header("apns-push-type", "alert")
            .header("apns-priority", "10")
            .header("apns-expiration", (now_secs() + 3600).to_string())
            .header("apns-collapse-id", "wake")
            .json(&apns_body())
            .send()
            .await;
        match res {
            Ok(r) if r.status().is_success() => Outcome::Sent,
            Ok(r) => {
                let status = r.status().as_u16();
                let body = r.text().await.unwrap_or_default();
                if status == 410 || (status == 400 && body.contains("BadDeviceToken")) {
                    Outcome::Unregistered
                } else {
                    if status == 403 && body.contains("ExpiredProviderToken") {
                        *self.apns_jwt.lock().await = None;
                    }
                    tracing::warn!(status, "APNs send failed");
                    Outcome::Failed
                }
            }
            Err(_) => Outcome::Failed,
        }
    }
}

/// Wake every device that just received envelopes. Runs in the background:
/// the send has already succeeded and never waits for FCM or APNs.
pub fn wake_devices(state: &crate::app::AppState, devices: Vec<Uuid>) {
    let (Some(pusher), Some(store)) = (state.pusher.clone(), state.delivery.clone()) else {
        return;
    };
    if devices.is_empty() {
        return;
    }
    tokio::spawn(async move {
        wake_now(&pusher, &store, &devices).await;
    });
}

/// The same, awaited (tests).
pub async fn wake_now(
    pusher: &Arc<Pusher>,
    store: &crate::delivery::DeliveryStore,
    devices: &[Uuid],
) {
    let targets = match store.push_targets(devices).await {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(error = %e, "push targets lookup failed");
            return;
        }
    };
    for (platform, token) in targets {
        if pusher.wake(&platform, &token).await == Outcome::Unregistered {
            if let Err(e) = store.drop_push_token(&platform, &token).await {
                tracing::error!(error = %e, "dropping dead push token failed");
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn payloads_carry_nothing_but_the_marker() {
        let token = "t".repeat(64);
        let fcm = fcm_body(&token);
        let msg = fcm["message"].as_object().unwrap();
        let mut keys: Vec<_> = msg.keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["android", "data", "token"]);
        assert_eq!(fcm["message"]["data"], json!({"v": "1"}));
        assert!(fcm["message"].get("notification").is_none());
        let apns = apns_body();
        assert_eq!(
            apns,
            json!({"aps": {"alert": {"loc-key": "NEW_MESSAGE"}, "mutable-content": 1, "sound": "default"}, "v": "1"})
        );
    }

    #[test]
    fn config_validation() {
        assert!(FcmConfig::from_service_account("{}", FCM_BASE).is_err());
        let bad_key = json!({"type": "service_account", "project_id": "p", "client_email": "e@x",
            "private_key": "not a key", "token_uri": "https://oauth2.googleapis.com/token"});
        assert!(matches!(
            FcmConfig::from_service_account(&bad_key.to_string(), FCM_BASE),
            Err(PushConfigError::Invalid("FCM private key"))
        ));
        let bad_uri = json!({"type": "service_account", "project_id": "p", "client_email": "e@x",
            "private_key": "k", "token_uri": "http://evil.example/token"});
        assert!(matches!(
            FcmConfig::from_service_account(&bad_uri.to_string(), FCM_BASE),
            Err(PushConfigError::Invalid("FCM token_uri"))
        ));
        assert!(ApnsConfig::new("x", "SHORT", "ABCDE12345", "org.x", APNS_SANDBOX).is_err());
        assert!(
            ApnsConfig::new("x", "ABCDE12345", "ABCDE12345", "bad topic", APNS_SANDBOX).is_err()
        );
        assert!(matches!(
            ApnsConfig::new(
                "x",
                "ABCDE12345",
                "ABCDE12345",
                "org.velochat",
                APNS_SANDBOX
            ),
            Err(PushConfigError::Invalid("APNs key"))
        ));
    }

    #[tokio::test]
    async fn unconfigured_platforms_are_not_woken() {
        let p = Pusher::new(None, None).unwrap();
        assert!(!p.is_configured());
        assert_eq!(p.wake("fcm", "x").await, Outcome::NotConfigured);
        assert_eq!(p.wake("apns", "ab").await, Outcome::NotConfigured);
        assert_eq!(p.wake("sms", "x").await, Outcome::Failed);
    }
}
