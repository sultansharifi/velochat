//! Runtime configuration from environment variables.
//!
//! Secrets are never accepted on the command line and never printed: types
//! that may later hold secrets implement `Debug` manually.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("{name} is not valid: {reason}")]
    Invalid { name: &'static str, reason: String },
}

/// A value that must never be printed (database URL with password, keys).
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(v: impl Into<String>) -> Self {
        Self(v.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Address to listen on. Defaults to loopback so the service is only
    /// reachable through the reverse proxy unless explicitly changed.
    pub bind: SocketAddr,
    /// Maximum accepted request body in bytes.
    pub max_body_bytes: usize,
    /// Upper bound for handling one request.
    pub request_timeout: Duration,
    /// Requests allowed per client IP per minute.
    pub rate_limit_per_minute: u32,
    /// Proxies whose `X-Forwarded-For` header is trusted (e.g. local Caddy).
    pub trusted_proxies: Vec<IpAddr>,
    /// PostgreSQL connection URL. Without it, session endpoints answer 503.
    pub database_url: Option<Secret>,
    /// Role to `SET ROLE` to after connecting (least privilege), e.g. `auth_svc`.
    pub db_role: Option<String>,
    /// Role for the prekey directory pool (least privilege), e.g. `keys_svc`.
    pub keys_db_role: Option<String>,
    /// Role for the message delivery pool (least privilege), e.g. `delivery_svc`.
    pub delivery_db_role: Option<String>,
    /// Role for the public channels pool (least privilege), e.g. `channels_svc`.
    pub channels_db_role: Option<String>,
    /// Sealed-sender signing material. Without it, the sender certificate
    /// endpoint answers 503.
    pub sender_cert: Option<SenderCertConfig>,
    /// WebAuthn relying party. Without it, passkey endpoints answer 503.
    pub webauthn: Option<WebauthnConfig>,
    /// Exact web origins allowed to call the API from a browser (CORS).
    /// Empty means no cross-origin access. Wildcards are never accepted.
    pub allowed_origins: Vec<url::Url>,
    /// Directory for encrypted attachment blobs (`VELOCHAT_ATTACHMENT_DIR`).
    pub attachment_dir: Option<std::path::PathBuf>,
    /// How long blobs are kept (`VELOCHAT_ATTACHMENT_TTL_DAYS`, 1..=90).
    pub attachment_ttl: Duration,
    /// Directory for encrypted backups, one per account (`VELOCHAT_BACKUP_DIR`).
    pub backup_dir: Option<std::path::PathBuf>,
    /// A backup not refreshed for this long is deleted (`VELOCHAT_BACKUP_TTL_DAYS`).
    pub backup_ttl: Duration,
    /// Request timeout for attachment and backup uploads and downloads.
    pub attachment_timeout: Duration,
    /// Google service-account JSON for FCM (`VELOCHAT_FCM_SERVICE_ACCOUNT_FILE`).
    pub fcm_service_account_file: Option<std::path::PathBuf>,
    /// APNs token-auth settings (`VELOCHAT_APNS_*`).
    pub apns: Option<ApnsSettings>,
    /// coturn relay for calls (`VELOCHAT_TURN_*`). Without it,
    /// `/v1/calls/turn` answers 503.
    pub turn: Option<TurnConfig>,
    /// LiveKit SFU for group calls (`VELOCHAT_LIVEKIT_*`). Without it,
    /// `/v1/calls/join` answers 503.
    pub livekit: Option<LivekitConfig>,
}

/// Where clients reach LiveKit and the API key pair the server signs
/// join tokens with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LivekitConfig {
    pub url: String,
    pub api_key: String,
    pub api_secret: Secret,
}

/// coturn with `use-auth-secret`: the URIs clients connect to, the shared
/// secret, and how long one credential is accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TurnConfig {
    pub uris: Vec<String>,
    pub secret: Secret,
    pub ttl: Duration,
}

/// Where the APNs `.p8` key is and how to address Apple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApnsSettings {
    pub key_file: std::path::PathBuf,
    pub key_id: String,
    pub team_id: String,
    pub topic: String,
    pub sandbox: bool,
}

/// Server certificate (signed offline by the trust root that apps pin) and
/// the matching private key the server signs sender certificates with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderCertConfig {
    pub server_certificate: Vec<u8>,
    pub signing_key: Secret,
}

/// Relying party for passkeys: the domain passkeys are bound to, and the
/// exact web origin the app is served from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebauthnConfig {
    pub rp_id: String,
    pub rp_origin: url::Url,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 8080)),
            max_body_bytes: 64 * 1024,
            request_timeout: Duration::from_secs(10),
            rate_limit_per_minute: 120,
            trusted_proxies: Vec::new(),
            database_url: None,
            db_role: None,
            keys_db_role: None,
            delivery_db_role: None,
            channels_db_role: None,
            sender_cert: None,
            webauthn: None,
            allowed_origins: Vec::new(),
            attachment_dir: None,
            attachment_ttl: Duration::from_secs(30 * 24 * 3600),
            attachment_timeout: Duration::from_secs(120),
            backup_dir: None,
            backup_ttl: Duration::from_secs(90 * 24 * 3600),
            fcm_service_account_file: None,
            apns: None,
            turn: None,
            livekit: None,
        }
    }
}

impl Config {
    /// Read configuration through `get`, normally `std::env::var`.
    pub fn from_lookup<F>(get: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg = Config::default();

        if let Some(v) = get("VELOCHAT_BIND") {
            cfg.bind = v.parse().map_err(|_| ConfigError::Invalid {
                name: "VELOCHAT_BIND",
                reason: "expected ip:port".into(),
            })?;
        }
        if let Some(v) = get("VELOCHAT_MAX_BODY_BYTES") {
            cfg.max_body_bytes =
                parse_in_range("VELOCHAT_MAX_BODY_BYTES", &v, 1_024, 10 * 1024 * 1024)?;
        }
        if let Some(v) = get("VELOCHAT_REQUEST_TIMEOUT_SECS") {
            let secs: u64 = parse_in_range("VELOCHAT_REQUEST_TIMEOUT_SECS", &v, 1, 120)?;
            cfg.request_timeout = Duration::from_secs(secs);
        }
        if let Some(v) = get("VELOCHAT_RATE_LIMIT_PER_MINUTE") {
            cfg.rate_limit_per_minute =
                parse_in_range("VELOCHAT_RATE_LIMIT_PER_MINUTE", &v, 1, 100_000)?;
        }
        if let Some(v) = get("VELOCHAT_TRUSTED_PROXIES") {
            cfg.trusted_proxies = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    s.parse().map_err(|_| ConfigError::Invalid {
                        name: "VELOCHAT_TRUSTED_PROXIES",
                        reason: format!("'{s}' is not an IP address"),
                    })
                })
                .collect::<Result<_, _>>()?;
        }
        if let Some(v) = get("VELOCHAT_DATABASE_URL") {
            if !(v.starts_with("postgres://") || v.starts_with("postgresql://")) {
                return Err(ConfigError::Invalid {
                    name: "VELOCHAT_DATABASE_URL",
                    reason: "expected a postgres:// URL".into(),
                });
            }
            cfg.database_url = Some(Secret::new(v));
        }
        if let Some(v) = get("VELOCHAT_DB_ROLE") {
            cfg.db_role = Some(parse_role("VELOCHAT_DB_ROLE", v)?);
        }
        if let Some(v) = get("VELOCHAT_KEYS_DB_ROLE") {
            cfg.keys_db_role = Some(parse_role("VELOCHAT_KEYS_DB_ROLE", v)?);
        }
        if let Some(v) = get("VELOCHAT_CHANNELS_DB_ROLE") {
            cfg.channels_db_role = Some(parse_role("VELOCHAT_CHANNELS_DB_ROLE", v)?);
        }
        if let Some(v) = get("VELOCHAT_DELIVERY_DB_ROLE") {
            cfg.delivery_db_role = Some(parse_role("VELOCHAT_DELIVERY_DB_ROLE", v)?);
        }
        match (
            get("VELOCHAT_SERVER_CERTIFICATE"),
            get("VELOCHAT_SENDER_CERT_KEY"),
        ) {
            (None, None) => {}
            (Some(cert), Some(key)) => {
                cfg.sender_cert = Some(parse_sender_cert(&cert, Secret::new(key))?)
            }
            _ => return Err(ConfigError::Invalid {
                name: "VELOCHAT_SERVER_CERTIFICATE",
                reason:
                    "VELOCHAT_SERVER_CERTIFICATE and VELOCHAT_SENDER_CERT_KEY must be set together"
                        .into(),
            }),
        }
        match (get("VELOCHAT_RP_ID"), get("VELOCHAT_RP_ORIGIN")) {
            (None, None) => {}
            (Some(id), Some(origin)) => cfg.webauthn = Some(parse_webauthn(id, &origin)?),
            _ => {
                return Err(ConfigError::Invalid {
                    name: "VELOCHAT_RP_ID",
                    reason: "VELOCHAT_RP_ID and VELOCHAT_RP_ORIGIN must be set together".into(),
                })
            }
        }
        if let Some(v) = get("VELOCHAT_ATTACHMENT_DIR") {
            let p = std::path::PathBuf::from(&v);
            if !p.is_absolute() {
                return Err(ConfigError::Invalid {
                    name: "VELOCHAT_ATTACHMENT_DIR",
                    reason: "expected an absolute path".into(),
                });
            }
            cfg.attachment_dir = Some(p);
        }
        if let Some(v) = get("VELOCHAT_ATTACHMENT_TTL_DAYS") {
            let days: u64 = parse_in_range("VELOCHAT_ATTACHMENT_TTL_DAYS", &v, 1, 90)?;
            cfg.attachment_ttl = Duration::from_secs(days * 24 * 3600);
        }
        if let Some(v) = get("VELOCHAT_BACKUP_DIR") {
            cfg.backup_dir = Some(absolute("VELOCHAT_BACKUP_DIR", &v)?);
        }
        if let Some(v) = get("VELOCHAT_BACKUP_TTL_DAYS") {
            let days: u64 = parse_in_range("VELOCHAT_BACKUP_TTL_DAYS", &v, 7, 365)?;
            cfg.backup_ttl = Duration::from_secs(days * 24 * 3600);
        }
        if let Some(v) = get("VELOCHAT_FCM_SERVICE_ACCOUNT_FILE") {
            cfg.fcm_service_account_file = Some(absolute("VELOCHAT_FCM_SERVICE_ACCOUNT_FILE", &v)?);
        }
        match (
            get("VELOCHAT_APNS_KEY_FILE"),
            get("VELOCHAT_APNS_KEY_ID"),
            get("VELOCHAT_APNS_TEAM_ID"),
            get("VELOCHAT_APNS_TOPIC"),
        ) {
            (None, None, None, None) => {}
            (Some(f), Some(key_id), Some(team_id), Some(topic)) => {
                let sandbox = match get("VELOCHAT_APNS_SANDBOX").as_deref() {
                    None | Some("false") => false,
                    Some("true") => true,
                    Some(_) => {
                        return Err(ConfigError::Invalid {
                            name: "VELOCHAT_APNS_SANDBOX",
                            reason: "expected true or false".into(),
                        })
                    }
                };
                cfg.apns = Some(ApnsSettings {
                    key_file: absolute("VELOCHAT_APNS_KEY_FILE", &f)?,
                    key_id,
                    team_id,
                    topic,
                    sandbox,
                });
            }
            _ => {
                return Err(ConfigError::Invalid {
                    name: "VELOCHAT_APNS_KEY_FILE",
                    reason:
                        "VELOCHAT_APNS_KEY_FILE, _KEY_ID, _TEAM_ID and _TOPIC must be set together"
                            .into(),
                })
            }
        }
        match (get("VELOCHAT_TURN_URIS"), get("VELOCHAT_TURN_SECRET")) {
            (None, None) => {}
            (Some(uris), Some(secret)) => {
                let ttl = match get("VELOCHAT_TURN_TTL_SECS") {
                    None => Duration::from_secs(600),
                    Some(v) => Duration::from_secs(parse_in_range(
                        "VELOCHAT_TURN_TTL_SECS",
                        &v,
                        60,
                        86_400,
                    )?),
                };
                cfg.turn = Some(parse_turn(&uris, Secret::new(secret), ttl)?);
            }
            _ => {
                return Err(ConfigError::Invalid {
                    name: "VELOCHAT_TURN_URIS",
                    reason: "VELOCHAT_TURN_URIS and VELOCHAT_TURN_SECRET must be set together"
                        .into(),
                })
            }
        }
        match (
            get("VELOCHAT_LIVEKIT_URL"),
            get("VELOCHAT_LIVEKIT_API_KEY"),
            get("VELOCHAT_LIVEKIT_API_SECRET"),
        ) {
            (None, None, None) => {}
            (Some(url), Some(key), Some(secret)) => {
                cfg.livekit = Some(parse_livekit(&url, key, Secret::new(secret))?)
            }
            _ => {
                return Err(ConfigError::Invalid {
                    name: "VELOCHAT_LIVEKIT_URL",
                    reason: "VELOCHAT_LIVEKIT_URL, _API_KEY and _API_SECRET must be set together"
                        .into(),
                })
            }
        }
        if let Some(v) = get("VELOCHAT_ALLOWED_ORIGINS") {
            cfg.allowed_origins = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| parse_origin("VELOCHAT_ALLOWED_ORIGINS", s))
                .collect::<Result<_, _>>()?;
        }
        Ok(cfg)
    }

    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }
}

/// Relay URIs only (`turn:`/`turns:`): a `stun:` server would let peers
/// fall back to direct connections that expose IP addresses.
fn parse_turn(uris: &str, secret: Secret, ttl: Duration) -> Result<TurnConfig, ConfigError> {
    let uris: Vec<String> = uris
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let ok = |u: &String| {
        (u.starts_with("turn:") || u.starts_with("turns:"))
            && u.len() <= 256
            && u.bytes().all(|b| b.is_ascii_graphic())
    };
    if uris.is_empty() || !uris.iter().all(ok) {
        return Err(ConfigError::Invalid {
            name: "VELOCHAT_TURN_URIS",
            reason: "expected comma-separated turn: or turns: URIs".into(),
        });
    }
    if secret.expose().len() < 32 {
        return Err(ConfigError::Invalid {
            name: "VELOCHAT_TURN_SECRET",
            reason: "must be at least 32 characters".into(),
        });
    }
    Ok(TurnConfig { uris, secret, ttl })
}

/// `wss://` only (`ws://` for localhost), a plain key id and a secret long
/// enough for HS256.
fn parse_livekit(url: &str, api_key: String, secret: Secret) -> Result<LivekitConfig, ConfigError> {
    let bad = |name: &'static str, reason: &str| ConfigError::Invalid {
        name,
        reason: reason.into(),
    };
    let u = url::Url::parse(url).map_err(|_| bad("VELOCHAT_LIVEKIT_URL", "expected a URL"))?;
    let local = matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    let ok_scheme = u.scheme() == "wss" || (u.scheme() == "ws" && local);
    if !ok_scheme
        || u.host_str().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
    {
        return Err(bad(
            "VELOCHAT_LIVEKIT_URL",
            "expected wss://host[:port] (ws:// only for localhost)",
        ));
    }
    if api_key.is_empty()
        || api_key.len() > 64
        || !api_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(bad(
            "VELOCHAT_LIVEKIT_API_KEY",
            "expected 1-64 letters, digits, _ or -",
        ));
    }
    if secret.expose().len() < 32 {
        return Err(bad(
            "VELOCHAT_LIVEKIT_API_SECRET",
            "must be at least 32 characters",
        ));
    }
    Ok(LivekitConfig {
        url: url.trim_end_matches('/').to_owned(),
        api_key,
        api_secret: secret,
    })
}

fn absolute(name: &'static str, v: &str) -> Result<std::path::PathBuf, ConfigError> {
    let p = std::path::PathBuf::from(v);
    if p.is_absolute() {
        Ok(p)
    } else {
        Err(ConfigError::Invalid {
            name,
            reason: "expected an absolute path".into(),
        })
    }
}

fn parse_sender_cert(cert: &str, key: Secret) -> Result<SenderCertConfig, ConfigError> {
    let bad = |name: &'static str, reason: &str| ConfigError::Invalid {
        name,
        reason: reason.into(),
    };
    let server_certificate = URL_SAFE_NO_PAD
        .decode(cert.trim())
        .map_err(|_| bad("VELOCHAT_SERVER_CERTIFICATE", "expected base64url"))?;
    let c = libsignal_protocol::ServerCertificate::deserialize(&server_certificate)
        .map_err(|_| bad("VELOCHAT_SERVER_CERTIFICATE", "not a server certificate"))?;
    let k = URL_SAFE_NO_PAD
        .decode(key.expose().trim())
        .ok()
        .and_then(|b| libsignal_protocol::PrivateKey::deserialize(&b).ok())
        .ok_or_else(|| {
            bad(
                "VELOCHAT_SENDER_CERT_KEY",
                "expected a base64url private key",
            )
        })?;
    let matches = match (k.public_key(), c.public_key()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if !matches {
        return Err(bad(
            "VELOCHAT_SENDER_CERT_KEY",
            "does not match the server certificate",
        ));
    }
    Ok(SenderCertConfig {
        server_certificate,
        signing_key: Secret::new(key.expose().trim()),
    })
}

fn parse_role(name: &'static str, v: String) -> Result<String, ConfigError> {
    let ok = !v.is_empty()
        && v.len() <= 63
        && v.starts_with(|c: char| c.is_ascii_lowercase())
        && v.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if !ok {
        return Err(ConfigError::Invalid {
            name,
            reason: "expected a lower-case role name".into(),
        });
    }
    Ok(v)
}

/// A web origin: https (http only for localhost), no path, query, fragment
/// or credentials.
fn parse_origin(name: &'static str, raw: &str) -> Result<url::Url, ConfigError> {
    let invalid = |reason: &str| ConfigError::Invalid {
        name,
        reason: format!("'{raw}': {reason}"),
    };
    let u = url::Url::parse(raw).map_err(|_| invalid("not a URL"))?;
    let host = u.host_str().ok_or_else(|| invalid("missing host"))?;
    let secure = u.scheme() == "https"
        || (u.scheme() == "http" && (host == "localhost" || host == "127.0.0.1"));
    if !secure {
        return Err(invalid("must be https (http only for localhost)"));
    }
    if u.path() != "/"
        || u.query().is_some()
        || u.fragment().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return Err(invalid(
            "must be a bare origin like https://chat.example.org",
        ));
    }
    Ok(u)
}

fn parse_webauthn(rp_id: String, origin: &str) -> Result<WebauthnConfig, ConfigError> {
    // Passkeys need a secure context: https, except plain http on localhost.
    let rp_origin = parse_origin("VELOCHAT_RP_ORIGIN", origin)?;
    // The builder checks that the RP ID is the origin host or a parent domain.
    webauthn_rs::WebauthnBuilder::new(&rp_id, &rp_origin)
        .and_then(|b| b.build())
        .map_err(|_| ConfigError::Invalid {
            name: "VELOCHAT_RP_ID",
            reason: "must be the origin's host or a parent domain of it".into(),
        })?;
    Ok(WebauthnConfig { rp_id, rp_origin })
}

fn parse_in_range<T>(name: &'static str, raw: &str, min: T, max: T) -> Result<T, ConfigError>
where
    T: std::str::FromStr + PartialOrd + std::fmt::Display + Copy,
{
    let v: T = raw.trim().parse().map_err(|_| ConfigError::Invalid {
        name,
        reason: "not a number".into(),
    })?;
    if v < min || v > max {
        return Err(ConfigError::Invalid {
            name,
            reason: format!("must be between {min} and {max}"),
        });
    }
    Ok(v)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| m.get(k).cloned()
    }

    #[test]
    fn defaults_bind_to_loopback() {
        let cfg = Config::from_lookup(lookup(&[])).unwrap_or_default();
        assert!(cfg.bind.ip().is_loopback());
    }

    #[test]
    fn rejects_out_of_range_values() {
        let err = Config::from_lookup(lookup(&[("VELOCHAT_MAX_BODY_BYTES", "999999999")]));
        assert!(err.is_err());
        let err = Config::from_lookup(lookup(&[("VELOCHAT_REQUEST_TIMEOUT_SECS", "0")]));
        assert!(err.is_err());
    }

    #[test]
    fn turn_config_is_validated() {
        let secret = "s".repeat(32);
        let ok = Config::from_lookup(lookup(&[
            (
                "VELOCHAT_TURN_URIS",
                "turns:media.example.org:5349?transport=tcp, turn:media.example.org:3478",
            ),
            ("VELOCHAT_TURN_SECRET", &secret),
        ]))
        .unwrap();
        let t = ok.turn.unwrap();
        assert_eq!(t.uris.len(), 2);
        assert_eq!(t.ttl, Duration::from_secs(600));
        assert!(!format!("{t:?}").contains(&secret));
        for bad in [
            vec![
                ("VELOCHAT_TURN_URIS", "stun:media.example.org:3478"),
                ("VELOCHAT_TURN_SECRET", secret.as_str()),
            ],
            vec![
                ("VELOCHAT_TURN_URIS", "turn:a, stun:b"),
                ("VELOCHAT_TURN_SECRET", secret.as_str()),
            ],
            vec![
                ("VELOCHAT_TURN_URIS", "turn:a"),
                ("VELOCHAT_TURN_SECRET", "short"),
            ],
            vec![("VELOCHAT_TURN_URIS", "turn:a")],
            vec![("VELOCHAT_TURN_SECRET", secret.as_str())],
            vec![
                ("VELOCHAT_TURN_URIS", "turn:a"),
                ("VELOCHAT_TURN_SECRET", secret.as_str()),
                ("VELOCHAT_TURN_TTL_SECS", "5"),
            ],
        ] {
            assert!(Config::from_lookup(lookup(&bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn livekit_config_is_validated() {
        let secret = "k".repeat(32);
        let ok = Config::from_lookup(lookup(&[
            ("VELOCHAT_LIVEKIT_URL", "wss://media.example.org/"),
            ("VELOCHAT_LIVEKIT_API_KEY", "vckey"),
            ("VELOCHAT_LIVEKIT_API_SECRET", &secret),
        ]))
        .unwrap();
        let l = ok.livekit.unwrap();
        assert_eq!(l.url, "wss://media.example.org");
        assert!(!format!("{l:?}").contains(&secret));
        let local = Config::from_lookup(lookup(&[
            ("VELOCHAT_LIVEKIT_URL", "ws://localhost:7880"),
            ("VELOCHAT_LIVEKIT_API_KEY", "vckey"),
            ("VELOCHAT_LIVEKIT_API_SECRET", &secret),
        ]));
        assert!(local.is_ok());
        for (url, key, sec) in [
            ("ws://media.example.org", "vckey", secret.as_str()),
            ("https://media.example.org", "vckey", secret.as_str()),
            ("wss://user:pw@media.example.org", "vckey", secret.as_str()),
            ("wss://media.example.org", "bad key", secret.as_str()),
            ("wss://media.example.org", "vckey", "short"),
        ] {
            let r = Config::from_lookup(lookup(&[
                ("VELOCHAT_LIVEKIT_URL", url),
                ("VELOCHAT_LIVEKIT_API_KEY", key),
                ("VELOCHAT_LIVEKIT_API_SECRET", sec),
            ]));
            assert!(r.is_err(), "{url} {key}");
        }
        assert!(Config::from_lookup(lookup(&[("VELOCHAT_LIVEKIT_URL", "wss://a.org")])).is_err());
    }

    #[test]
    fn rejects_invalid_proxy_list() {
        let err = Config::from_lookup(lookup(&[(
            "VELOCHAT_TRUSTED_PROXIES",
            "127.0.0.1, not-an-ip",
        )]));
        assert!(err.is_err());
    }

    #[test]
    fn webauthn_config_is_validated() {
        let ok = Config::from_lookup(lookup(&[
            ("VELOCHAT_RP_ID", "chat.example.org"),
            ("VELOCHAT_RP_ORIGIN", "https://chat.example.org"),
        ]))
        .unwrap();
        assert_eq!(ok.webauthn.unwrap().rp_id, "chat.example.org");
        let local = Config::from_lookup(lookup(&[
            ("VELOCHAT_RP_ID", "localhost"),
            ("VELOCHAT_RP_ORIGIN", "http://localhost:8080"),
        ]));
        assert!(local.is_ok());
        for (id, origin) in [
            ("chat.example.org", "http://chat.example.org"),
            ("evil.org", "https://chat.example.org"),
            ("chat.example.org", "https://chat.example.org/app"),
            ("chat.example.org", "not a url"),
        ] {
            let bad = Config::from_lookup(lookup(&[
                ("VELOCHAT_RP_ID", id),
                ("VELOCHAT_RP_ORIGIN", origin),
            ]));
            assert!(bad.is_err(), "{id} {origin} should be rejected");
        }
        let half = Config::from_lookup(lookup(&[("VELOCHAT_RP_ID", "localhost")]));
        assert!(half.is_err());
    }

    #[test]
    fn allowed_origins_are_exact_and_secure() {
        let cfg = Config::from_lookup(lookup(&[(
            "VELOCHAT_ALLOWED_ORIGINS",
            "https://sultansharifi.github.io, http://localhost:5173",
        )]))
        .unwrap();
        assert_eq!(cfg.allowed_origins.len(), 2);
        for bad in [
            "*",
            "http://evil.example",
            "https://a.example/path",
            "https://user:pw@a.example",
            "null",
        ] {
            let r = Config::from_lookup(lookup(&[("VELOCHAT_ALLOWED_ORIGINS", bad)]));
            assert!(r.is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn parses_valid_values() {
        let cfg = Config::from_lookup(lookup(&[
            ("VELOCHAT_BIND", "10.0.0.5:9000"),
            ("VELOCHAT_RATE_LIMIT_PER_MINUTE", "30"),
            ("VELOCHAT_TRUSTED_PROXIES", "127.0.0.1,::1"),
        ]));
        let cfg = cfg.unwrap_or_default();
        assert_eq!(cfg.bind.port(), 9000);
        assert_eq!(cfg.rate_limit_per_minute, 30);
        assert_eq!(cfg.trusted_proxies.len(), 2);
    }

    #[test]
    fn database_url_is_never_printed() {
        let cfg = Config::from_lookup(lookup(&[(
            "VELOCHAT_DATABASE_URL",
            "postgres://svc:hunter2@db/velochat",
        )]))
        .unwrap();
        let shown = format!("{cfg:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("redacted"));
    }

    #[test]
    fn rejects_unsafe_role_names() {
        for bad in ["Auth", "auth;drop", "", "1abc", "a b"] {
            assert!(
                Config::from_lookup(lookup(&[("VELOCHAT_DB_ROLE", bad)])).is_err(),
                "{bad}"
            );
        }
        let cfg = Config::from_lookup(lookup(&[("VELOCHAT_DB_ROLE", "auth_svc")])).unwrap();
        assert_eq!(cfg.db_role.as_deref(), Some("auth_svc"));
    }

    fn sender_material() -> (String, String, String) {
        use libsignal_protocol::{KeyPair, ServerCertificate};
        use rand::TryRngCore as _;
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let root = KeyPair::generate(&mut rng);
        let server = KeyPair::generate(&mut rng);
        let other = KeyPair::generate(&mut rng);
        let cert =
            ServerCertificate::new(1, server.public_key, &root.private_key, &mut rng).unwrap();
        (
            URL_SAFE_NO_PAD.encode(cert.serialized().unwrap()),
            URL_SAFE_NO_PAD.encode(server.private_key.serialize()),
            URL_SAFE_NO_PAD.encode(other.private_key.serialize()),
        )
    }

    #[test]
    fn sender_cert_key_must_match_certificate() {
        let (cert, key, other) = sender_material();
        let ok = Config::from_lookup(lookup(&[
            ("VELOCHAT_SERVER_CERTIFICATE", &cert),
            ("VELOCHAT_SENDER_CERT_KEY", &key),
        ]))
        .unwrap();
        assert!(ok.sender_cert.is_some());
        assert!(!format!("{ok:?}").contains(&key), "key printed in Debug");
        let wrong = Config::from_lookup(lookup(&[
            ("VELOCHAT_SERVER_CERTIFICATE", &cert),
            ("VELOCHAT_SENDER_CERT_KEY", &other),
        ]));
        assert!(wrong.is_err());
        let half = Config::from_lookup(lookup(&[("VELOCHAT_SERVER_CERTIFICATE", &cert)]));
        assert!(half.is_err());
        let garbage = Config::from_lookup(lookup(&[
            ("VELOCHAT_SERVER_CERTIFICATE", "AAAA"),
            ("VELOCHAT_SENDER_CERT_KEY", &key),
        ]));
        assert!(garbage.is_err());
    }
}
