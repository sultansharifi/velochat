//! Runtime configuration from environment variables.
//!
//! Secrets are never accepted on the command line and never printed: types
//! that may later hold secrets implement `Debug` manually.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("{name} is not valid: {reason}")]
    Invalid { name: &'static str, reason: String },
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
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 8080)),
            max_body_bytes: 64 * 1024,
            request_timeout: Duration::from_secs(10),
            rate_limit_per_minute: 120,
            trusted_proxies: Vec::new(),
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
        Ok(cfg)
    }

    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }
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
    fn rejects_invalid_proxy_list() {
        let err = Config::from_lookup(lookup(&[(
            "VELOCHAT_TRUSTED_PROXIES",
            "127.0.0.1, not-an-ip",
        )]));
        assert!(err.is_err());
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
}
