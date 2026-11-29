//! Velochat v2 server — Phase 1 foundation.
//!
//! This crate is the HTTP edge of the modular monolith described in
//! `docs/security/SYSTEM_ARCHITECTURE.md`. It currently provides only the
//! hardened request pipeline (limits, timeouts, rate limiting, security
//! headers, request IDs, content-free logging), passkey (WebAuthn) sign-up
//! and sign-in with per-device registration, and rotating sessions.
//! No messaging or end-to-end cryptography is implemented here yet.

pub mod app;
pub mod client_ip;
pub mod config;
pub mod error;
pub mod keys;
pub mod keys_api;
pub mod passkey_api;
pub mod passkeys;
pub mod pop;
pub mod rate_limit;
pub mod session_api;
pub mod sessions;
pub mod tokens;
