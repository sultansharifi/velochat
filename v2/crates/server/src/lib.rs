//! Velochat v2 server — Phase 1 foundation.
//!
//! This crate is the HTTP edge of the modular monolith described in
//! `docs/security/SYSTEM_ARCHITECTURE.md`. It currently provides only the
//! hardened request pipeline (limits, timeouts, rate limiting, security
//! headers, request IDs, content-free logging), passkey (WebAuthn) sign-up
//! and sign-in with per-device registration, rotating sessions, the
//! libsignal prekey directory and store-and-forward delivery of opaque
//! end-to-end encrypted envelopes. Encryption happens only on clients.

pub mod account_api;
pub mod app;
pub mod attachments;
pub mod backups;
pub mod call_rooms;
pub mod calls;
pub mod channels;
pub mod channels_api;
pub mod client_ip;
pub mod config;
pub mod delivery;
pub mod delivery_api;
pub mod discovery_api;
pub mod error;
pub mod keys;
pub mod keys_api;
pub mod mls_api;
pub mod passkey_api;
pub mod passkeys;
pub mod pop;
pub mod profile_api;
pub mod push;
pub mod push_api;
pub mod rate_limit;
pub mod sender_cert;
pub mod session_api;
pub mod sessions;
pub mod tokens;
