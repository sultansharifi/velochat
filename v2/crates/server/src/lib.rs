//! Velochat v2 server — Phase 1 foundation.
//!
//! This crate is the HTTP edge of the modular monolith described in
//! `docs/security/SYSTEM_ARCHITECTURE.md`. It currently provides only the
//! hardened request pipeline (limits, timeouts, rate limiting, security
//! headers, request IDs, content-free logging) and health endpoints.
//! No messaging, authentication or cryptography is implemented here yet.

pub mod app;
pub mod client_ip;
pub mod config;
pub mod error;
pub mod pop;
pub mod rate_limit;
pub mod session_api;
pub mod sessions;
pub mod tokens;
