# ADR-004: Flutter UI with a shared Rust security core; web client deferred

Status: Proposed · 2026-11-28

## Decision
All cryptography, key handling, local DB and protocol state live in one Rust core used by every client via
flutter_rust_bridge. Platform keystores via thin native plugins. A browser client is deferred until after Phase 5
and will be labelled reduced-assurance (code is re-served by the server on every load; no OS keystore).

## Fallback
If the 3-week Phase 1 spike fails (performance, binary size, platform issues): native Kotlin + Swift UIs using
official libsignal bindings.
