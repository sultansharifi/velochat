# ADR-002: Rust modular monolith, PostgreSQL, single region at stage 1

Status: Proposed · 2026-11-28

## Decision
One Rust (axum/tokio/sqlx) binary composed of crates with enforced module boundaries; PostgreSQL 16 on a private
network; Caddy at the edge; no Kubernetes or microservices until measured load requires it (INFRASTRUCTURE_1000_USERS §5).

## Alternatives
Go (simpler, but crypto core is Rust); Supabase/PostgREST (rejected: client-reachable DB surface, vendor holds data);
microservices (rejected: operational risk at 1k users).

## Consequences
Memory safety and shared types with the client crypto core; steeper learning curve; single point of failure accepted with RTO 4 h.
