# ADR-001: Rebuild as a new system instead of patching Velochat

Status: Proposed · 2026-11-28

## Context
Velochat sends private content in plaintext to Supabase, authorises everything through browser-reachable RLS,
and identifies users by email. Adding E2EE changes the data model, identity, delivery and every client screen.
The audit (00_CURRENT_STATE_AUDIT.md) reproduced tampering and membership-takeover flaws.

## Decision
Treat current Velochat as a legacy prototype: apply short hotfixes (Phase 0.5) if it has users, freeze features,
and build v2 as a new codebase following SYSTEM_ARCHITECTURE.md. Reuse UI/UX ideas only.

## Consequences
+ Clean security model; no plaintext legacy paths. − No automatic migration of old chats (they were never E2EE;
users are told and may export). − Longer time to first release.
