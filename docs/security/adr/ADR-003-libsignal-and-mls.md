# ADR-003: libsignal for 1:1, MLS (OpenMLS) for groups

Status: **Accepted** · 2026-11-28 (owner chose libsignal + MLS with AGPL-3.0 open-source clients)

## Decision
1:1: libsignal (PQXDH, Double Ratchet + SPQR, sealed sender, safety numbers). Groups ≥3: MLS RFC 9420 via OpenMLS
(MIT, SRLabs-audited), mls-rs as fallback. No custom protocols. Details: CRYPTOGRAPHY_DESIGN.md.

## Consequences
+ Post-quantum 1:1 today; scalable authenticated group membership. − Two protocols to integrate and audit.
− AGPL obligations for clients/server linking libsignal. − Groups lack a standard PQ suite (residual R-PQ-01).
If AGPL is rejected: MLS-only design, re-run threat model for 1:1 (loss of sealed sender/SPQR equivalents).
