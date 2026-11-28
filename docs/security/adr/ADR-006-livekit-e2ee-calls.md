# ADR-006: Calls via self-hosted LiveKit SFU + coturn with frame-level E2EE

Status: Proposed · 2026-11-28 (implemented in Phase 4)

## Decision
1:1 calls may be peer-to-peer or relay-only (default relay for non-contacts, to hide IPs); group calls through LiveKit.
Frame keys from libsignal session / MLS exporter, rotated on membership change, never sent to the SFU.
TURN credentials are short-lived and issued by the server (fixes legacy F-07).

## Consequences
Bandwidth cost on media-1 for relayed calls; LiveKit's E2EE mode and SDK behaviour must be verified in Phase 4 before any E2EE claim in the UI.
