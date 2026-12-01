# ADR-006: Calls via self-hosted LiveKit SFU + coturn with frame-level E2EE

Status: Proposed · 2026-11-28 (implemented in Phase 4)

## Decision
1:1 calls may be peer-to-peer or relay-only (default relay for non-contacts, to hide IPs); group calls through LiveKit.
Frame keys from libsignal session / MLS exporter, rotated on membership change, never sent to the SFU.
Room access: implemented 2026-12-01 as `POST /v1/calls/join`; the room name is a hash of a 32-byte call secret only members have (MLS exporter label `velochat-call`, or random in the encrypted 1:1 offer), tokens last 2 minutes with a random identity, and the server keeps no call records.
TURN credentials are short-lived and issued by the server (fixes legacy F-07). Implemented 2026-12-01: `POST /v1/calls/turn`, coturn `use-auth-secret`, 10-minute credentials, `deploy/turnserver.conf`.

## Consequences
Bandwidth cost on media-1 for relayed calls; LiveKit's E2EE mode and SDK behaviour must be verified in Phase 4 before any E2EE claim in the UI.
