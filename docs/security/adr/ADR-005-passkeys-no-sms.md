# ADR-005: Passkeys and device keys; no SMS-only authentication; recovery key instead of PIN-protected backups

Status: Proposed · 2026-11-28

## Decision
WebAuthn passkeys + per-device keys for login; usernames as the default handle; phone number optional and never a sole
factor; registration lock PIN with server-side attempt limits; 256-bit user-held recovery key for backups and account recovery.

## Rationale
SMS was the vector in the Twilio/Signal incident; without a secure-enclave PIN service (like Signal's SVR) a PIN-derived
backup key on a server we assume compromised is brute-forceable offline.

## Consequences
Users who lose all devices and the recovery key lose history (by design; explained in UI).
