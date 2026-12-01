# Security Requirements Matrix

Status column values: **Designed** (specified in Phase 0 docs, no code) · **Not started**.
No requirement is "Implemented" or "Verified" yet. Standards references are chapter-level
(OWASP ASVS 5.0, MASVS 2.x, API Top 10 2023); map to exact requirement IDs in Phase 1.

| ID | Requirement | Standard ref | Phase | Verification | Status |
|---|---|---|---|---|---|
| **Crypto** |||||
| SR-C01 | All private 1:1 content E2EE via libsignal (PQXDH + Double Ratchet/SPQR) | ASVS V11; MASVS-CRYPTO | 2 | Protocol tests, crypto audit | Designed |
| SR-C02 | Group content E2EE via MLS RFC 9420 | ASVS V11 | 2 | RFC test vectors, audit | Designed |
| SR-C03 | Send fails closed if encryption/verification fails; no plaintext fallback code path | ASVS V11 | 2 | Fault injection | Designed |
| SR-C04 | Identity-key change → warning; verified contacts → messages held until re-verified | MASVS-CRYPTO | 2 | UI + integration tests | Designed |
| SR-C05 | Envelope version/suite fields; no downgrade below highest seen | ASVS V11 | 2 | Downgrade tests | Designed |
| SR-C06 | CSPRNG only (OS RNG via library); lint bans non-CSPRNG in crypto paths | ASVS V11 | 1 | CI rule | Designed |
| SR-C07 | Attachments encrypted client-side AES-256-GCM, digest verified before decode | ASVS V11/V5 | 2 | Tests | Designed |
| SR-C08 | Calls use frame-level E2EE; SFU never receives keys | ASVS V11 | 4 | Packet capture on SFU shows ciphertext frames | **Implemented (key schedule + LiveKit E2EE):** frame keys from MLS exporter / 1:1 offer via `crates/call-keys`, never sent to server or SFU; browser test through a real LiveKit: camera, microphone and screen share; a participant with the wrong key and one with no E2EE (what the SFU forwards) get no picture and no tone, while an unencrypted control does. Packet capture on a production SFU host still open |
| SR-C09 | Backups encrypted with 256-bit user recovery key; server cannot decrypt | ASVS V11 | 3 | Restore test without key fails | Client and server storage implemented and tested (b01–b05, s10) |
| **Keys** |||||
| SR-K01 | Device private keys non-exportable where OS supports; local DB key wrapped by keystore | MASVS-STORAGE | 2 | MASTG tests | Store side done (`KeyVault`, tests v01–v06); platform plugins with the apps |
| SR-K02 | Server operational secrets in SOPS/Vault; none in repo, images or logs | ASVS V13 | 1 | gitleaks, image scan | Designed |
| SR-K03 | User message keys and server keys strictly separate | ASVS V11 | 1 | Architecture review | Designed |
| SR-K04 | Prekey rotation (signed prekey ≤ 30 d), one-time prekey replenishment | — | 2 | Tests | Designed |
| **AuthN / sessions** |||||
| SR-A01 | Passkeys (WebAuthn) as primary login; no SMS-only path | ASVS V6; NIST 800-63B | 1 | Integration tests | **Implemented in v2** (migration 0004 + `passkey_api`: webauthn-rs 0.6, user verification required, server-side single-use ceremonies; no password, SMS or email path exists). End-to-end test with a Chromium virtual authenticator passes |
| SR-A02 | Registration lock with attempt limits | ASVS V6 | 1 | Brute-force test | Designed |
| SR-A03 | Access token ≤ 15 min; refresh rotation + reuse detection; device-bound | ASVS V7 | 1 | Replay test | **Partly implemented** (v2 migration 0002 + session API: 15-min opaque tokens, hashed at rest, rotation, reuse revokes family; replay tests pass). Device-key proof-of-possession on refresh added in migration 0003 (Ed25519 `verify_strict`, ±120 s timestamp, fails closed without a key) |
| SR-A04 | Uniform responses for existing/non-existing accounts | ASVS V6; API2 | 1 | Enumeration test | Designed |
| SR-A05 | Argon2id for any password/PIN hash (≥ 64 MiB, t ≥ 3) | ASVS V6 | 1 | Unit test of params | Designed |
| SR-A06 | Log-out-all-devices and per-device revoke | ASVS V7 | 1 | Tests | Designed |
| **Multi-device** |||||
| SR-D01 | Linking only from existing device with fingerprint + biometric/PIN, QR single-use ≤ 60 s | MASVS-AUTH | 1 | E2E tests | Designed |
| SR-D02 | All devices notified on new link / re-registration | — | 1 | Tests | Designed |
| SR-D03 | Device removal revokes tokens and triggers MLS remove | — | 2 | Tests | Designed |
| **API** |||||
| SR-P01 | Deny-by-default object-level authorisation in every handler (BOLA/IDOR) | API1; ASVS V8 | 1 | Generated authz matrix tests | Designed |
| SR-P02 | Schema validation of every request; explicit DTOs (no mass assignment) | API3/API6; ASVS V2 | 1 | Fuzz + negative tests | Designed |
| SR-P03 | Body size, rate, pagination and timeout limits on REST and WebSocket | API4 | 1 | Load + abuse tests | Designed |
| SR-P04 | Parameterised SQL only | ASVS V1 | 1 | CI lint, SAST | Designed |
| SR-P05 | No server-side URL fetching from user input (SSRF) | API7 | 1 | Code review | Designed |
| SR-P06 | WebSocket authenticated at upgrade, per-message authz, idle timeout | ASVS V4 | 1 | Tests | Designed |
| **Data / privacy** |||||
| SR-V01 | No plaintext content, previews, or sender of 1:1 messages stored server-side | GDPR Art. 5(1)(c) | 1–2 | DB-dump exercise | Designed |
| SR-V02 | Undelivered envelopes expire after 30 days | — | 1 | Purge job test | Designed |
| SR-V03 | Logs: allow-list fields, no content/tokens/codes/keys, IP truncated, ≤ 14-day retention | ASVS V16 | 1 | Log review test | Designed |
| SR-V04 | Phone/email never shown to non-contacts; username-first discovery | — | 3 | Tests | Username discovery implemented and tested (UL01–UL13, s12); no phone/email stored |
| SR-V05 | Push payloads content-free | MASVS-PRIVACY | 2 | Payload inspection | Designed |
| SR-V06 | Account deletion + data export | GDPR Art. 15/17 | 3 | Tests | Deletion and export implemented and tested (AD01–AD14, s11; EX01–EX08, s13) |
| **Storage** |||||
| SR-S01 | Private bucket, random IDs, signed URLs ≤ 5 min, quotas | ASVS V5 | 1 | External access test | Designed |
| SR-S02 | Received files: real type detection, size limits, no auto-open, sandboxed decode, EXIF strip default | MASVS-PLATFORM | 2 | Malicious-file corpus | Designed |
| **Infra** |||||
| SR-I01 | Only 443 + TURN/LiveKit ports public; DB/storage admin never public | CIS | 1 | External scan | Designed |
| SR-I02 | SSH keys only, no root login, access via bastion/VPN with hardware keys | CIS | 1 | Config test | Designed |
| SR-I03 | Unattended security updates, CIS L1 hardening, auditd | CIS | 1 | Lynis/CIS scan | Designed |
| SR-I04 | Containers: non-root, read-only FS, resource limits, no privileged | CIS Docker | 1 | Trivy/Dockle | Designed |
| SR-I05 | TLS 1.3 (1.2 only if required), HSTS | ASVS V12 | 1 | testssl.sh | Designed |
| **Supply chain** |||||
| SR-SC01 | Pinned dependencies + lockfiles; `cargo-deny`/`osv-scanner` gate | SSDF PW.4 | 1 | CI | Designed |
| SR-SC02 | SBOM (CycloneDX) per release | SSDF | 1 | CI artifact | Designed |
| SR-SC03 | Signed builds + provenance (Sigstore, SLSA L2+) | SSDF PS.2 | 1 | Verify step | Designed |
| SR-SC04 | Protected main, mandatory review, SHA-pinned CI actions, secret scanning | SSDF PO.3 | 1 | Repo settings audit | Designed |
| **Operations** |||||
| SR-O01 | Hash-chained audit log of privileged actions, off-site copy | ASVS V16 | 1 | Tamper test | Designed |
| SR-O02 | JIT admin access, 2-person approval for prod deploy & secret access | ISO 27001 A.8.2 | 1 | Process audit | Designed |
| SR-O03 | Encrypted off-site backups with object lock; quarterly restore test | ISO 27001 A.8.13 | 1 | Restore drill | Designed |
| SR-O04 | Incident response plan + runbooks; vulnerability disclosure policy (`SECURITY.md`) | NIST CSF RS | 1 | Tabletop | Designed |
| **Abuse** |||||
| SR-B01 | Message requests from unknown senders; block/report/mute; invitation controls | — | 3 | Tests | Designed |
| SR-B02 | Reports contain only content the reporter selects | — | 3 | Tests | Designed |
