# Security Architecture

Status: **Phase 0 design.** Nothing here is implemented or verified yet.

## 1. Security architecture diagram

```mermaid
flowchart TB
  subgraph DEV["Device trust zone"]
    UI[UI layer]
    CORE[Rust core: libsignal + OpenMLS<br/>crypto-agile envelope v1]
    KS[(OS keystore<br/>Android Keystore/StrongBox<br/>iOS Keychain/Secure Enclave<br/>DPAPI / macOS Keychain)]
    LDB[(Local DB<br/>SQLCipher, key wrapped by keystore)]
    UI --> CORE --> KS
    CORE --> LDB
  end

  subgraph SRV["Server zone — sees ciphertext + minimal metadata"]
    EDGE[Caddy: TLS 1.3, HSTS, rate limit, body limits]
    AUTHN[AuthN: WebAuthn passkeys<br/>device-bound tokens, 15-min access]
    AUTHZ[AuthZ: server-side policy per module<br/>deny by default]
    QUEUE[Delivery queue<br/>opaque envelopes, TTL 30d]
    KT[Key transparency log<br/>append-only, signed tree heads]
    AUD[Hash-chained audit log]
    EDGE --> AUTHN --> AUTHZ --> QUEUE
    AUTHZ --> KT
    AUTHZ --> AUD
  end

  subgraph DATA["Data zone — private network, no public IP"]
    PG[(PostgreSQL<br/>roles: app_rw, app_ro, migrator, auditor)]
    OBJ[(Object storage<br/>ciphertext only)]
    VAULT[(Secrets: SOPS+age / Vault<br/>server operational keys only)]
  end

  subgraph OPS["Operations zone"]
    ADM[Admins: hardware keys, JIT SSH via bastion/Tailscale]
    CI[CI: signed builds, SBOM, SAST, secret scan]
    MON[Wazuh / Prometheus / Grafana<br/>no content, no tokens in logs]
  end

  CORE == "E2EE envelopes over TLS" ==> EDGE
  QUEUE --> PG
  CORE -. "signed URL, ciphertext" .-> OBJ
  AUTHZ --> VAULT
  ADM --> SRV
  CI --> SRV
  SRV --> MON
```

**Key separation:** user message keys exist only in device zones. Server operational keys
(TLS, DB, token-signing, KT signing) live in the secrets store and can never decrypt user
content. Compromise of the server zone or data zone yields ciphertext, public keys and
the metadata listed in §4 — not messages, media or call audio/video.

## 2. Zero-access properties (target, with how they will be verified)

| Property | Mechanism | Verification (Phase 5) |
|---|---|---|
| Server cannot read private messages | libsignal / MLS on device | DB-dump exercise: attacker gets full DB + object store, must recover zero plaintext |
| Server cannot silently swap keys | Safety numbers, key-change warnings, key transparency log, clients verify KT inclusion | Malicious-server test harness substitutes a key; client must block/alert |
| No master key / backdoor | No escrow code path; reviewed in crypto audit | Code review + audit |
| Encryption failure never downgrades to plaintext | Envelope has no plaintext mode for private chats; send fails closed | Fault-injection tests |
| Admin panel cannot show content | Admin module has no access to queue payloads (DB role lacks SELECT on `envelopes.payload`) | DB privilege tests |
| Removed member loses future access | MLS Remove commit → new epoch | Protocol tests |

## 3. Authentication and account security

* **Primary:** passkeys (WebAuthn/FIDO2) bound to the device, plus a per-device Ed25519 identity used to sign requests.
* **No SMS as sole factor.** Phone number is optional and only for discovery if the user opts in. Username is the default contact handle.
* **Registration lock:** a user-chosen PIN gate on re-registration; server enforces attempt limits and lockout. Because we have no secure enclave service, the PIN is **not** used to protect backups (low-entropy PIN + server we must assume compromised = offline brute force).
* **Recovery:** a 256-bit recovery key shown once (printable/QR). Recovers the account identity and the user's encrypted backup; without it, history is not recoverable — by design.
* **Sessions:** 15-minute access tokens, rotating refresh tokens bound to device key (proof-of-possession), reuse detection revokes the whole device session family; "log out all devices" kills all families.
* **Passwords** (only if a later feature needs them): Argon2id, m=64 MiB, t=3, p=1 minimum, tuned to ≥250 ms on server hardware.
* **Enumeration resistance:** sign-up/login/recovery responses identical whether the account exists or not; constant-time-ish handling; rate limits per IP, per account, per device.

## 4. Metadata the server WILL see (honest list)

| Metadata | Why it is needed | Reduction |
|---|---|---|
| Client IP | TCP | Not logged with account ID; security logs keep truncated IP for ≤14 days |
| Recipient device ID of each envelope | Routing | Sealed sender hides **sender** from server for 1:1 |
| Envelope size and time | Delivery | Padding to size buckets; no timing obfuscation at stage 1 |
| Group IDs and member count | MLS delivery service | Group names/avatars encrypted inside MLS |
| Account creation date, last connection day | Abuse, retention | Day granularity only |
| Push tokens | Wake-ups | Push payload contains no content or sender |

Traffic analysis by a global network observer is **out of scope** for guarantees; we document it.

## 5. Multi-device

* New device links only via QR scan **from an existing device** that shows the new device's fingerprint and requires local biometric/PIN, or via full recovery with the recovery key (which triggers alerts on all devices and a 24-hour notice window before the new device sees new group invitations).
* QR payload is single-use, expires in 60 s, includes an ephemeral key; linking UI warns explicitly "Only scan codes you generated yourself" (mitigates the 2025 QR-linking phishing campaigns).
* Each device has its own libsignal identity and its own MLS leaf. Removing a device: server revokes tokens, contacts' clients drop the device's sessions, MLS Remove commits are issued. Already-delivered data on that device cannot be remotely erased — the UI says so.

## 6. Defense-in-depth layers for files

Client-side AES-256-GCM per file (key in the E2EE message) → private bucket, random 128-bit IDs, signed URLs valid ≤5 min → per-user quotas and size limits → receiving client parses media in a sandboxed decoder process / platform decoders only, no auto-open of documents, EXIF stripping on by default, compressed-archive bomb limits.

## 7. Related documents

[THREAT_MODEL.md](THREAT_MODEL.md) · [CRYPTOGRAPHY_DESIGN.md](CRYPTOGRAPHY_DESIGN.md) ·
[SECURITY_REQUIREMENTS.md](SECURITY_REQUIREMENTS.md) · [HISTORICAL_INCIDENT_MATRIX.md](HISTORICAL_INCIDENT_MATRIX.md)
