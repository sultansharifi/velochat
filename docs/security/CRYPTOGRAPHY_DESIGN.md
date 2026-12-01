# Cryptographic Protocol Selection

Status: **Phase 0 decision record. Licence decision (§5) made by the owner on 2026-11-28: option 1, accept AGPL-3.0.**
Rule: no custom cryptographic primitives or protocols. We compose audited libraries only.

## 1. Requirements

E2EE by default for all private 1:1 and group content, media, calls and backups; forward
secrecy; post-compromise security; post-quantum protection against harvest-now-decrypt-later;
authenticated senders; detectable key substitution; multi-device; crypto agility; fail closed.

## 2. Candidates evaluated

| Option | What it provides | Licence | Maintenance / audits | Platforms | Verdict |
|---|---|---|---|---|---|
| **libsignal** (Signal) — PQXDH + Double Ratchet + **SPQR** ("Triple Ratchet", ML-KEM-768, announced by Signal 2 Oct 2025), sealed sender, safety numbers | 1:1 and small-group messaging with FS, PCS, PQ | **AGPL-3.0** | Actively maintained by Signal; protocol components have public academic analysis (PQXDH formal analysis, SPQR paper); used in production at very large scale | Rust core with official Java/Swift/Node bindings; no official browser build | **Selected for 1:1** (if licence accepted) |
| **OpenMLS** — RFC 9420 MLS | Groups with log-scale rekeying, FS, PCS, membership authenticated by protocol | MIT | Security audit by SRLabs (sponsored by Sovereign Tech Agency): 8 issues incl. 1 High, 7 fixed in 8.1 / 7.3 at time of report | Rust; WASM build exists but is not tested in CI | **Selected for groups** |
| mls-rs (AWS) — RFC 9420 | Same as above | Apache-2.0 / MIT | Conformance-tested; README states **no full third-party audit yet** | Rust, FFI/UniFFI, WASM, CryptoKit provider | Fallback for OpenMLS |
| Olm/Megolm (Matrix, vodozemac) | Double Ratchet + group sender keys | Apache-2.0 | Audited (vodozemac, 2022) | Rust | Rejected: Megolm lacks PCS within a session; no PQ |
| Telegram MTProto 2.0 | Custom protocol | — | Long history of academic attacks on design choices | — | Rejected (custom, not E2EE by default) |
| Build our own ratchet | — | — | — | — | **Forbidden** |

Sources: signal.org/blog/spqr (2025-10-02); github.com/openmls/openmls (MIT); github.com/awslabs/mls-rs
README ("has not yet received a full security audit"); OpenMLS audit announcement (SRLabs / Sovereign Tech Agency).
Exact library versions and the audit report PDF must be pinned and archived in Phase 1 before code depends on them.

## 3. Selected design

### 3.1 1:1 conversations — libsignal
* Session setup: **PQXDH** (X25519 + ML-KEM-1024 prekeys as implemented in libsignal).
* Ongoing: Double Ratchet + SPQR (Triple Ratchet) when the libsignal version in use enables it; record the actual version and enabled features in `SBOM` and here.
* **Sealed sender** to hide sender identity from the server for 1:1 delivery; delivery tokens limit who may send sealed messages to a user (anti-spam).
* Multi-device: each device is a separate libsignal identity/address; sender encrypts per recipient device ("client fan-out").
* **Safety numbers** shown in UI; mandatory warning + message hold on identity-key change for verified contacts.

### 3.2 Groups — MLS (RFC 9420) via OpenMLS
* Ciphersuite at launch: `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (mandatory-to-implement).
* **Post-quantum gap:** standardised PQ MLS ciphersuites are not finalised. Mitigation: track the IETF hybrid (X-Wing / ML-KEM) MLS ciphersuite work and switch via crypto agility (§4); groups are the main residual PQ risk until then. *Documented as residual risk R-PQ-01.*
* Server acts as **Delivery Service** only (ordering commits, fan-out). The **Authentication Service** is: device credentials signed by the account identity key, discoverable through key transparency.
* Admin roles are enforced twice: the server refuses commits from non-admins (availability/UX), and clients reject Add/Remove proposals not signed by a current admin according to the group's encrypted policy extension (integrity, survives a malicious server).
* New members get **no prior history** (MLS default). Membership changes produce a visible system message in every client.
* Two-member groups use libsignal, not MLS, to keep 1:1 semantics.

### 3.3 Media / attachments
AES-256-GCM with a fresh random key and 96-bit nonce per file; SHA-256 digest of the ciphertext travels in the E2EE message; chunked (e.g. 64 KiB) with per-chunk nonces derived per RFC 8452-style counters through the library (not hand-rolled) for streaming video. Library: RustCrypto `aes-gcm` or BoringSSL via libsignal's crypto crate — whichever libsignal already ships, to avoid adding another primitive provider.

### 3.4 Calls
WebRTC DTLS-SRTP hop-by-hop **plus** frame-level E2EE (LiveKit E2EE / insertable streams). Call keys are derived from the 1:1 session (libsignal) or the MLS group exporter secret, distributed only over E2EE messages, rotated on every join/leave. The SFU never receives keys. DTLS-SRTP to the SFU alone is **not** called E2EE anywhere in the UI.

### 3.5 Encrypted backups
Client exports local DB → encrypted with a key derived (HKDF) from a 256-bit **recovery key** → uploaded as opaque blob. No PIN-only backup (see SECURITY_ARCHITECTURE §3). Recovery key never leaves the device except as the user's printed/QR copy.

Implemented in `v2/crates/client-store/src/backup.rs` (2026-12-01):
- Recovery key: 32 random bytes, shown as 52 Crockford base32 characters in groups of 4 (case-insensitive; O read as 0, I/L as 1).
- Two keys by HKDF-SHA256 (no salt) with distinct labels: a SQLCipher page key for the inner database and an AES-256-GCM seal key.
- File: `"VCBK" | 0x01 | nonce(12) | AES-256-GCM(inner)`, the 5-byte header as associated data, random nonce per export. Maximum 64 MiB.
- Contents: identity key pair, contacts' identity keys, verified marks, non-disappearing history. Never: Double Ratchet sessions, prekeys, MLS state (restoring them would reuse keys), disappearing messages.
- Restore creates a new store with a new registration id; the device then registers fresh prekeys and starts new sessions.

### 3.6 Local storage
SQLCipher (AES-256) local database; DB key generated randomly and wrapped by the platform keystore (Android Keystore/StrongBox when present, iOS Keychain with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, Secure Enclave for wrapping where supported, DPAPI, macOS Keychain).

### 3.7 Key transparency
Account→identity-key mappings are published in an append-only verifiable log (e.g. a Merkle-tree-based design following the IETF KEYTRANS work / the approach Signal and WhatsApp have published). Phase 2 will evaluate an existing implementation; we do **not** design our own tree. Until it ships, protection against key substitution relies on safety numbers and key-change warnings (residual risk R-KT-01).

## 4. Crypto agility and downgrade protection
* Every envelope starts with `version (u16)` + `suite (u16)`; servers relay only, clients enforce a minimum version.
* A client never accepts a lower version than the highest it has seen from that peer (sticky upgrade); suites are negotiated through signed KeyPackages / prekey bundles, so a server cannot strip PQ prekeys without the client noticing (libsignal requires the Kyber/ML-KEM prekey in PQXDH-capable bundles — verify in Phase 2 tests).
* Algorithms can be rotated by shipping a new suite ID; old suites get a sunset date.

## 5. Owner decision (2026-11-28): libsignal licence — option 1 chosen
libsignal is **AGPL-3.0**. Using it means the client apps (and any server code that links it) must be distributed under AGPL-compatible terms with source available to users. Options:
1. **Accept AGPL** (recommended if the project can be open source): best-in-class PQ 1:1 security today.
2. **MLS for everything** (OpenMLS, MIT): one protocol, permissive licence, but no standard PQ suite yet and less field-proven for 1:1 UX (sealed sender, safety numbers would be built from MLS primitives by us — more design risk).
3. Commercial licence from Signal: not generally offered; not planned.

## 6. Prohibited (enforced by review checklist and CI grep rules)
Custom ciphers or ratchets; ECB; unauthenticated encryption; static IVs; `Math.random`/non-CSPRNG for keys; hard-coded keys; global shared keys; MD5/SHA-1 for security; RSA < 3072; disabling TLS validation; plaintext fallback for private chats.
