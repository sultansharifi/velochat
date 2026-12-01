# Velochat v2 — secure foundation (Phase 1)

Rebuild of Velochat to the design in [`../docs/security/`](../docs/security/README.md).
Licence: **AGPL-3.0-only** ([LICENSE](LICENSE), ADR-003).

> **Status:** foundation plus passkey sign-up/sign-in and sessions. There is no messaging
> or end-to-end cryptography in this code yet. Nothing here is end-to-end encrypted, and it must not be described as
> such until Phase 2 exit criteria pass with evidence.

## What is here

| Path | Contents |
|---|---|
| `crates/server` | Rust (axum/tokio) API skeleton with a hardened HTTP stack: body-size limit, request timeout, per-IP token-bucket rate limit (bounded memory, fails closed), `X-Forwarded-For` only from configured proxies, security headers (HSTS, CSP `default-src 'none'`, nosniff, DENY, no-referrer, no-store, CORP), request IDs, JSON errors, panic catching, content-free structured logs. |
| `db/migrations/0001_foundation.sql` | Trust-zoned PostgreSQL schemas (`identity`, `devices`, `keys`, `delivery`, `media`, `audit`), one least-privilege role per module, opaque envelopes with no sender/preview column and a 30-day TTL cap, once-only one-time-prekey claiming, append-only hash-chained audit log. |
| `db/migrations/0002_sessions.sql` | Session tokens (SR-A03): 15-minute opaque access tokens, single-use rotating refresh tokens, a replayed refresh token revokes the whole device session, only SHA-256 hashes stored, log out / log out all devices. |
| `crates/server/src/session_api.rs` | `POST /v1/session/refresh`, `GET /v1/session`, `POST /v1/session/logout`, `POST /v1/session/logout-all`. Every token failure is the same `401 invalid_token`. |
| `db/migrations/0003_device_auth_key.sql` + `src/pop.rs` | Device-bound refresh: each device registers an Ed25519 auth key; `POST /v1/session/refresh` needs `{refresh_token, timestamp, signature}` where the signature covers `"velochat-refresh-v1\0" ‖ SHA-256(token) ‖ timestamp`. A stolen refresh token alone cannot be used. |
| `db/migrations/0004_passkeys.sql` + `src/passkey_api.rs` | Passkey (WebAuthn, webauthn-rs 0.6) sign-up and sign-in, no password/email/phone. `POST /v1/register/{start,finish}` creates account + passkey + first device + session in one transaction; `POST /v1/login/{start,finish}` registers a new device with the same passkey. User verification is required, ceremony state stays on the server (single use, 5 min), every failure is `401 invalid_token`. Each finish also registers the device's public identity key and Ed25519 auth key. |
| `db/migrations/0005_prekey_directory.sql` + `src/keys_api.rs` | Prekey directory for libsignal (Phase 2): `PUT /v1/keys` (signed prekey, Kyber last-resort, up to 100 EC and 20 Kyber one-time prekeys per request, 200 per device), `GET /v1/keys/count`, `GET /v1/keys/bundles/{account_id}` (one bundle per active device; one-time keys are claimed exactly once). Runs on a separate pool as `keys_svc`. Clients verify prekey signatures. |
| `db/migrations/0006_message_delivery.sql` + `src/delivery_api.rs` | Store-and-forward delivery of opaque envelopes (Phase 2): `POST /v1/messages` (one envelope per active recipient device, at most 16; a wrong device set is answered 409 with `missing_devices`/`extra_devices` and nothing is stored; idempotent retries; 5000 pending per device), `GET /v1/messages` (oldest 100), `POST /v1/messages/ack`. No sender is stored. Runs on a separate pool as `delivery_svc`. |
| `db/migrations/0007_device_numbers.sql` + `src/sender_cert.rs` | Sealed sender (Phase 2): every device gets a libsignal device number 1..=127 within its account (bundles return `device_number`), and `GET /v1/certificate/sender` issues a 24-hour libsignal sender certificate for the calling device, signed by the server certificate. Recipients verify it against the trust root built into the apps. `velochat-certgen` creates the trust root and server certificate offline. |
| `db/migrations/0008_unidentified_delivery.sql` | Unidentified delivery (Phase 2): `PUT /v1/messages/access-key` stores the SHA-256 of the account's 16-byte unidentified access key; `POST /v1/messages/unidentified` takes a sealed-sender send with no account credentials, authorised by the `unidentified-access-key` header. A bearer token on that route is refused; a wrong key and an unknown account give the same 401. |
| `db/migrations/0009_mls_directory.sql` + `src/mls_api.rs` | MLS KeyPackage directory for groups (Phase 2): `PUT /v1/mls/keys` (the device's Ed25519 MLS signature key signed by its libsignal identity key, a last-resort KeyPackage and up to 50 one-time KeyPackages, 100 per device), `GET /v1/mls/keys/count`, `GET /v1/mls/key-packages/{account_id}` (one per active device, claimed once). Clients verify identity key → MLS key → KeyPackage → credential before adding a member, so the server cannot insert itself into a group. Group messages are ordinary envelopes. |
| `db/migrations/0010_group_delivery.sql` + group routes in `src/delivery_api.rs` | MLS group delivery and commit ordering (Phase 2): `POST /v1/groups` registers a group id with the SHA-256 of its epoch-0 token. `POST /v1/groups/{id}/messages` takes no account credentials, only the `group-token` header (a 32-byte MLS exporter secret, label `velochat-ds-token`), so the server does not learn which member wrote. A commit carries its epoch and the hash of the next epoch's token; the first commit for an epoch wins and later ones get `409 stale_epoch`. One MLS message fans out to every listed device of every member account; any device mismatch refuses the whole send and leaves the epoch unchanged. |
| `db/migrations/0011_profiles.sql` + `src/profile_api.rs` | Encrypted profiles from zkgroup profile keys (Phase 2): `PUT /v1/profile` stores the profile key version, the zkgroup commitment (checked to decode) and AES-256-GCM ciphertexts of name, about and emoji, padded to fixed sizes. `GET /v1/profile/{account_id}/{version}` needs no account: the version can only be computed with the profile key, which contacts get inside end-to-end encrypted messages. The same key derives the unidentified access key. Rotating the key replaces the profile and cuts off old holders. |
| `crates/attachment` + `src/attachments.rs` | Encrypted attachments (Phase 2): the client pads each file to a 5% size bucket and encrypts it with AES-256-GCM under its own random key; key, SHA-256 digest of the blob and real size travel inside the end-to-end encrypted message. `POST /v1/attachments` (bearer, up to 25 MiB of plaintext, only padded sizes accepted) stores the blob as a file named by a random 128-bit id, with no database row and no record of the uploader. `GET /v1/attachments/{id}` needs no account. Blobs are deleted after 30 days (hourly sweep and on read). |
| `db/migrations/0012_push_tokens.sql` + `src/push.rs`, `src/push_api.rs` | Content-free push wake-ups (Phase 2): `PUT /v1/push` registers the device's FCM or APNs token (one per device; a token moved to a new device leaves the old one), `DELETE /v1/push` turns wake-ups off. After every successful delivery (1:1, sealed sender, group) the recipient devices are woken in the background with a constant marker only: no sender, text, conversation or count. Tokens the provider reports dead are dropped. FCM uses a service-account JWT (RS256) exchanged for an OAuth token; APNs uses a `.p8` ES256 token. Owner setup: `docs/security/PUSH_SETUP.md`. |
| `src/backups.rs` | Encrypted backup storage (Phase 3): `PUT /v1/backup` stores the account's backup (sealed by the client under the user's recovery key; the server checks only the `VCBK` header and the 64 MiB limit), `GET` fetches it on a new device of the same account, `DELETE` removes it. One file per account, mode 0600, replaced atomically; deleted after `VELOCHAT_BACKUP_TTL_DAYS` without refresh. |
| `db/migrations/0013_account_deletion.sql` + `src/passkey_api.rs` | Account deletion (Phase 3): `POST /v1/account/delete/start` then `/finish` with a fresh passkey assertion (a session token alone is not enough). One hard delete of the account row cascades to passkeys, devices, sessions, prekeys, MLS key packages, queued envelopes, access key, profile and push tokens; the server then removes the backup. The audit log keeps only the random account id and the event. The username becomes free. |
| `db/migrations/0014_username_lookup.sql` + `src/discovery_api.rs` | Username discovery (Phase 3): `GET /v1/username/{name}` (bearer) resolves an exact, case-insensitive username to an account id only. Every well-formed lookup, hit or miss, counts against the caller's quota of 30 per hour and 100 per day (429 beyond); malformed names answer 404 without a database query. |
| `db/migrations/0015_data_export.sql` + `src/account_api.rs` | Data export (Phase 3): `GET /v1/account/export` (bearer) returns one JSON document with everything the server stores that names the account or its devices (username, passkey ids, devices and their public keys, prekey counts, sessions, profile ciphertext, push platform, lookup quota, security events) and the backup's size and time. Token hashes, push tokens and the access-key hash are reported as present, never copied; queued messages are counted, not exported. |
| `src/calls.rs` + `deploy/turnserver.conf` | TURN credentials for calls (Phase 4, fixes legacy F-07): `POST /v1/calls/turn` (bearer) returns coturn credentials that expire after 10 minutes (`username = expiry:random`, `credential = HMAC-SHA1(shared secret, username)`, coturn's `use-auth-secret` scheme). The username names no account or device, only `turn:`/`turns:` URIs are accepted, and the reply tells clients to use the relay only, so peers never see each other's IP. The coturn config refuses relaying to private and loopback addresses and logs nothing. Tested against a real coturn in CI. |
| `src/call_rooms.rs` + `deploy/livekit.yaml` | Group call rooms on LiveKit (Phase 4): `POST /v1/calls/join` (bearer) `{call_secret}` returns the LiveKit URL and a 2-minute HS256 join token. The room is `base64url(SHA-256("velochat-call-room-v1\0" ‖ call_secret))`, where the 32-byte call secret is an MLS exporter secret (groups) or a random value sent in the encrypted call offer (1:1), so only members can name the room; the server stores nothing about calls. The token grants join/publish/subscribe for that one room under a random identity, no admin, create, list or record rights. The LiveKit config has no TURN, webhooks, recording or third-party STUN, and logs at warn. Tested against a real LiveKit 1.13.11 in CI. |
| `crates/call-keys` | Call key schedule (Phase 4, SR-C08): a 32-byte call root (MLS exporter secret, label `velochat-call`, for groups; random and sent in the encrypted offer for 1:1) gives, with HKDF-SHA256, a **join secret** (sent to `/v1/calls/join`) and a **frame key** (given to LiveKit's E2EE key provider, never sent anywhere). In group calls the frame key follows the MLS epoch, so a removed member cannot decrypt frames sent after the commit. |
| `tests/calls-e2ee/` | Real end-to-end call encryption test: headless Chromium participants join real LiveKit rooms using livekit-client 2.24.1 E2EE; the frame key comes from the same schedule (pinned to the Rust vectors). The publisher sends camera, microphone and a screen share. The participant with the key sees the picture and hears the tone; one with another key, and one with no E2EE at all (the SFU's own view), get the media but no picture and no tone; an unencrypted control room shows the measurement works. |
| `db/migrations/0016_channels.sql` + `src/channels.rs`, `src/channels_api.rs` | Public channels with moderation (Phase 4). **Not end-to-end encrypted**: posts are stored in the clear and every channel and post object in the API carries `"e2ee": false` for the apps to label. Admins publish (200 posts per channel per day), signed-in accounts read with keyset paging; the server stores no followers, no readers and no author per post. Reports are a reason category only (once per post, 50 per day). Instance moderators (added by the operator in SQL, never via the API) see grouped open reports without reporter ids, remove posts or suspend channels; every decision is in the audit log. Non-moderators get 404 on moderation routes. Owner account deleted means its channels go too. Runs on its own pool as `channels_svc`; the data export includes administered channels and the report count. |
| `db/migrations/0017_communities.sql` + the same modules | Communities: public groups of channels (Phase 4), also **not end-to-end encrypted** and labelled `"e2ee": false`. One owner per community (5 per account) and no member list. The owner lists only channels it also owns (50 per community, a channel in at most one community); the community or channel owner takes a channel out. Suspended channels drop out of the list; moderators suspend whole communities (audited, 404 for everyone else). Deleting the owner's account deletes its communities, not the channels. The export lists owned communities. |
| `load/` | Load test (Phase 5, gate G9): `PGURL=... load/run.sh` starts a release server with production settings (least-privilege roles, 120 requests per minute per client address, trusted proxy) on a throwaway database and drives it with 3,000 virtual users, each with its own address, sending 1 KiB messages and fetching and acknowledging its queue. Fails on more than 0.1 % errors, p95 above 300 ms, p99 above 1 s, any lost or duplicated message, or a rate limit that no longer answers 429. `load/restore-drill.sh` is the restore drill: a database under load is backed up with `pg_dump -Fc` and a checksum, restored into a new database, and checked for equal row counts, an intact audit hash chain, unchanged role privileges, and a server on the restored copy that accepts the users' old sessions and hands out exactly the messages that were queued. |
| `fuzz/`, `crates/client-store/fuzz/` | Coverage-guided fuzzing (Phase 5, cargo-fuzz on nightly): attachment decryption with forged blobs and secrets (and tampering of genuine ones), the `X-Forwarded-For` client-IP rule, bearer tokens, proof-of-possession signatures and call roots, the whole HTTP router with arbitrary requests (no response may be 500), and recovery-key parsing. CI runs each target for 60 s on every change. |
| `crates/client-store` (own workspace) | Encrypted on-device store for clients (Phase 2): libsignal identity keys, sessions and prekeys, OpenMLS group state, message history (with disappearing messages), safety-number verification state, message requests and blocking, and encrypted backups under a 256-bit recovery key, in SQLCipher, keyed by a random 32-byte key from the platform keystore. Every page encrypted and authenticated; state survives restarts; wrong key and modified files refused. See its README. |
| `deploy/Caddyfile` | Edge: automatic TLS (1.2/1.3), HSTS, only `/v1/*` and `/healthz` exposed, 64 KB body limit (25.6 MB for attachments), slow-client timeouts, `X-Forwarded-For` overwritten with the real client IP, access log without query strings or headers, admin API on a local socket only. Validated in CI. |
| `tests/e2e/` | Real end-to-end passkey test: Chromium with a virtual WebAuthn authenticator → server → throwaway PostgreSQL as `auth_svc`. |
| `db/tests/` | SQL tests for every privilege boundary and constraint above. |
| `deny.toml` | cargo-deny policy: RustSec advisories, licence allow-list, banned crates, crates.io only. |

## Run the checks

```sh
cd v2
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
VELOCHAT_TEST_DATABASE_URL=postgresql://postgres@localhost:5432/postgres \
  cargo test --locked -- --ignored               # DB-backed session tests, disposable PG only
cargo deny --locked check                       # needs: cargo install --locked cargo-deny
PGURL=postgresql://postgres@localhost:5432/postgres db/tests/run.sh   # disposable PG 16 only
PGURL=postgresql://postgres@localhost:5432/postgres tests/e2e/run.sh  # needs node + playwright
```

`db/tests/run.sh` creates and drops its own database. Never point it at production.

## Configuration (environment)

| Variable | Default | Range |
|---|---|---|
| `VELOCHAT_BIND` | `127.0.0.1:8080` | socket address |
| `VELOCHAT_MAX_BODY_BYTES` | `65536` | 1 KiB – 10 MiB |
| `VELOCHAT_REQUEST_TIMEOUT_SECS` | `10` | 1 – 120 |
| `VELOCHAT_RATE_LIMIT_PER_MINUTE` | `120` | 1 – 100000 |
| `VELOCHAT_TRUSTED_PROXIES` | empty | comma-separated IPs |
| `VELOCHAT_DATABASE_URL` | unset (session routes answer 503) | `postgres://` URL; never logged |
| `VELOCHAT_DB_ROLE` | unset | role to `SET ROLE` to after connecting, e.g. `auth_svc` |
| `VELOCHAT_RP_ID` | unset (passkey routes answer 503) | passkey domain, e.g. `chat.example.org`; must equal or be a parent of the origin's host |
| `VELOCHAT_KEYS_DB_ROLE` | unset | role for the prekey directory pool, e.g. `keys_svc` |
| `VELOCHAT_DELIVERY_DB_ROLE` | unset | role for the message delivery pool, e.g. `delivery_svc` |
| `VELOCHAT_CHANNELS_DB_ROLE` | unset | role for the public channels pool, e.g. `channels_svc` |
| `VELOCHAT_SERVER_CERTIFICATE` | unset | sealed-sender server certificate (base64url, from `velochat-certgen`); set together with the next one |
| `VELOCHAT_SENDER_CERT_KEY` | unset | **secret**: the server certificate's private key (base64url). Without both, the certificate route answers 503 |
| `VELOCHAT_ALLOWED_ORIGINS` | empty (no cross-origin access) | comma-separated exact web origins allowed to call the API from a browser, e.g. `https://sultansharifi.github.io`; no wildcards, https only (http for localhost) |
| `VELOCHAT_ATTACHMENT_DIR` | unset (attachment routes answer 503) | absolute path of a directory only the server user can read, e.g. `/var/lib/velochat/attachments` (created with mode 0700) |
| `VELOCHAT_ATTACHMENT_TTL_DAYS` | `30` | 1 – 90 |
| `VELOCHAT_BACKUP_DIR` | unset (backup routes answer 503) | absolute path of a directory only the server user can read, e.g. `/var/lib/velochat/backups` (created with mode 0700) |
| `VELOCHAT_BACKUP_TTL_DAYS` | `90` | 7 – 365; a backup the app stops refreshing is deleted after this |
| `VELOCHAT_FCM_SERVICE_ACCOUNT_FILE` | unset (Android devices not woken) | absolute path of the Google service-account JSON (**secret file**, mode 0600) |
| `VELOCHAT_APNS_KEY_FILE` | unset (iOS devices not woken) | absolute path of the APNs `.p8` key (**secret file**, mode 0600); set together with the next three |
| `VELOCHAT_APNS_KEY_ID` / `VELOCHAT_APNS_TEAM_ID` | unset | 10-character ids from the Apple developer account |
| `VELOCHAT_APNS_TOPIC` | unset | the iOS bundle id, e.g. `org.velochat.app` |
| `VELOCHAT_APNS_SANDBOX` | `false` | `true` for development builds |
| `VELOCHAT_TURN_URIS` | unset (`/v1/calls/turn` answers 503) | comma-separated `turn:`/`turns:` URIs of the relay, e.g. `turns:media.example.org:5349?transport=tcp`; `stun:` is refused |
| `VELOCHAT_TURN_SECRET` | unset | **secret**: coturn's `static-auth-secret`, at least 32 characters; set together with `VELOCHAT_TURN_URIS` |
| `VELOCHAT_TURN_TTL_SECS` | `600` | 60 – 86400; how long one credential is accepted |
| `VELOCHAT_LIVEKIT_URL` | unset (`/v1/calls/join` answers 503) | `wss://` URL clients connect to, e.g. `wss://media.example.org` (`ws://` only for localhost) |
| `VELOCHAT_LIVEKIT_API_KEY` | unset | the key id in LiveKit's `LIVEKIT_KEYS`; set together with the URL and secret |
| `VELOCHAT_LIVEKIT_API_SECRET` | unset | **secret**: the matching LiveKit API secret, at least 32 characters |
| `VELOCHAT_RP_ORIGIN` | unset | exact web origin, e.g. `https://chat.example.org` (`http` only for localhost); set together with `VELOCHAT_RP_ID` |

Invalid values stop the server at start-up (exit code 2) rather than falling back.

## Not done yet (Phase 1 backlog)

Linking an extra device from an existing one (QR, without the passkey), adding/removing passkeys,
registration lock (SR-A02), IaC and host hardening, SOPS secrets, SAST, gitleaks,
SBOM and signed builds in CI, and the libsignal/OpenMLS spike.
