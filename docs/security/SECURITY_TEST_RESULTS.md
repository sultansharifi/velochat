# Security Test Results

Only tests that were actually executed are listed. Environment: cloud Linux container, Node 20/npm, PostgreSQL 16.15, 2026-11-28.

## Phase 0 — tests run against the **current** Velochat code (commit `80fcecb`)

| Test | Command / harness | Result |
|---|---|---|
| Install | `npm ci` | Pass |
| Lint | `npm run lint` | Pass (0 errors, quiet mode) |
| Type check | `npm run typecheck` | Pass |
| Build | `npm run build` | Pass (warning: chunk > 500 kB) |
| Dependency audit (prod) | `npm audit --omit=dev` | **Fail: 8 advisories (4 high, 4 moderate)** — moment, nanoid, postcss, postcss-selector-parser, react-router, react-router-dom, source-map-js, zod |
| RLS authorisation harness | `PGURL=… BASELINE_ONLY=1 security/rls-audit/run.sh` (real migration on PostgreSQL 16 + Supabase auth/storage stub + synthetic users) | **12 attack cases succeeded (C01–C12; C10–C12 added in Phase 0.5), 4 control cases held (N01–N04), plaintext confirmed in DB (I01).** Raw output: `security/rls-audit/RESULTS-2026-11-28-baseline.txt` |
| Smoke test against Supabase | `npm run test:smoke` | **Not run** — needs a Supabase instance (Docker stack not started) |

### Harness limitations
* Supabase `auth.*` and `storage.*` are minimal stand-ins (`00_supabase_stub.sql`), not the real services. Case C09 (anonymous object listing) depends on Supabase Storage API behaviour and should be re-confirmed on a real Supabase project.
* Realtime, PostgREST column exposure and GoTrue behaviour were not exercised.

## Phase 0.5 — legacy hotfixes
See [PHASE_0_5_HOTFIXES.md](PHASE_0_5_HOTFIXES.md#tests-actually-run). Summary: 11 of 12 attack cases are now blocked, C07 remains open, and P01–P09 pass. lint, typecheck and build pass. Nothing was tested against real Supabase.

## v2 (rebuild) — Phase 1 foundation, 2026-11-28
Run locally in the development container (rustc 1.97.0, PostgreSQL 16.15). CI runs the same
commands in `.github/workflows/v2.yml`; its results are on the pull request.

| Check | Command | Result |
|---|---|---|
| Format | `cargo fmt --all --check` | Pass |
| Lint | `cargo clippy --all-targets -- -D warnings` | Pass (0 warnings) |
| Unit tests | `cargo test` (config, client IP, rate limiter) | **12 passed, 0 failed** |
| HTTP integration tests | `cargo test` (`crates/server/tests/http.rs`): security headers, request-id set/propagated, JSON 404, 413 on oversized body, 429 per client IP, spoofed `X-Forwarded-For` does not evade the limit, missing peer address fails closed | **7 passed, 0 failed** |
| Supply chain | `cargo deny --locked check` (cargo-deny 0.22.2) | advisories ok, bans ok, licenses ok, sources ok |
| DB privileges and constraints | `db/tests/run.sh` on a throwaway PostgreSQL 16 database | **35 passed, 0 failed** (zone isolation Z01–Z09, delivery D01–D10, keys K01–K05, identity I01–I02, audit A01–A09 incl. tamper detection) |
| Harness self-check | same, with one expectation deliberately inverted | Fails with exit 3, as it should |

Not tested: anything over real TLS or a real network, load, timeouts under slow clients,
memory behaviour of the rate limiter under attack volume, and concurrent prekey claims
(the `for update skip locked` path was exercised single-session only). No messaging,
authentication or cryptography exists in v2 yet, so none was tested.

## v2 — Phase 1 sessions (SR-A03), 2026-11-28
Same container (rustc 1.97.0, PostgreSQL 16.15). Service connections ran as role `auth_svc`
(`SET ROLE`), so the tests also prove that role's grants are enough and that nothing wider is needed.

| Check | Command | Result |
|---|---|---|
| fmt / clippy `-D warnings` | as above | Pass |
| Unit tests | `cargo test` (adds token minting/hashing, secret redaction in config) | **18 passed** |
| HTTP tests without DB | `cargo test` (adds 503 without DB, 400 on malformed body, 401 on bad token before DB access) | **9 passed** |
| DB-backed session tests | `VELOCHAT_TEST_DATABASE_URL=… cargo test -- --ignored`: full lifecycle over HTTP (whoami, rotate, old token dead, replay of used refresh token → whole family revoked + audit event + chain intact), logout / logout-all, cannot start a session on another account's device, DB stores only hashes, 10 rounds of two concurrent refreshes with the same token → exactly one rotates, the other is treated as reuse | **5 passed** |
| SQL tests | `db/tests/run.sh` (0001 + new 0002 S01–S25: issue, rotate, reuse, expiry, device/account revocation, privileges) | **60 passed** |
| Supply chain | `cargo deny --locked check` | advisories ok, bans ok, licenses ok, sources ok (sqlx uses OS trust roots; `webpki-roots` not pulled in) |

Not done / not tested: device-key proof-of-possession on refresh (SR-A03 "device-bound" part),
first-session issuance (needs passkey login), refresh-token reuse races across separate servers
(single DB, row locks only), and audit writes are best-effort (a failed audit insert is logged, not fatal).

## v2 — device-bound refresh (SR-A03 proof of possession), 2026-11-28
| Check | Result |
|---|---|
| fmt / clippy `-D warnings` | Pass |
| `cargo test` unit (adds 5 `pop` tests: valid signature, bound to token and timestamp, other device's key rejected, malformed/small-order key rejected, skew window) | **23 passed** |
| HTTP tests without DB | **9 passed** |
| DB-backed tests as `auth_svc` (adds: attacker key refused, stale/future timestamp refused, missing signature 400, failed attempts do not burn the token, bad proof audited, device without key fails closed) | **7 passed** |
| `db/tests/run.sh` (adds P01–P05) | **65 passed** |
| `cargo deny --locked check` (adds ed25519-dalek 3.0.0) | ok |

Design note: a bad signature on a valid token is audited but does not revoke the session, so someone
holding only a stolen token cannot log the real user out. Not done: device registration endpoint
(passkey flow) that sets the key; key rotation.

## v2 — passkey sign-up/sign-in and device registration (SR-A01), 2026-11-29
| Check | Result |
|---|---|
| fmt / clippy `-D warnings` | Pass |
| `cargo test` unit (adds RP config validation, username rule) | **25 passed** |
| HTTP tests without DB (adds: passkey routes answer 503 when not configured) | **10 passed** |
| DB-backed session tests as `auth_svc` | **7 passed** |
| `db/tests/run.sh` (adds W01–W28: atomic sign-up, duplicate/invalid username, key material and size limits, sign-in on new device, other account's passkey refused, single-use/expiring/kind-bound ceremonies, purge, privilege isolation) | **93 passed** |
| `tests/e2e/run.sh`: Chromium virtual authenticator (CTAP2, user verification) → real server → throwaway PostgreSQL as `auth_svc` | **17 passed** (E01–E17: sign-up, whoami, replayed sign-up and sign-in ceremonies refused, taken/invalid username, malformed device key, refresh signed by device key, refresh with other key refused, sign-in on second device, cross-device key refused, unknown user generic 401, another account's passkey cannot answer the challenge, logout of one device leaves the other) |
| `cargo deny --locked check` (adds webauthn-rs 0.6.2, MPL-2.0 allowed; no OpenSSL) | ok |

## v2 — CORS allow-list and edge config, 2026-11-29
| Check | Result |
|---|---|
| fmt / clippy `-D warnings` | Pass |
| `cargo test` unit (adds origin validation: no `*`, `null`, http on non-localhost, paths or credentials) | **26 passed** |
| HTTP tests (adds: preflight allowed only for the configured origin, no credentials mode, no CORS headers when none configured, `x-request-id` exposed) | **13 passed** |
| `tests/e2e/run.sh` (adds E18 allowed origin calls the API cross-origin with a bearer token, E19 another site cannot read responses) | **19 passed** |
| `caddy validate` of `deploy/Caddyfile` | runs in CI (`edge` job, caddy 2.11.9) |

## v2 — E2EE library spike (libsignal + OpenMLS), 2026-11-29
| Check | Result |
|---|---|
| `cargo test --locked` in `v2/spikes/e2ee`: libsignal 1:1 (t01–t10: PQXDH, ratchet, out-of-order, replay, tamper, third party, identity-key swap refused, forged prekey signature refused, safety numbers, one-time prekey single use) | **10 passed** |
| same: OpenMLS groups (g01–g08: ciphertext-only relay incl. hidden sender, removed member locked out even with stale keys, no history for new members, tamper, outsider, replay, key update) | **8 passed** |
| `cargo deny --locked check` (spike policy) | ok, with RUSTSEC-2026-0387 (crypto-bigint 0.5.5 via p256 in openmls_rust_crypto) ignored for the spike only; listed as a production blocker in `v2/spikes/e2ee/README.md` |

## v2 — Phase 2 prekey directory, 2026-11-29
| Check | Result |
|---|---|
| `db/tests/run.sh` (adds U01–U08 upload rules, F01–F11 bundle fetch incl. one-time key claiming, revoked/deleted skipped, last-resort fallback, X01–X05 isolation) | **117 passed** |
| Bug found and fixed | `keys.claim_one_time_prekey` (migration 0001) could not run as `keys_svc`: its `FOR UPDATE` row lock needs UPDATE privilege, and the 0001 test ran it as the owner. 0005 grants `update (key_id)`; F11 is the regression test |
| `cargo test` server (unit + HTTP) / DB-backed | **26 + 13 / 7 passed** |
| `v2/spikes/e2ee` `cargo test -- --ignored`: Bob uploads real libsignal prekeys over HTTP, Alice fetches his bundle and opens a PQXDH session, Bob decrypts; a server-swapped signed prekey is refused by the client; auth required, duplicate ids 409, limits and bad sizes 400 | **2 passed** (plus the 18 spike tests) |

## v2 — Phase 2 message delivery, 2026-11-29
| Check | Result |
|---|---|
| `db/tests/run.sh` (adds D01–D17 send rules: exact device set, missing/extra reported and nothing stored, revoked/deleted/unknown refused, idempotent retry, own other devices, size and queue bounds; R01–R05 fetch incl. expiry and revoked device; A01–A02 ack only own; X01–X06 isolation) | **147 passed** |
| `cargo test` server (unit + HTTP) / DB-backed | **26 + 13 / 7 passed** |
| `v2/spikes/e2ee` `cargo test -- --include-ignored`: s03 Alice encrypts with libsignal to Bob's phone and laptop through `POST /v1/messages`; each device fetches, decrypts and acks only its own envelope; the server holds ciphertext with no plaintext and no sender column; a retry is not duplicated; after unlinking, the laptop is reported extra and cannot fetch. s04 auth, validation, recipient 404, no cross-device read or ack | **22 passed** (s01–s04 + 18 spike tests) |
| Not yet covered | sealed sender (recipient learns the sender only from the ciphertext), per-account libsignal device numbers, push notifications, WebSocket delivery |

## v2 — Phase 2 sealed sender, 2026-11-29
| Check | Result |
|---|---|
| `db/tests/run.sh` (adds N01–N09: per-account device numbers count up, unlinked numbers not reused until 127, then lowest free reused, 127 active is the cap, unique among active devices, range check, role access) | **156 passed** |
| Migration 0007 backfill on a database with pre-existing devices (manual run) | numbered 1, 2 by link time per account |
| `cargo test` server (unit + HTTP) / DB-backed | **27 + 13 / 7 passed** (new: sender-cert key must match the certificate, never printed) |
| `v2/spikes/e2ee` `cargo test -- --include-ignored`: s05 Alice gets a sender certificate from the server, seals a message to Bob's two devices; the stored envelopes hold neither Alice's account id nor her identity key (an unsealed first message does expose the key); each device learns the sender (account, device 1) only after decrypting; wrong trust root, expired certificate and a forged certificate claiming to be Alice are refused; no keys configured gives 503 | **23 passed** |
| `cargo deny check` | ok after updating curve25519-dalek 5.0.0 to 5.1.0 (RUSTSEC-2026-0620, published since the last run; main was affected through ed25519-dalek). The spike ignores it for the 4.1.3 copy inside the OpenMLS provider (AVX-512 backend needs nightly on 4.x) |
| Not yet covered | unidentified delivery (sends are still authenticated, so the server sees the sender at request time, but does not store it); trust-root key ceremony |

## v2 — Phase 2 unidentified delivery, 2026-11-29
| Check | Result |
|---|---|
| `db/tests/run.sh` (adds K01–K03 access key set by an active device, only the SHA-256 stored; U01–U11 unidentified send: right key stores, wrong/missing key, account without key, unknown and deleted account all give the same 28000, device set still enforced, idempotent retry, rotation cuts off the old key, authenticated send unchanged; X01–X02 isolation). The 0006 tests now also run against the refactored send | **172 passed** |
| `cargo test` server (unit + HTTP) / DB-backed | **27 + 13 / 7 passed** |
| `v2/spikes/e2ee` `cargo test -- --include-ignored`: s06 Bob publishes an access key; Alice sends a sealed message to both devices with no Authorization header; no key, wrong key, unknown account (identical response) and a bearer token next to the key are refused and store nothing; both devices learn the sender only after decrypting; rotating the key cuts off the old one | **24 passed** |
| Not yet covered | access key derived from a zkgroup profile key, profile key exchange, IP-level metadata |

## v2 — Phase 2 MLS KeyPackage directory, 2026-11-30
| Check | Result |
|---|---|
| `db/tests/run.sh` (adds M01–M08 upload rules: vouched key first, signature required with key, revoked device refused, size and count bounds; C01–C09 claim: one per active device in device-number order, one-time before last-resort, never handed out twice, new signature key drops old KeyPackages, deleted account empty, runs as keys_svc; X01–X02 isolation) | **191 passed** |
| `cargo test` server (unit + HTTP) / DB-backed | **27 + 13 / 7 passed** |
| `v2/spikes/e2ee` `cargo test --test server_groups -- --ignored`: m01 Alice claims and verifies KeyPackages for Bob and Carol's two devices from the server, creates an OpenMLS group, sends Welcome and messages as envelopes; all four leaves decrypt, the database holds no plaintext or sender id; a server-swapped KeyPackage, a swapped MLS key, a swapped key with its signature, and a renamed device are each detected by the client; removing both Carol devices locks them out. m02 auth and validation | **2 passed** (26 spike tests in total) |
| Not yet covered | group fan-out endpoint and commit ordering; the OpenMLS crypto provider advisories (production blocker) |

## v2 — Phase 2 group delivery and MLS commit ordering, 2026-11-30
| Check | Result |
|---|---|
| `db/tests/run.sh` (adds G01–G15 + G09b: create stores only the token hash, duplicate refused, application message with current token accepted, wrong/missing token and unknown group give the same 28000, a commit for the current epoch advances it once, a racing commit or message with the previous token is told "stale" and stores nothing, a commit for an old epoch is stale, commit needs the next token hash and only a commit may carry one, a token two epochs old is denied; X01–X02 role isolation) | **209 passed** |
| `cargo test` server (unit + HTTP) / DB-backed, clippy `-D warnings`, cargo-deny | **27 + 13 / 7 passed**, clean |
| `v2/spikes/e2ee` `cargo test --test server_groups -- --ignored`: m03 Alice registers a group with the hash of an MLS-exporter token (create needs sign-in, duplicate 409); the add commit is ordered at epoch 0 → 1 and the Welcome goes out under the epoch-1 token, which all joiners derive; a guessed token, an unknown group and a missing token are 401, a bearer token is refused; Bob and Carol commit at the same epoch, the server accepts Bob's (epoch 2) and tells Carol "stale_epoch", she drops her commit, applies Bob's and her retry lands at epoch 3, every member ends on the same epoch token; a remove commit with Carol's device set incomplete is refused whole (nothing queued, epoch unchanged) and lands at epoch 4 on retry; Carol is out, her last token is "stale" and older ones 401, nothing queued; the database holds only token hashes | **3 passed** (27 spike tests in total) |
| Not yet covered | the OpenMLS crypto provider advisories (production blocker), zkgroup profile keys, client storage |

## v2 — Phase 2 OpenMLS advisories, 2026-11-30
| Check | Result |
|---|---|
| Spike moved to `openmls =0.10.0-rc.1`, `openmls_rust_crypto =0.7.0-rc.1`, `openmls_traits =0.7.0-rc.1`, `ed25519-dalek 3`; `cargo tree` shows no `crypto-bigint` 0.5 and no `curve25519-dalek` 4.x | removed |
| `cargo deny check` in `v2/spikes/e2ee` with the RUSTSEC-2026-0387 and RUSTSEC-2026-0620 ignores deleted (`ignore = []`) | **advisories ok, bans ok, licenses ok, sources ok** |
| `v2/spikes/e2ee` `cargo test --locked -- --include-ignored` (libsignal t01–t10, MLS g01–g08, server s01–s06 and m01–m03), clippy `-D warnings` | **27 passed**, clean |
| `sha2` 0.11.2 was yanked upstream; both workspaces moved to 0.11.3 | cargo-deny clean |
| Still open | OpenMLS 0.10 is a release candidate: production needs the stable 0.10.0 / 0.7.0 releases and a re-run |

## v2 — Phase 2 profile keys (zkgroup), 2026-11-30
| Check | Result |
|---|---|
| `db/tests/run.sh` (adds P01–P16: active device sets a profile, only the matching version reads it, wrong version and unknown or deleted account read nothing, same version keeps its commitment, a new version replaces the row so the old version reads nothing, one row per account, name/about/emoji sizes limited to the padding buckets, revoked device and deleted account refused, no plaintext column; X01–X02 role isolation) | **227 passed** |
| `cargo test` server (unit + HTTP) / DB-backed, clippy `-D warnings`, cargo-deny (zkgroup from libsignal v0.108.7 added) | **28 + 13 / 7 passed**, clean |
| `v2/spikes/e2ee` `cargo test --test server_prekeys -- --ignored`: s07 Bob creates a zkgroup profile key, publishes his padded, encrypted name with its version and commitment, and sets the access key derived from the same key; a session is required and an invalid or swapped commitment is refused; Bob sends the key to Alice inside a sealed message; Alice reads the profile with no Authorization header and decrypts it; a modified ciphertext fails to decrypt; Eve's key, an unknown account, a version computed for another account and a malformed version all give the same 404; Eve's derived access key is refused and Alice's sealed message goes through; the database holds neither the name nor the key; after Bob rotates the key, Alice's old version reads nothing, her old access key is refused, and the new profile does not open with the old key | **1 passed** (28 spike tests in total) |
| Not yet covered | zkgroup profile key credentials, avatars, client storage, IP metadata |

## v2 — Phase 2 encrypted client store, 2026-11-30
| Check | Result |
|---|---|
| `v2/crates/client-store` `cargo test --locked`: st01 a real libsignal session (PQXDH with one-time EC and Kyber prekeys) is started, both stores are closed and reopened before the first message is read, then 5 more rounds with reopen between every step including an out-of-order delivery; consumed prekeys stay consumed and a replay of the first message after restart fails. st02 the last-resort Kyber key is kept after use but the same base key is refused a second time after restart. st03 the database, WAL and SHM files contain no SQLite header, no table name, no contact address, neither half of the identity key and no session bytes; a wrong key or another device's key is refused; creating over a store with another identity is refused. st04 one flipped bit in each of the file's pages is refused, page by page. st05 a trusted contact key survives restart and a swapped key is not trusted. st06 SQLCipher 4 on OpenSSL with SQLite >= 3.54.0; the key's Debug output is redacted | **6 passed** |
| clippy `-D warnings`, cargo-deny (own policy: openssl-sys allowed only via libsqlite3-sys; SQLite "blessing" and WTFPL allowed only for sqlcipher-src) | clean |
| Server workspace cargo-deny unchanged (OpenSSL still banned there) | clean |
| Not yet covered | OpenMLS group state storage, message history, Android/iOS keystore bindings, atomic multi-store writes |

## v2 — Phase 2 OpenMLS group state in the client store, 2026-12-01
| Check | Result |
|---|---|
| `v2/crates/client-store` `cargo test --locked`: st07 Bob's KeyPackage private keys survive a restart before the Welcome arrives; Alice and Bob restart and reload the group from the encrypted store and exchange messages; a self-update commit and the new epoch survive another restart on both sides; an unsaved commit is gone after a crash (last saved epoch). st08 every 24-byte run of every key and value OpenMLS stored (signature private key, epoch secrets, tree) is absent from the database, WAL and SHM files, as are the group id, an exported secret, the table name and the credential | **2 passed** (8 store tests in total) |
| clippy `-D warnings`, cargo-deny (adds openmls_memory_storage 0.7.0-rc.1, pinned like the spike) | clean |
| Not yet covered | message history, Android/iOS keystore bindings |


## v2 — Phase 2 IP address metadata, 2026-12-01
See [IP_METADATA.md](IP_METADATA.md).
| Check | Result |
|---|---|
| `crates/server/tests/no_ip_logs.rs`: four requests with a peer IP, an `X-Forwarded-For` IP, a bearer token and `?token=` (healthz, unknown route, session route without database, and one rate-limited), logged at TRACE level; asserts something was logged and that neither IP nor the token appears. Mutation check: adding the peer address to the request span makes it fail | **1 passed** |
| `rate_limit` unit test: two addresses in one IPv6 /64 share a bucket, another /64 does not, `::ffff:a.b.c.d` counts as `a.b.c.d` | **passed** (5 rate-limit tests) |
| Full server suite `cargo test -p velochat-server`, clippy `-D warnings`, fmt | pass |
| `node --test scripts/ice-policy.test.mjs`: with TURN the config is relay-only and contains no STUN URL; STUN-only config is unchanged; malformed input does not throw | **4 passed** |
| Web app lint, typecheck, build | pass |
| Caddy access log check | runs in CI only (the `edge` job); see the pull request |

## v2 — Phase 2 message history in the client store, 2026-12-01
| Check | Result |
|---|---|
| `v2/crates/client-store` `cargo test --locked`: h01 history survives restart, newest first, keyset paging including equal timestamps, conversations kept apart. h02 a duplicate delivery does not overwrite the first copy; bodies over 64 KiB refused; Debug output hides body and sender. h03 a disappearing message is not returned after its time even before purge; one that expired while the app was closed is deleted on open; `next_expiry` and `purge_expired`. h04 delete one message and a whole conversation, across restart. h05 the test decrypts every SQLCipher page with the key (control: the messages are found, and not in the raw file); after delete, purge and checkpoint, the deleted and expired text is in no page, free pages included. Mutation check: with `secure_delete` off, h05 fails | **5 passed** (13 store tests in total) |
| clippy `-D warnings`, cargo-deny | clean |
| Not yet covered | attachments, encrypted backup with the recovery key, Android/iOS keystore bindings |

## v2 — Phase 2 encrypted attachments, 2026-12-01
| Check | Result |
|---|---|
| `crates/attachment` unit tests: round trip at bucket edges (0 B to 1 MiB); buckets start at 541 B and grow by 5% (under 300 buckets up to 25 MiB); fresh key and nonce per file; a substituted blob, a flipped bit (nonce, body, tag), a wrong key, a lying size and a truncated blob are all refused; no plaintext in the blob; `Secrets` Debug hidden; over 25 MiB refused | **5 passed** |
| `src/attachments.rs` unit tests: only padded sizes and 32-hex ids accepted (path traversal ids refused); files 0600 in a 0700 directory; rejected uploads leave no file; a blob past its retention time is not served and is deleted; the sweep removes expired blobs and abandoned partial uploads only | **2 passed** |
| `tests/http.rs`: download is anonymous, byte-exact, `application/octet-stream`, `no-store`; unknown and malformed ids give the same 404; without configuration 503; upload is never accepted without an account | **1 passed** (14 http tests) |
| Spike `s08_encrypted_attachment_end_to_end` (real server, PostgreSQL 16): Alice uploads a 1 MiB encrypted file (above the 64 KiB limit of every other route), sends the pointer inside a libsignal message; Bob downloads with no account and decrypts. The server directory holds one file named by the random id with exactly the ciphertext, no plaintext and neither account id. A swapped blob is caught by the digest. No token or a bogus token 401, wrong size 400, over the limit 413, rejected uploads leave nothing, unknown id 404 | **1 passed** |
| Full server suite, clippy `-D warnings`, fmt, cargo-deny | pass |
| Not yet covered | per-account upload quota (only the per-IP rate limit applies), resumable uploads, thumbnails |

## v2 — Phase 2 safety numbers and key-swap detection, 2026-12-01
| Check | Result |
|---|---|
| `v2/crates/client-store` `cargo test --locked`: sf01 both phones show the same 60 digits and each QR matches the other's, never its own or garbage. sf02 libsignal's fingerprint test vector (digits and version 2 QR encoding). sf03 **malicious-server key swap**: after first contact the server serves a bundle with another validly signed identity key for the contact; the store refuses it with `UntrustedIdentity`, also after a restart; a swap before first contact makes the two safety numbers and QR codes differ. sf04 verification persists across restart; verifying a key that is not the saved one is refused; after a key change the new key is refused until accepted, then shows "changed since verified" (also after restart) until verified again | **4 passed** (17 store tests in total) |
| clippy `-D warnings`, cargo-deny | clean |

## v2 — Phase 2 content-free push, 2026-12-01
| Check | Result |
|---|---|
| SQL `db/tests/0012_push_tokens_test.sql` PT01–PT15: register, one token per device, a token moved to another device leaves the old one, revoked device and deleted account refused and never targeted, bad platform and malformed tokens refused, drop by token, clear by device, `keys_svc`/`auth_svc` cannot read tokens, deleting a device removes its token | **15 passed** (253 SQL tests in total) |
| Server unit tests: FCM and APNs bodies hold only the token and the constant marker (no `notification` block); config validation (bad service account, non-https token URI, bad key, ids, topic); unconfigured platforms are not woken; token shapes | **4 passed** (35 unit tests) |
| Spike `s09_content_free_push_end_to_end` (real server, PostgreSQL 16, local fake Google OAuth/FCM/APNs; RSA and P-256 keys generated fresh by `openssl` at test time, never committed): registration rules (401, 400 for bad FCM and APNs tokens); a message to Bob wakes his Android device and one to Carol her iOS device; the FCM request carries the OAuth token obtained with a service-account JWT that verifies with the public key (issuer, scope, audience); the APNs request has topic, `alert` type and an ES256 JWT that verifies with the public key (key id, team id); bodies are exactly the constant payloads; **no ciphertext, account id or device id appears in anything sent to Google or Apple**; the OAuth token is reused; a token FCM reports unregistered is dropped; `DELETE /v1/push` stops wake-ups | **1 passed** (all 30 spike tests pass) |
| clippy `-D warnings`, fmt, cargo-deny (adds reqwest 0.12 with rustls and jsonwebtoken 9 on ring; no OpenSSL) | clean |
| Not tested | real Google/Apple endpoints (needs the owner's accounts: `PUSH_SETUP.md`); per-device push rate limit |

## v2 — Phase 3 encrypted backups (client), 2026-12-01
| Check | Result |
|---|---|
| `v2/crates/client-store` unit tests: recovery key display and parse round trip (200 random keys, lower case and dashes accepted); too short, too long, a letter outside the alphabet and non-zero padding bits refused; O read as 0; Debug redacted | **3 passed** |
| `v2/crates/client-store` `tests/backup.rs`: b01 a store with a live libsignal session, a prekey, a verified contact, one normal and one disappearing message is backed up and restored on a "new phone" (new store key, new registration id, key typed in lower case): same identity key pair, contact key and verified mark kept, the normal message kept byte for byte, the disappearing message absent, no session and no prekey restored, page integrity check passes; the scratch directory is empty after export and after restore. b02 another recovery key is refused and leaves no store file. b03 one flipped bit at 65 positions across the file, 5 truncations and one appended byte are all refused; the untouched blob still restores. b04 the blob contains no message text, contact address, conversation id, SQLite header, table name, identity key (public or private) or the recovery key, and two exports of the same store differ. b05 restore never overwrites an existing store, which stays intact | **5 passed** (25 store tests in total) |
| clippy `-D warnings`, fmt | clean |
| Not yet covered | server-side backup storage and account deletion (next PR), keystore bindings |

## v2 — Phase 3 encrypted backup storage (server), 2026-12-01
| Check | Result |
|---|---|
| `src/backups.rs` unit tests: store, replace and delete per account; a wrong version byte, a wrong magic, a too-short body and an empty body are refused as not a backup, over 64 MiB as too large, and every refused upload keeps the previous backup and leaves no temporary file; directory 0700, files 0600; an expired backup is not served and is deleted on read; the sweep removes expired backups and abandoned partial uploads only; only hyphenated lower-case account ids name files (path traversal refused) | **3 passed** |
| Spike `s10_encrypted_backup_storage_end_to_end` (real server, PostgreSQL 16): no token and a bogus token 401; Alice uploads a 2 MiB backup; her second device downloads it byte for byte; Bob gets 404, never Alice's; the server directory holds one file named by Alice's account id with exactly the uploaded bytes; a non-backup body 400 and 64 MiB + 1 byte 413, both keeping the stored backup; a newer upload from the second device replaces it; delete leaves the directory empty and later fetches 404 | **1 passed** (31 spike tests in total) |
| Full server suite, clippy `-D warnings`, fmt | pass |
| Not yet covered | account deletion removing the backup (next PR), Caddy `@backup` route (checked by the CI edge job) |

## v2 — Phase 3 account deletion, 2026-12-01
| Check | Result |
|---|---|
| SQL `db/tests/0013_account_deletion_test.sql` AD01–AD14: an account with a row in every table that can name it or its devices (17 table/column pairs, found from the catalog so later tables are covered); `auth_svc` sees only that account's passkeys; another account's passkey or an unknown credential deletes nothing; `keys_svc` and `delivery_svc` cannot call deletion and `auth_svc` cannot delete account rows directly; after deletion **no row in any table names the account or its devices**, its sessions no longer authenticate, the other account keeps all 14 of its rows, the event is audited with the account id only and chained to the previous event, deleting again is a no-op, the username can be registered again, `delete` is a valid ceremony kind | **14 passed** (267 SQL tests in total) |
| Spike `s11_account_deletion_needs_a_fresh_passkey_and_leaves_nothing` (real server, PostgreSQL 16, a software ECDSA P-256 passkey doing real WebAuthn registration and assertions): sign-up and sign-in on a second device with the passkey; no token 401; a token without a ceremony 401; another passkey 401 and the ceremony cannot be reused; a ceremony started by one account cannot be finished from another account's session; the account still works after refused attempts; deletion from the second device 204; replaying the same assertion 401; both devices signed out, backup file gone, the username unknown to login, no account, passkey, device, session or ceremony row left; another account untouched | **1 passed** (32 spike tests in total) |
| `tests/http.rs`: delete routes answer 503 without WebAuthn configuration | pass (14 http tests) |
| Full server suite, clippy `-D warnings`, fmt, cargo-deny | pass |
| Not yet covered | data export (SR-V06), deleting attachments the account uploaded (they are unlinked to any account and expire after 30 days) |

## v2 — Phase 3 username discovery and anti-scraping, 2026-12-01
| Check | Result |
|---|---|
| SQL `db/tests/0014_username_lookup_test.sql` UL01–UL13: an exact username resolves to the account id; no prefix, `LIKE` pattern or upper-case match; a deleted account is not found; misses count like hits; the 31st lookup in an hour is refused (SQLSTATE VL429) whether the name exists or not, and refused lookups are not counted; quotas are per account; a new hour allows lookups while the day keeps counting; the daily limit of 100 holds in a fresh hour; a new day resets it; `keys_svc` and `delivery_svc` cannot look up or read quotas; the quota row is deleted with the account | **15 passed** (282 SQL tests in total) |
| Spike `s12_username_lookup_is_exact_and_limited` (real server, PostgreSQL 16): no token 401; exact name in any case returns only `{account_id}`; prefix and longer names 404; `%` and `*` names 404 without using quota; a scraping account gets 29 misses and 1 hit, then 429 for an existing name; another account is unaffected and its quota shows exactly the 4 well-formed lookups it made | **1 passed** (33 spike tests in total) |
| `src/discovery_api.rs` unit test: names lower-cased and checked against the username rule (path traversal, wildcards, non-ASCII refused) | pass |
| Full server suite, clippy `-D warnings`, fmt | pass |
| Not covered | sign-up farms (bounded by per-IP rate limit and passkey sign-up only), optional phone discovery (no phone numbers are stored) |

## v2 — Phase 3 data export, 2026-12-01
| Check | Result |
|---|---|
| SQL `db/tests/0015_data_export_test.sql` EX01–EX08: `auth_svc` exports an account; account, passkey, both devices and both sessions listed; identity key, passkey id and profile ciphertext exported byte for byte; prekey and queued-message counts, push platform, access key presence, lookup quota and security events present; no push token, access-token hash, access-key hash or envelope content in the document; nothing of another account; an unknown account exports nothing; `keys_svc` and `delivery_svc` cannot export | **8 passed** (290 SQL tests in total) |
| Spike `s13_account_export_holds_what_the_server_stores_and_no_secrets` (real server, PostgreSQL 16): no token 401; after real prekey upload, push registration, a message from Bob and a backup upload, the export lists the device with 4 one-time prekeys, 1 queued message, the FCM platform, the exact identity key, one session and the backup's 1005 bytes; it contains no push token, message text, sealed payload, access token, or Bob's account or device id | **1 passed** (34 spike tests in total) |
| Full server suite, clippy `-D warnings`, fmt | pass |

## v2 — Phase 3 message requests and blocking (client), 2026-12-01
| Check | Result |
|---|---|
| `v2/crates/client-store` `tests/requests.rs`: r01 a conversation never accepted is a request; requests list only conversations with messages, newest first, with a limit; accepting keeps the history and removes it from requests. r02 blocking deletes the history and removes the request; after a restart the conversation is still blocked and a new message is dropped before storage; unblocking accepts it and new messages are stored while the old history stays gone. r03 deleting a request removes its messages and lets a later message arrive as a new request; deleting a non-request does nothing. r04 accepted, blocked and pending states survive an encrypted backup and restore, and a blocked sender is still dropped after restore | **4 passed** (29 store tests in total) |
| clippy `-D warnings`, fmt | clean |
| Not covered | the v4 to v5 upgrade path of a store with existing conversations (checked by reading the migration only); the app's own behaviour (no profile key, receipts or typing to requests; key rotation after blocking) is for the v2 app |

## v2 — Phase 4 short-lived TURN credentials, 2026-12-01
| Check | Result |
|---|---|
| `crates/server/tests/coturn.rs` against a **real coturn 4.6** (`use-auth-secret`) with coturn's own `turnutils_uclient`: a credential from `calls::issue` allocates a relay and echoes 3 packets with 0 % loss; a credential issued 20 minutes ago with a 10-minute lifetime is refused; a credential signed with another secret is refused; a valid credential with its expiry edited to a day later is refused | **1 passed** (runs in CI, `rust` job installs coturn) |
| `src/calls.rs` unit tests: the HMAC-SHA1 credential matches a vector computed independently with Python's `hmac`; expiry is now + TTL and the policy is `relay`; two nonces give unrelated usernames and credentials | **3 passed** |
| `src/config.rs`: `turn:`/`turns:` URIs accepted; `stun:` alone or mixed in refused; secret shorter than 32 characters refused; URIs without secret and secret without URIs refused; TTL below 60 s refused; `Debug` output does not contain the secret | pass |
| `tests/http.rs`: 503 when no relay is configured; 401 and no `ice_servers` without a valid bearer token | pass (15 http tests) |
| Spike `s14_turn_credentials_are_short_lived_relay_only_and_anonymous` (real server, PostgreSQL 16): no token 401; a signed-in device gets one ICE server with the configured URI, `relay` policy and an expiry 10 minutes out; the username starts with that expiry and the credential verifies; the reply contains no account id, device id, access token or shared secret; a second request gets another username | **1 passed** (35 spike tests in total) |
| `deploy/turnserver.conf` loaded by coturn with no configuration errors; a credential minted with its secret allocates; relaying to a loopback peer is refused with `403 Forbidden IP` | checked locally by hand |
| Full server suite (with `--include-ignored`), clippy `-D warnings`, fmt, cargo-deny | pass |
| Not covered | TLS on 5349 (needs the real certificate on media-1); packet capture of a real call through the relay (with the call client) |

## v2 — Phase 4 call rooms (LiveKit join tokens), 2026-12-01
| Check | Result |
|---|---|
| `crates/server/tests/livekit.rs` against a **real LiveKit 1.13.11** (docker image pinned by digest; `/rtc/validate` runs the same token checks as a join): an issued token is accepted; a token signed with another API secret is refused; a token issued 10 minutes ago is refused; a real token with its room edited to another call's room is refused | **1 passed** (runs in CI, `rust` job starts LiveKit) |
| `src/call_rooms.rs` unit tests: the room is stable for one secret, differs between secrets and does not contain the secret; the HS256 token verifies, `iss` is the key id, `sub` is the random identity, it expires 2 minutes after issue and the grant is exactly join/publish/subscribe/data for that room with no admin, create, list, record, hidden or agent rights; two joins get two identities in one room | **3 passed** |
| `src/config.rs`: `wss://` accepted, `ws://` only for localhost, `https://` and URLs with credentials refused, key ids limited to letters/digits/`_-`, secret shorter than 32 characters refused, partial settings refused, `Debug` hides the secret | pass |
| `tests/http.rs`: `/v1/calls/join` answers 503 without LiveKit configuration | pass (16 http tests) |
| Spike `s15_call_join_needs_the_call_secret_and_reveals_no_one` (real server, PostgreSQL 16): no token 401; short, 31-byte or missing secrets 400; Alice and Bob with the same secret get the same room under different identities; another secret gives another room; neither the reply nor the token payload contains an account id, device id, access token, the call secret or the API secret | **1 passed** (36 spike tests in total) |
| `deploy/livekit.yaml` loaded by the same LiveKit image with no network at all (proves no third-party STUN lookup at start) | checked locally by hand |
| Full server suite (with `--include-ignored`), clippy `-D warnings`, fmt | pass |
| Not covered | frame-level E2EE (next step, SR-C08); a packet capture on the SFU during a real call; kicking a removed member from a call already in progress (they keep the old frame key until the group's next epoch, see ADR-006) |

## v2 — Phase 4 call frame keys and end-to-end frame encryption, 2026-12-01
| Check | Result |
|---|---|
| `tests/calls-e2ee/run.sh`: three headless Chromium participants (fake camera and microphone) in one **real LiveKit 1.13.11** room, livekit-client 2.24.1 E2EE with `ExternalE2EEKeyProvider`. Alice publishes with the frame key from the call key schedule; Bob has the same key; Eve has a valid join token for the same room but another key. Bob decoded 206 video frames with 0 encryption errors; Eve received the same media (about 1 MB) but **decoded 0 frames** and got 12 encryption errors. Alice's track shows as encrypted to both. The test's HKDF is pinned to the Rust vectors | **pass** (runs in CI, `rust` job) |
| `crates/call-keys` unit tests: join secret and frame key match vectors computed independently in Python; they differ from each other, from the root and between calls; offers round-trip; 31- and 33-byte roots refused; `Debug` hides the root; key-ring index wraps at 16 | **5 passed** |
| Spike `g09_call_keys_agree_for_members_and_rotate_when_a_member_is_removed` (OpenMLS): all three members export the same root and derive the same join secret and frame key; after Carol's removal Alice and Bob derive a new frame key that differs from Carol's; Carol's stale state yields only the old key and, once she processes the commit, she cannot export at all | **1 passed** |
| Spike `g10_one_to_one_call_root_travels_in_the_offer_only`: the callee rebuilds the caller's keys from the offer; the join secret differs from the root and the frame key; another call gets unrelated keys | **1 passed** (38 spike tests in total) |
| Full server and workspace suites, clippy `-D warnings`, fmt, cargo-deny | pass |
| Not covered | a packet capture on the SFU host (the browser test shows a participant without the key cannot decode; what the SFU stores is the same bytes); kicking a removed member out of a room during an ongoing call; mobile clients |

## v2 — Phase 4 public channels and moderation (not E2EE), 2026-12-01
| Check | Result |
|---|---|
| SQL `db/tests/0016_channels_test.sql` CH01–CH21: create and own a channel; taken, upper-case, short handles and empty titles refused; 10 owned channels per account; only the owner adds admins (not itself); owner and admin publish, a reader cannot; the posts table has no author column; newest-first reading with limit and keyset paging; a removed admin cannot publish; only the channel's admins delete posts; 200 posts per channel per day; one report per post, unknown posts and free-text reasons refused; non-moderators cannot read the queue, moderate or add moderators; the queue groups reports per post and has no reporter column; removing a post hides it, resolves its reports and writes an audit event; removed posts cannot be reported; suspending hides the channel and its posts and stops publishing; unknown actions and missing reasons refused; 50 reports per account per day; `delivery_svc`, `keys_svc` and `auth_svc` cannot touch channel tables and `channels_svc` cannot read usernames or the audit log or forge audit events; the export lists administered channels, the report count and the moderator flag; deleting an owner's account deletes their channels, posts and the reports on them | **23 passed** (302 SQL checks in total) |
| Spike `s16_channels_are_public_labelled_and_moderated` (real server, PostgreSQL 16, pools as `auth_svc` and `channels_svc`): no token 401; create 201 with `e2ee:false`; taken handle 409 `handle_taken`; bad handle 400; owner publishes, another account 403; channel info and feed carry `e2ee:false` on the channel and on every post, and do not name the author; unknown channel 404; a report 204, a free-text reason 400; queue 404 for a non-moderator, and for the moderator it shows the post with 1 report and no reporter id; a non-moderator's moderation attempt 404, removal without a reason 400, removal 204 and the post is gone from the feed and the queue; suspension makes the channel 404; the owner's export lists the channel and the reporter's export shows 1 report | **1 passed** (39 spike tests in total) |
| `src/channels_api.rs` unit tests: handle rule matches the database (path traversal, upper case, non-ASCII, length); text limits count characters and refuse control codes | **2 passed** |
| `tests/http.rs`: channel and moderation routes answer 503 without a database | pass (17 http tests) |
| Full server suite (with `--include-ignored`), clippy `-D warnings`, fmt | pass |
| Not covered | appeals for moderation decisions; media in channel posts; the app's own "not end-to-end encrypted" label |

## v2 — Phase 4 voice rooms, screen sharing and the SFU's view, 2026-12-01
| Check | Result |
|---|---|
| `tests/calls-e2ee/run.sh`, encrypted room in a **real LiveKit 1.13.11**: Alice publishes camera, microphone and a screen share under the call's frame key. Bob (same key) decoded about 210–260 camera and 140–160 screen frames whose average picture matches the unencrypted control within 0.5 grey levels (of 255), and 50–70 % of the audio he heard sat at the test tone, with 0 encryption errors. Eve (valid join token, other key) received the same media (about 0.5 MB camera, 0.9 MB screen, 0.08 MB audio) and decoded **0 frames**, heard silence, 18 encryption errors. Sam joined with **no E2EE at all**, which is what the SFU forwards: he received the same bytes, decoded 0–3 camera frames out of about 230 and those differ from the real picture by about 80 grey levels (noise), and what Opus made of the audio is noise with 4–8 % of its power near the tone (the control: 50–70 %) | **pass, 3 of 3 local runs** (runs in CI, `rust` job) |
| Same run, control room without E2EE: a participant without E2EE decoded camera and screen and heard the tone, so the zeros above come from the encryption and not from the measurement | pass |
| Spike `g11_late_joiner_finds_the_room_but_not_earlier_frame_keys` (OpenMLS): Dave, added while the room is open, gets the room's join secret from an application message in the new epoch, derives the same frame key as Alice and Bob, and that key differs from the one used before he joined | **1 passed** (11 MLS spike tests) |
| Not covered | packet capture on a production SFU host; removing a member's connection from a running room; mobile clients; voice-room UI |

## v2 — Phase 4 communities (groups of public channels, not E2EE), 2026-12-01
| Check | Result |
|---|---|
| SQL `db/tests/0017_communities_test.sql` CM01–CM14: create and own a community; taken, upper-case, short handles and empty titles refused; 5 per account; the owner lists only channels it also owns (not another's, not one it only administers), and nobody lists into another's community; a channel is in at most one community; listed channels in order, suspended channels hidden; a reader cannot take a channel out, the channel's own owner and the community owner can; 50 channels per community; only moderators suspend and only with a reason category; a suspended community is hidden, cannot gain channels, and is audited once while its channels stay up; `channels_svc` cannot lift a suspension or move channels between communities; `delivery_svc`, `keys_svc` and `auth_svc` cannot touch communities; the export lists owned communities with channel counts; deleting an owner deletes its communities but not channels listed in them | **14 passed** (316 SQL checks in total) |
| Spike `s17_communities_list_only_their_owners_channels` (real server, PostgreSQL 16, pools as `auth_svc` and `channels_svc`): no token 401; create 201 with `e2ee:false`; taken handle 409; `../town` 400; the owner lists her channel 204, Bob's channel 403, unknown channel 404, Bob listing into hers 403; Bob reads it with `e2ee:false` on the community and the channel and no owner id; Bob cannot take her channel out (403), she can (204); a non-moderator's suspension 404, a free-text reason 400, a moderator's 204 and then the community is 404 while its channel still answers; the export lists the community with 1 channel | **1 passed** |
| `tests/http.rs`: community route answers 503 without a database | pass (17 http tests) |
| Full server suite, clippy `-D warnings`, fmt | pass |
| Not covered | reporting a community itself (posts in its channels can be reported); appeals; the apps' community screens |

## v2 — Phase 5 fuzzing, 2026-12-01
| Target (what it asserts) | Result (local, 120 s each, libFuzzer via cargo-fuzz 0.13.2, nightly 2026-11-30) |
|---|---|
| `attachment_decrypt`: forged blobs with any key and size (digest made to match) never panic and only decrypt to the stated size; genuine attachments round-trip; any flipped byte is refused even with the digest recomputed; a changed size inside the padding bucket can only add or drop zero bytes | 1,642,876 runs, **no failure** |
| `client_ip`: with an untrusted peer the header is never used; behind a trusted proxy the result is the right-most valid hop or the peer, never an earlier entry | 1,565,577 runs, **no failure** |
| `auth_inputs`: only well-formed 43-character tokens hash; no random input verifies as an Ed25519 proof-of-possession signature; only 32-byte call roots are accepted | 5,756,750 runs, **no failure** |
| `http_router`: arbitrary method, path, headers and body against the full router without a database; no answer is 500 (the router turns panics into 500) | 425,956 runs, **no failure** |
| `recovery_key` (client store): typed keys parse without panicking; every key survives display -> parse, also in lower case with dashes | 3,644,438 runs, **no failure** |
| CI | new `fuzz` job runs every target for 60 s on each change |
| Not covered | libsignal and OpenMLS message parsing (fuzzed upstream, called with their own types); the database functions (covered by the SQL tests); long runs (hours); the router with a database behind it |

## v2 — Phase 5 load test (gate G9), 2026-12-01
Setup: one 4-vCPU, 15 GB container running the release server, PostgreSQL 16 and the load generator together (so the numbers are a floor, not a ceiling). Server with production controls: roles `auth_svc`/`keys_svc`/`delivery_svc`/`channels_svc`, rate limit 120/min per client address, `X-Forwarded-For` trusted only from 127.0.0.1. Every virtual user has its own account, device, session and client address; messages are 1 KiB opaque payloads.

| Run | Result |
|---|---|
| **G9 run**: 3,000 users (3x the 1,000-user stage target), 5 minutes, each sending every 30 s and fetching every 10 s (plus acks): 143,019 requests, 472/s | fetch p95 3.5 ms / p99 5.1 ms, send p95 4.4 ms / p99 6.6 ms, ack p95 3.8 ms / p99 5.6 ms, max 56 ms; **0 errors**; 28,463 messages sent, **28,463 delivered, 0 lost, 0 duplicated**; a 300-request burst from one address got 180 answers of 429 | **pass** |
| Stress: 3,000 users at about 10x the G9 message rate for 90 s: 146,064 requests, 1,561/s | p95 9–12 ms, p99 18–20 ms, 0 errors, 43,489 messages all delivered once | pass |
| Saturation: about 14x the G9 message rate for 90 s: 213,466 requests, 2,230/s | p50 1.25 s, p95 1.5 s (requests queue; the 10-connection pool per role and the shared 4 vCPUs are the limit), still **0 errors and 0 lost messages** | gate fails on latency, as expected; shows the headroom |
| Not covered | passkey sign-in and prekey upload under load (each user's session is made directly in the database); WebSocket or push delivery; attachments; a separate database host; network latency between proxy, server and database |

## v2 — Phase 5 restore drill, 2026-12-01
| Check | Result |
|---|---|
| `load/restore-drill.sh`, 3,000 users exchanging messages for 60 s on PostgreSQL 16, then a `pg_dump -Fc` backup with a SHA-256 checksum, checksum verified, `pg_restore --exit-on-error` into a new database | backup 1.4 MB in 0.3 s, restore 0.6 s; **row counts equal in all 27 tables** (18,046 rows) |
| Audit hash chain (`audit.verify_chain()`) on the restored copy, compared with the source | **intact**, same length |
| Role privileges after restore: `delivery_svc` cannot read accounts, `channels_svc` cannot read the audit log, `auth_svc` can run the channel export | same as the source |
| A server on the restored database with the users' sessions from before the backup | **0 of 3,000 sessions refused; 2,996 queued messages delivered, 2,996 expected, 0 duplicates** |
| Same drill with 500 users for 30 s | pass (502 of 502 queued messages) |
| Not covered | restore onto a new server (roles are cluster-wide: on a fresh cluster the migrations' role statements, or `pg_dumpall --roles-only`, run first); encrypted off-site backups and point-in-time recovery (pgBackRest/WAL-G, planned in DATA_FLOW_AND_DATABASE.md); attachment and backup blob directories |

## v2 — Phase 5 internal review fixes, 2026-12-01
See [INTERNAL_REVIEW_2026-12.md](INTERNAL_REVIEW_2026-12.md).
| Check | Result |
|---|---|
| `tests/log_privacy.rs`: requests to `/v1/username/<name>`, `/v1/keys/bundles/<account>`, `/v1/channels/<handle>/posts` and an unknown path, with logs captured at DEBUG | the log names `/v1/username/{name}` and `/v1/keys/bundles/{account_id}`, and **none of the four identifiers**; the same test **fails on the previous code** (the raw path appeared in the span) |
| CI edge check: requests with a username and a group id in the path | the access log must not contain them and must show `/v1/username` (runs in CI; Caddy is not run locally) |
| SQL D07 after migration 0018: `ops_readonly` reading envelope ids, devices or times | refused (42501); `delivery.queue_stats` readable; 316 SQL checks pass |
| Catalog review: 8 `SECURITY DEFINER` functions, all with `search_path=''` and no `PUBLIC` execute; service roles `NOLOGIN`, no superuser or `BYPASSRLS`, no role memberships | as expected |

## v2 — keystore contract and OpenMLS stable watch, 2026-12-01
| Check | Result |
|---|---|
| `crates/client-store` `cargo test --locked --test vault`: v01 the key is only in the vault (no raw or hex copy in any file) and reopens the store with the same identity; v02 a missing key is `KeyMissing`, no key is made up and the file is unchanged, a missing file is not created; v03 create refuses an existing store (also a lone WAL) and keeps its key; v04 `wipe` deletes the key first and the files, a copy taken before the wipe does not open; v05 a vault that keeps nothing stops creation before any file; v06 an orphan key with no store is replaced | **6 passed** |
| `crates/client-store` full `cargo test --locked`, clippy `-D warnings`, `cargo fmt --check` | **35 passed**, clean |
| `v2/scripts/openmls_stable_watch.py` against crates.io: all five OpenMLS pins are `-rc.1`, no stable 0.10.0 / 0.7.0 yet; with stable versions simulated it exits 1 and names each crate | **exit 0** now, **exit 1** simulated |
| Not yet covered | the Android Keystore and iOS Keychain plugins themselves (they come with the apps); key rotation (SQLCipher rekey) |

