# Velochat v2 — secure foundation (Phase 1)

Rebuild of Velochat to the design in [`../docs/security/`](../docs/security/README.md).
Licence: **AGPL-3.0-only** ([LICENSE](LICENSE), ADR-003).

> **Status:** foundation only. There is no messaging, login, or cryptography in this
> code yet. Nothing here is end-to-end encrypted, and it must not be described as
> such until Phase 2 exit criteria pass with evidence.

## What is here

| Path | Contents |
|---|---|
| `crates/server` | Rust (axum/tokio) API skeleton with a hardened HTTP stack: body-size limit, request timeout, per-IP token-bucket rate limit (bounded memory, fails closed), `X-Forwarded-For` only from configured proxies, security headers (HSTS, CSP `default-src 'none'`, nosniff, DENY, no-referrer, no-store, CORP), request IDs, JSON errors, panic catching, content-free structured logs. |
| `db/migrations/0001_foundation.sql` | Trust-zoned PostgreSQL schemas (`identity`, `devices`, `keys`, `delivery`, `media`, `audit`), one least-privilege role per module, opaque envelopes with no sender/preview column and a 30-day TTL cap, once-only one-time-prekey claiming, append-only hash-chained audit log. |
| `db/migrations/0002_sessions.sql` | Session tokens (SR-A03): 15-minute opaque access tokens, single-use rotating refresh tokens, a replayed refresh token revokes the whole device session, only SHA-256 hashes stored, log out / log out all devices. |
| `crates/server/src/session_api.rs` | `POST /v1/session/refresh`, `GET /v1/session`, `POST /v1/session/logout`, `POST /v1/session/logout-all`. Every token failure is the same `401 invalid_token`. No endpoint issues a first session yet (passkey login is next). |
| `db/migrations/0003_device_auth_key.sql` + `src/pop.rs` | Device-bound refresh: each device registers an Ed25519 auth key; `POST /v1/session/refresh` needs `{refresh_token, timestamp, signature}` where the signature covers `"velochat-refresh-v1\0" ‖ SHA-256(token) ‖ timestamp`. A stolen refresh token alone cannot be used. |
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

Invalid values stop the server at start-up (exit code 2) rather than falling back.

## Not done yet (Phase 1 backlog)

Passkey authentication and device registration/linking (which will set the device auth key), TLS/edge config, IaC and host hardening, SOPS secrets, SAST, gitleaks,
SBOM and signed builds in CI, and the libsignal/OpenMLS spike.
