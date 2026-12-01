# Internal security review, December 2026 (Phase 5)

An internal, structured pass over the v2 server and database before an
independent review. It does not replace the independent cryptography
review and penetration test in ROADMAP.md (Phase 5). It finds what can be
fixed first, so outside reviewers spend their time on the harder questions.

Scope: `v2/crates/server`, `v2/db/migrations` (0001–0017), `v2/deploy`,
as of main after PR #53. Not in scope: the apps, libsignal and OpenMLS
internals, and production hosts, which do not exist yet.

## Method

| Area | How it was checked |
|---|---|
| Database privileges | A fresh database with all migrations, queried in the catalog: every `SECURITY DEFINER` function, its `search_path` and who may run it; every schema's ACL; the service roles' login, superuser, `BYPASSRLS` and memberships; column grants of the operator role |
| Request handling | Read the router, its layers (body limits, timeouts, rate limit, CORS, error normalisation, panic catching) and what is logged; fuzzed in PR #52 (`http_router`: no request leads to a 500) |
| Metadata the server keeps | Followed every identifier in a request (path, headers, body) to logs and tables, at the server and at the edge proxy (Caddy) |
| Secrets in comparisons | Where client secrets are compared (tokens, unidentified access keys): only their SHA-256 is stored and looked up |
| Load and recovery | PR #53: security controls stay on at 3x load; restore keeps privileges and the audit chain |

## Findings

| Id | Severity | Finding | Status |
|---|---|---|---|
| R-01 | Medium | **Request paths were logged with the identifiers in them.** The server's request span carried the raw path, and the edge access log kept the full URI without its query. Paths name usernames (`/v1/username/{name}`), the accounts whose prekeys are fetched (`/v1/keys/bundles/{account_id}`), MLS groups (`/v1/groups/{group_id}/messages`), profiles and channels. With timestamps and request ids, logs would record who looks up whom and which group is active when: metadata a zero-access server should not keep. Any error logged inside a request (for example a failed username lookup) carried the path too. | **Fixed**: the server logs the matched route template (`/v1/username/{name}`) and nothing for unmatched paths; the edge log keeps only the first two segments (`/v1/username`). Test `tests/log_privacy.rs` fails on the old code and passes now; the CI edge check sends identifiers in paths and fails if they reach the log. |
| R-02 | Low | **The operator role read per-envelope metadata.** `ops_readonly` could select `id, recipient_dev, created_at, expires_at` of every queued envelope: when each device receives messages, and how many. Monitoring needs totals only. | **Fixed**: migration 0018 revokes the column grants and gives the role `delivery.queue_stats` (queued, devices waiting, age of the oldest, expired but not swept). SQL test D07 checks both. |

## Checked and in order

- All 8 `SECURITY DEFINER` functions pin `search_path = ''` and none can be run by `PUBLIC`. Those that service roles call check the caller inside the function: moderators only for `moderate` and `suspend_community`, the account's own passkey for `delete_account`.
- Service roles (`auth_svc`, `keys_svc`, `delivery_svc`, `channels_svc` and the others) are `NOLOGIN`, not superuser, without `BYPASSRLS`, and not members of other roles. Each schema is usable only by the roles that need it, and `public` is closed to `PUBLIC`.
- The SQL suites (316 checks) already test cross-role access, for example that `delivery_svc` cannot read accounts and `channels_svc` cannot read or forge the audit log.
- Bearer and refresh tokens are 32 random bytes, stored and looked up only as SHA-256. Refresh needs a proof-of-possession signature (`verify_strict`). Unidentified access keys are stored and compared as SHA-256.
- CORS allows configured origins only, without credentials mode.
- Bodies are capped (general limit, with separate larger caps for attachments and backups). Every route has a timeout. Panics become a uniform 500 with no detail.
- Query strings, headers and bodies are never logged. The edge log drops client addresses.
- The rate limit is per client address (IPv6 per /64). `X-Forwarded-For` is honoured only from configured proxies (fuzzed in PR #52), and it stays on under load (PR #53).
- Public channels and communities are labelled `"e2ee": false` and store no author and no readers.

## Open, for the independent review

- The cryptographic design as a whole: the libsignal and MLS integration, sealed sender, the call key schedule, and the backup and attachment formats. This review checked how the server uses them, not whether the design is sound.
- Abuse at scale from many addresses (IPv6 ranges, botnets) against username lookup and channel reports, beyond the per-account quotas.
- The apps: key storage, screen security, notification content.
- Production hosts once they exist: TLS, firewalls, secrets handling and off-host log shipping.
