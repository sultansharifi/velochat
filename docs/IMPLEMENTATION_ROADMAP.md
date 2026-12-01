# Implementation roadmap

Updated 2026-12-01. One app, one architecture, one roadmap: V2 only (owner
decisions 2026-12-01). V1 has zero real users and gets no further development;
it stays online as a backup and reference until V2 replaces it. Each line becomes one or more small PRs; a slice is
"done" only by the definition in the master spec §20 (UI + backend + persistence
+ authorization + errors + tests with recorded evidence + docs).

## Order and why

| Step | Slice | Depends on | Notes |
|---|---|---|---|
| 0 | Audit and these five docs | – | This PR |
| 0a | (Done before the zero-users clarification, PR #63) V1 fixes: newest messages hidden after 100 (pagination), group call rings one member, misleading "permanent deletion" text, fake online/ticks/devices/rows removed, Telegram brand removed | – | Allowed under the freeze: bugs and misleading UI only |
| 1 | `client-net` crate (typed API client, retries, outbox) | v2 server | No UI; integration tests against real server in CI |
| 2 | `client-core`: account, devices, 1:1 send/receive, sync, message-event model v1 | 1, client-store | Event model includes reply, edit, delete, reaction from day one so they never need server columns |
| 3 | Flutter app shell + flutter_rust_bridge, Android + Linux CI builds, app lock | 2 | ADR-004. First slice done (#66): sign-up, 1:1 chat with reply/edit/delete/reactions |
| 3a | Deployment kit: Docker Compose (server, PostgreSQL, Caddy/TLS, LiveKit, coturn), secrets generated on the server, encrypted backups + restore drill, firewall, monitoring, manual-approval deploy with automatic rollback | v2 server | `v2/deploy/README.md`; tested end to end in CI. Needed before the first phone test |
| 4 | Chat list + conversation UI, delivery/read receipts (encrypted receipts), typing (encrypted, ephemeral), drafts, unread counts (local) | 3 | Receipts and typing are E2EE messages; server sees only opaque traffic |
| 5 | Message actions: reply, quote, forward, edit, delete for me / everyone, reactions, pin, select, copy | 4 | All as events |
| 6 | Organisation: archive, pin, mute, folders, filters, Saved Messages, local search (FTS5 inside SQLCipher), media gallery | 4 | Folder/pin/mute state synced to own linked devices encrypted |
| 7 | Groups on MLS with roles: admin/owner as signed group-context extension, invite links (server-side token, revocable/expiring), join requests | 4, OpenMLS stable for release | |
| 8 | Attachments in app: files of any type, albums, progress, cancel/retry, chunked encryption (raises 25 MiB cap after review) | 4 | |
| 9 | Calls in app (1:1 and group) on LiveKit + frame keys, relay-only | 4 | |
| 10 | Stories with audience lists enforced server-side by per-story access tokens | 4 | |
| 11 | Profiles: usernames, QR, share links, blocking, reporting, privacy controls (last seen, calls) | 4 | |
| 12 | Linked devices via QR, backups, export, deletion UI | 2 | Server parts exist |
| 13 | Channels/communities UI on existing APIs, discovery, aggregate counts | 3 | Public, labelled non-E2EE |
| 14 | i18n (en, fa, ps, ar, zh, tr, ru) + RTL, themes, accessibility | 3 | Built into the app shell from step 3; translations filled here |
| 15 | iOS / macOS / Windows | 3 | Needs owner's Apple account |
| 17 | Polls, scheduled/silent messages, stickers, translation (on-device) | 5 | |
| 18 | Release gates, independent review, replace V1 on the website, remove V1 code/deps/infra | all | Owner approval; see CLIENT_INTEGRATION_PLAN §4 |
| – | Bots, business, payments, AI | owner approval | Disabled by default (spec §16) |

## Per-iteration reporting

At the end of each iteration the thread reports: completed, partial, missing,
changed files, tests passed/failed/not run, security implications, blockers,
next tasks; and the parity matrix is updated.

## V2 completion estimate (2026-12-01, after #66)

Roughly **35–40 %** of the work needed to replace V1, ±10 % (was 25–30 % at
the audit). The app exists for Android and Linux with 1:1 encrypted text; it
has not yet run against a real server on a phone.

| Layer | Weight | Done | Basis |
|---|---|---|---|
| Server + database | 25 % | ~80 % | Merged PRs #9–#54, CI suites |
| On-device security libraries (client-store, attachment, call-keys) | 15 % | ~70 % | Merged crates and tests; keystore bindings missing |
| Client networking + core facade | 15 % | ~40 % | #64, #65, #66: 1:1 text, edits, reactions, lookup; groups, attachments, receipts, sync to go |
| Flutter app (all screens) | 35 % | ~10 % | #66: sign-up, chat list, chat, settings, app lock; Android + Linux |
| Testing, independent review, replacing V1 | 10 % | ~15 % | End-to-end suites for net, core, bridge, app, deploy kit; no external review yet |

Cross-check: of 115 feature rows in the parity matrix (phases A–L), the V2
column has server-side code for 40 (codes 1–4) and none has a user interface.
