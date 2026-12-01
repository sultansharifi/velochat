# Client integration plan (V2)

Status: plan, 2026-12-01. Owner decisions of the same day: **V2 is the single
architecture**; V1 gets no further development and is kept only as a backup
and reference until V2 replaces it; nothing is implemented twice; there are no
real users, so no migration.

## 1. What exists and what is missing

| Layer | State | Where |
|---|---|---|
| Server (Axum, Postgres, least-privilege roles) | Built, tested in CI | `v2/crates/server`, `v2/db` |
| Client security store (libsignal stores, OpenMLS storage, history, safety numbers, backups, message requests) on SQLCipher | Built, tested | `v2/crates/client-store` |
| Attachment encryption | Built, 25 MiB cap | `v2/crates/attachment` |
| Call frame keys | Built, browser-tested with LiveKit | `v2/crates/call-keys` |
| Networking client (HTTP + websocket to the v2 API) | **Missing** | |
| Rust "core" facade that apps call (one API: sign up, send, receive, sync) | **Missing** | |
| flutter_rust_bridge bindings | **Missing** | |
| Flutter app (UI) | **Missing** | |
| Platform keystore plugins (Android Keystore, iOS/macOS Keychain, Windows DPAPI/TPM, Linux Secret Service) | **Missing** | |

So the work is: a networking layer, a core facade, bindings, and the app. None of
the cryptography is re-implemented in Dart; Dart only renders state and passes
user intent to Rust.

## 2. Target structure

```
v2/
  crates/
    client-store/      (exists)  encrypted local state
    attachment/        (exists)
    call-keys/         (exists)
    client-net/        (new)     typed HTTP/WebSocket client for the v2 API,
                                 rustls, certificate pinning optional, retries,
                                 offline outbox
    client-core/       (new)     the only API the app sees: Account, Device,
                                 Conversations, Messages, Groups, Calls, Backup.
                                 Owns the event loop, outbox, sync, scheduler.
  app/                 (new)     Flutter app
    rust/              bridge crate: thin flutter_rust_bridge wrapper over client-core
    lib/               Dart UI only
```

Rules:

1. Dart never sees key material, session state or plaintext of other people's
   data beyond what is being rendered.
2. `client-core` exposes coarse operations ("send text to conversation X") and a
   stream of view-model events; no crypto primitives cross the bridge.
3. The SQLCipher key is a random 32-byte key held by the platform keystore
   (already the design in `client-store`), unlocked behind the app lock.
4. Every new message feature (reactions, edits, deletes, replies, polls…) is a
   typed event inside the encrypted payload, defined once in `client-core`
   (see the event model in [FEATURE_DEPENDENCY_MAP.md](FEATURE_DEPENDENCY_MAP.md)).

## 3. Milestones

| # | Milestone | Done when |
|---|---|---|
| C1 | `client-net` + `client-core` skeleton: register with passkey (WebAuthn via platform), device keys, upload prekeys, fetch/ack queue, send 1:1 text | Rust integration test: two `client-core` instances against a real v2 server exchange messages; restart in the middle loses nothing |
| C2 | Flutter shell + bridge on Android and Linux desktop (CI-buildable), chat list + conversation screen, app lock | `flutter test`, widget tests, Android debug APK built in CI, Linux build in CI |
| C3 | Groups on MLS (create, add, remove, leave) | Removed member cannot decrypt (already proven in spike; repeated through `client-core`) |
| C4 | Attachments, voice notes, stories | |
| C5 | Calls via LiveKit + frame keys | Existing `tests/calls-e2ee` repeated with the app's key path |
| C6 | Linked devices (QR), backups, export, deletion UI | |
| C7 | iOS, macOS, Windows builds | Needs Apple developer account (owner) for signing |
| C8 | Feature parity phases A–J on top (see roadmap) | |

Browser: per ADR-004 a browser client is deferred and, if built, ships under the
reduced-assurance web threat model in `docs/security/THREAT_MODEL.md`.

## 4. Replacing V1

Velochat has **no real users** (owner, 2026-12-01), so there is no user
migration and no legacy compatibility work. V1 stays online only as a backup and
functional reference until V2 replaces it.

1. V1 gets no new features. Its code is the reference for which behaviours V2
   must have (the V1 column of the parity matrix).
2. When V2 passes the functional tests and the gates in
   `docs/security/SECURITY_RELEASE_CHECKLIST.md` (including independent review)
   and the owner approves, the existing website is switched from the V1 build
   to V2: either the V2 web client under the reduced-assurance web threat model,
   or a page that links to the V2 apps (owner's choice at that point).
3. Then V1 is removed: `src/`, V1 npm dependencies, Capacitor V1 Android
   project, `supabase/` and the Supabase project (owner deletes it; nothing is
   kept because no user data exists), V1 CI jobs and the Pages workflow's V1
   build.

## 5. Risks

- flutter_rust_bridge adds a code-generation step; pin versions and check the
  generated code into CI diff checks.
- WebAuthn on desktop Linux has no platform authenticator; desktop Linux may
  need a security key or a linked-device flow (C6) instead.
- OpenMLS is still on 0.10.0-rc.1 (see `docs/security/OPENMLS_UPGRADE.md`); C3 can
  be built but not released until a stable release passes review.
