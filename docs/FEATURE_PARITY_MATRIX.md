# Velochat feature parity matrix

Audit date: 2026-12-01. Audited commit: `7aad94c` (main) plus PRs #60 and #61 (merged during the audit).
Reference set: Telegram's public FAQ, feature history ("evolution"), blog and core
docs. Velochat aims at the same *capabilities*, not Telegram's look, brand or
data model. Where Telegram's design is weaker on privacy (cloud chats readable by
the server, server-side search of private chats), Velochat deliberately differs.

Evidence rule: a feature counts only when code paths exist end to end **and** the
behaviour was checked. Icons, settings rows, API skeletons, dependencies in
`package.json` and design documents are not evidence.

## Status codes

| Code | Meaning |
|---|---|
| 1 | Fully implemented and verified (automated test or recorded manual check) |
| 2 | Implemented but not tested |
| 3 | Partially implemented |
| 4 | Backend only (no client uses it yet) |
| 5 | UI placeholder only (button or row that does nothing, or shows fake data) |
| 6 | Missing |
| 7 | Blocked by a security or architectural dependency |

Columns: **v1** = legacy React/Supabase app (`src/`, `supabase/`). **v2** = Rust
security core (`v2/`). v2 has no user-facing client yet (see
[CLIENT_INTEGRATION_PLAN.md](CLIENT_INTEGRATION_PLAN.md)), so every v2 server
feature is at best code 4 until a client ships.

Per-feature backend, database, security, dependency and acceptance details are in
[FEATURE_DEPENDENCY_MAP.md](FEATURE_DEPENDENCY_MAP.md) (grouped by phase) so this
table stays readable. "Tests" lists what actually covers the feature today.

## Direction (owner decision, 2026-12-01)

V2 (Rust security core + Flutter client, ADR-004) is the only architecture.
V1 has **zero real users** and gets no further development; it stays online as
a backup and reference until V2 replaces it (no user migration). Every new feature below is built once, in V2. The v1 column
is kept so we know which V1 behaviour must be re-implemented in V2 before V1 can
be retired, and to track misleading V1 UI that must be removed. See
[CLIENT_INTEGRATION_PLAN.md](CLIENT_INTEGRATION_PLAN.md) §4 for how V1 is replaced
and removed.

## Section 4: observed issues in the current v1 app

"Fix plan" says what V1 gets under the freeze. **V1 fix** = critical bug or
misleading/unsafe UI, fixed in V1 now. **V2** = built in V2 only; in V1 the
fake control is removed instead of implemented.

| Issue | Status at audit | Source | Fix plan |
|---|---|---|---|
| "Telegram" branding | 5 (wrong brand) | `ChatSidebar.jsx:37`, `WelcomeScreen.jsx:74`, `SetupProfile.jsx:48`, `bg-telegram-green` class | V1 fix: rename to Velochat (misleading third-party brand) |
| Hardcoded "online" in chat header | 5 | `ChatHeader.jsx:52,59` | V1 fix: remove fake label. V2: privacy-aware presence |
| Green online dot on every DM in list | 5 | `ContactItem.jsx:55` | V1 fix: remove fake dot. V2: presence |
| Last-seen labels | 6 (only "online" fake exists) | none | V2 |
| Unconditional double ticks | 5 | `MessageBubble.jsx:16` | PR #60 (already in flight before the freeze) |
| Conversation search button | 5 | `ChatHeader.jsx:63` | V1 fix: remove dead button. V2: local search in SQLCipher |
| Emoji button | 5 | `MessageInput.jsx:29` | V1 fix: remove dead button. V2: picker + recent emoji |
| Saved Messages | 5 | `SettingsTab.jsx:57` | V1 fix: remove row. V2: note-to-self conversation (local + linked devices) |
| Chat Folders | 5 | `SettingsTab.jsx:60` | V1 fix: remove row. V2: folders stored client-side, synced across linked devices encrypted |
| Devices count "1" | 5 (hardcoded) | `SettingsTab.jsx:59` | V1 fix: remove fake count. V2: real device list from `sessions.rs` |
| Privacy and Security settings | 5 | `SettingsTab.jsx:62` | V1 fix: remove row. V2 |
| Notifications and Sounds | 5 | `SettingsTab.jsx:61` | V1 fix: remove row. V2 (content-free push already server-side) |
| Data and Storage | 5 | `SettingsTab.jsx:63` | V1 fix: remove row. V2 |
| Language selector | 5 (shows "English", no action) | `SettingsTab.jsx:64` | V1 fix: remove fake value. V2: i18n with RTL |
| Invite Friends | 6 | none | V2 |
| Power saving | 5 (state only, no effect) | `SettingsTab.jsx:20` | V1 fix: remove toggle that does nothing. V2 |
| Appearance persistence | 3 (dark toggle resets on reload) | `SettingsTab.jsx:26` | V2 (V1 toggle still works for the session; not critical) |
| 100-message history | 3 (bug: loads the **oldest** 100, newest never shown after 100) | `ChatWindow.jsx:119` | **V1 critical fix**: newest page first + cursor for older pages |
| Loading / retry / duplicates / optimistic updates | 3 | `ChatWindow.jsx:18,126` | **V1 critical fix** where messages are lost or duplicated; otherwise V2 |
| Group call buttons call one member | 3 (bug: calls `participant_emails` other than me, i.e. one person) | `ChatWindow.jsx:247` | **V1 critical fix** (rings the wrong person): hide call buttons in groups |
| Account deletion claims permanent removal | 5 (misleading) | `SettingsTab.jsx:34,201` | **V1 fix** (misleading privacy claim): rename to "Deactivate" and say what stays. V2 has real deletion |
| Unread counter | 5 (shared column, never incremented) | `conversations.unread_count`, `ContactItem.jsx:38` | V1 fix: hide the badge unless PR #60 supplies real per-user counts |

## Phase A: messaging

| Feature | v1 | v2 | Source | Tests |
|---|---|---|---|---|
| Send/receive text 1:1 | 1 | 4 | `ChatWindow.jsx`; v2 `delivery_api.rs` | v1 smoke (needs creds); v2 `cargo test`, spike `signal_1to1.rs` |
| Send/receive in groups | 1 | 4 (core + Flutter UI; not yet on a real phone) | v1 same; v2 `mls_api.rs`, `delivery.rs` group, `client-core/src/group.rs` | v2 `server_groups.rs`, client-core `groups.rs` g01 |
| Reply to messages | 2 (PR #60 merged, needs owner SQL) | 6 | PR #60 | PR #60 `message-status.test.mjs` |
| Quoted / selected-text quotes | 6 | 6 | | |
| Forward / forward to many | 6 | 6 | | |
| Edit + edited indicator | 7 (v1 messages are immutable by design, F-02) | 6 | `phase05_security_hardening.sql` | |
| Delete for me | 6 | 6 | | |
| Delete for everyone | 3 (sender-only row delete exists in RLS, no UI) | 6 | initial schema policy | RLS audit |
| Copy / select text | 2 | 6 | `MessageBubble.jsx` user-select | |
| Multi-select | 6 | 6 | | |
| Pin / unpin | 2 (PR #60 merged) | 6 | | |
| Reactions + counts | 6 | 6 | | |
| Mentions / hashtags | 6 | 6 | | |
| Rich text / markdown | 6 | 6 | `react-markdown` installed but unused | |
| Safe clickable links | 6 | 6 | | |
| Link previews (privacy-preserving) | 6 | 6 | must be sender-generated in v2 | |
| Typing indicators | 6 | 6 | | |
| Sent/delivered/read/pending/failed | 3 (PR #60 for delivered/read; pending/failed missing) | 3 (server queue + ack; no client receipts) | `delivery_api.rs` | |
| Unread counters | 5 | 6 | | |
| Per-conversation drafts | 6 | 6 | | |
| Scheduled / repeating / silent | 6 | 7 (needs client-side scheduler, see dependency map) | | |
| Disappearing messages | 6 | 3 (client-store purge on open) | `client-store/src/history.rs` | `client-store/tests/history.rs` |
| View-once media | 6 | 6 | | |
| Polls / quizzes / checklists | 6 | 6 | | |
| Translation | 6 | 6 | on-device only (Phase L gate) | |
| Stickers / GIFs | 6 | 6 | GIF search would leak queries; needs proxy design | |
| Favourite + recent emoji | 5 (button only) | 6 | `MessageInput.jsx` | |
| Versioned message-event model | 6 | 6 | designed in dependency map | |

## Phase B: organisation and search

| Feature | v1 | v2 | Source | Tests |
|---|---|---|---|---|
| Archived / pinned / muted chats | 6 | 6 | needs per-user conversation state | |
| Custom folders | 5 | 6 | | |
| Built-in filters | 6 | 6 | | |
| Mark read / unread | 6 | 6 | PR #60 adds read RPC | |
| Clear local history | 6 | 3 (client-store delete APIs) | `history.rs` | |
| Leave / delete conversation | 2 (PR #61 merged, leave group) | 4 (`mls_api.rs` remove) | | |
| Saved Messages | 5 | 6 | | |
| Personal reminders | 6 | 6 | | |
| Global search (contacts + chat names) | 3 (sidebar filters chat names only) | 6 | `ChatSidebar.jsx` | |
| In-conversation search | 5 | 6 (must be local, SQLCipher) | | |
| Search by date/sender/media | 6 | 6 | | |
| Shared media / docs / links / voice gallery | 6 | 6 | | |
| Jump to original message | 6 | 6 | | |
| Cursor pagination | 3 (buggy limit 100) | 1 (server fetch is cursor/ack based) | `delivery_api.rs` | v2 tests |
| Virtualised list | 6 | 6 | | |

## Phase C: groups

| Feature | v1 | v2 | Source | Tests |
|---|---|---|---|---|
| Create group | 1 | 4 (core + Flutter UI) | `NewGroupDialog.jsx`; v2 `POST /v1/groups`, `Core::create_group` | RLS audit, v2 tests, client-core g01 |
| Group info page / member list | 2 (PR #61 merged) | 4 (Flutter `GroupInfoScreen`: rename, add, remove) | `v2/app/lib/src/screens/group.dart` | Linux integration (bridge checks only) |
| Add member | 1 (PR #59, admin RPC) | 4 (MLS commit, `Core::add_group_members`) | `20261201190000_group_add_member.sql` | RLS audit results 2026-12-01; client-core g01 |
| Remove member / leave | 2 (PR #61 merged) | 4 (remove done in core; leave not yet) | `Core::remove_group_member` | spike `mls_groups.rs`; client-core g01 (removed member gets nothing, cannot send) |
| Ownership transfer / multiple admins / granular permissions | 6 | 6 | single `group_admin_email` | |
| Restrictions, ban/unban | 6 | 6 | | |
| Invite links (expiring, revocable, QR) | 6 (`invite_link` column unused) | 6 | | |
| Join requests | 6 | 6 | | |
| Public vs private group models | 6 | 3 (communities = public, MLS = private) | `0017_communities.sql` | SQL tests |
| Description / photo | 3 (photo at create only) | 6 | | |
| Topics / threads | 6 | 6 | | |
| Slow mode, welcome, anti-spam | 6 | 6 | | |
| Reporting / moderation / admin log | 6 | 3 (channels moderators via operator SQL, audit chain) | `0016_channels.sql` | SQL tests |

## Phase D: channels and communities

| Feature | v1 | v2 | Source | Tests |
|---|---|---|---|---|
| Channel create / post / subscribe | 6 | 4 | `channels_api.rs`, `0016_channels.sql` | `cargo test`, SQL suite |
| Explicit non-E2EE labelling | n/a | 4 | `e2ee:false` in API responses | tests |
| Communities | 6 | 4 | `0017_communities.sql` | SQL suite |
| Discovery, categories, public search | 6 | 6 | | |
| Scheduled publishing, pinned posts, comments, reactions, albums | 6 | 6 | | |
| Aggregate view counts / analytics | 6 | 6 | | |
| Moderation UI | 6 | 3 (operator-only moderator grants) | | |
| Live broadcast | 6 | 3 (LiveKit voice rooms exist) | `call_rooms.rs` | `tests/calls-e2ee` |

## Phase E: media and files

| Feature | v1 | v2 | Source | Tests |
|---|---|---|---|---|
| Images / video | 1 | 4 | `MediaPreview.jsx`, private bucket; v2 `attachments.rs` | smoke (creds), v2 tests |
| Voice messages | 2 | 6 | `VoiceRecorder.jsx` | |
| Documents (PDF, DOCX, ZIP …) | 6 (upload accept=image/video only; message_type check blocks `file`) | 4 (opaque encrypted blobs) | | |
| Encrypted attachments | 7 (v1 is plaintext by design) | 4 | `crates/attachment` (25 MiB cap) | crate tests |
| Albums / multi-file | 6 | 6 | | |
| Progress, cancel, retry, resume | 6 | 6 | | |
| Waveforms, playback speed | 6 | 6 | | |
| Round video, contact cards, location | 6 | 6 | | |
| Live location | 6 | 6 | | |
| Image crop / edit | 6 | 6 | | |
| Transcription (on-device) | 6 | 6 | | |

## Phase F: calls

| Feature | v1 | v2 | Source | Tests |
|---|---|---|---|---|
| 1:1 voice / video | 1 (owner-verified on iPhone Safari + laptop, 2026-11-28) | 4 | `CallModal.jsx`, `IncomingCallModal.jsx` | `scripts/call-test`, `ice-policy.test.mjs` |
| Relay-only ICE (IP privacy) | 1 | 1 | `src/lib/icePolicy.js` | `npm run test:unit` |
| Group voice / video | 5 (buttons call one member) | 4 (LiveKit + frame keys) | `call_rooms.rs`, `crates/call-keys` | `tests/calls-e2ee` |
| Voice rooms, screen share | 6 | 4 | | `tests/calls-e2ee` |
| Call history | 2 | 6 | `CallsTab.jsx` | |
| Missed-call / background notifications | 6 | 3 (content-free push server side) | `push.rs` | spike s09 |
| Raise hand, reactions, quality indicators, reconnection | 6 | 6 | | |

## Phase G: stories

| Feature | v1 | v2 | Source | Tests |
|---|---|---|---|---|
| Image / video stories, 24 h expiry | 2 | 6 | `StoriesBar.jsx` | smoke (creds) |
| Video stories up to 90 seconds (owner requirement 2026-12-01; V1 cuts videos to 5 s, not fixed under the freeze). Acceptance: a 90 s video posts and plays in full; longer videos are trimmed by the user before posting, never silently cut | 3 (5 s limit) | 6 | | |
| Captions | 2 | 6 | | |
| Viewer list | 3 (`viewed_by`, RPC) | 6 | `mark_story_viewed` | RLS audit |
| Audience = contacts only (enforced in RLS) | 1 | 6 | phase 0.5 policy | RLS audit |
| Text stories, reactions, replies, close friends, custom lists, archive, albums, edit, mute | 6 | 6 | | |

## Phase H: profiles, contacts, discovery

| Feature | v1 | v2 | Source | Tests |
|---|---|---|---|---|
| Display name, photo, bio | 1 | 4 (encrypted profile) | `SettingsTab.jsx`; `profile_api.rs` | v2 tests |
| Exact-match lookup with rate limit | 1 (email RPC) | 4 (username, 30/h) | `find_profile_by_email`; `discovery_api.rs` | RLS audit; SQL suite |
| Unique usernames, QR, share link | 6 | 4 (lookup only) | | |
| Contacts list | 2 (derived from DMs) | 6 | `ContactsTab.jsx` | |
| Message requests, block / unblock | 6 | 4 (client-store) | `requests.rs` | `client-store/tests/requests.rs` |
| Report user | 6 | 6 | | |
| Visibility / last-seen / call-permission controls | 6 | 6 | | |

## Phase I: security and privacy

| Feature | v1 | v2 | Source | Tests |
|---|---|---|---|---|
| Passkey registration / login | 6 | 4 | `passkey_api.rs` | `tests/e2e/passkeys.cjs` (Chromium) |
| Device-bound session refresh | 6 | 4 | `pop.rs`, `sessions.rs` | v2 tests |
| Device management / linking / revocation / logout all | 6 | 3 (sessions + devices tables, no linking flow) | | |
| App lock | 3 (second password per session) | 6 | `VerifyPassword.jsx` | |
| Biometric lock, keystore | 6 | 7 (needs Flutter client) | | |
| Safety numbers, key-change warnings | 6 | 4 | `client-store/src/safety.rs` | `tests/safety.rs` |
| libsignal 1:1 | 7 | 4 | spike + delivery | spike tests |
| OpenMLS groups | 7 | 7 (prerelease 0.10.0-rc.1) | `OPENMLS_UPGRADE.md` | spike tests |
| Sealed sender | 7 | 4 | `sender_cert.rs` | v2 tests |
| Encrypted local storage | 7 | 4 | `client-store` SQLCipher | crate tests |
| Encrypted backups + recovery key | 6 | 4 | `backup.rs`, `backups.rs` | tests |
| Data export | 6 | 4 | `account_api.rs` | spike s13 |
| Account deletion | 5 (misleading) | 4 (passkey-confirmed) | `account_api.rs` | spike s11 |
| Content-free push | 6 | 4 | `push.rs` | spike s09 |
| App-icon customisation | 1 | n/a | `AppIconPicker.jsx`, `scripts/android-customize.mjs` | |

## Phases J to L

| Feature | v1 | v2 | Notes |
|---|---|---|---|
| Light / dark theme | 3 (not persisted) | 6 | |
| System theme, accent, wallpapers, font size | 6 | 6 | |
| i18n (en, fa, ps, ar, zh, tr, ru) + RTL | 6 | 6 | |
| Long-press / context menus, swipe to reply / archive | 6 | 6 | |
| Skeletons, offline indicator, retry states | 6 | 6 | |
| Flutter client (Android, iOS, desktop) | n/a | 6 | ADR-004 decided, no code |
| Bots, webhooks, mini apps, business, payments, AI | 6 | 6 | Off until owner approves architecture (spec §16) |

## Change log

- 2026-12-01: first audit.
