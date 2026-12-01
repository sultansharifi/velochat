# Feature dependency map (V2)

How features depend on each other, what each needs from server, database and
client, and what "done" means. V2 only; V1 gets no further development (owner decisions 2026-12-01).

## Foundations everything else depends on

```
v2 server (exists) ──► client-net ──► client-core ──► flutter_rust_bridge ──► Flutter app
                                         │
               client-store (exists) ────┤
               attachment (exists) ──────┤
               call-keys (exists) ───────┘
```

### F1. Message-event model (in client-core)

Every conversation item is an encrypted envelope; the server sees only an opaque
blob, a destination and a size bucket. Inside:

```
Event {
  v: 1,                       // schema version, unknown versions are kept and shown as "update the app"
  id: 16 random bytes,        // client-generated, idempotency key for the server too
  conv: conversation id,
  sender_device: (account, device),
  sent_at: client time (display only, never trusted for ordering),
  kind: Text{body, entities[]} | Media{attachment pointers} | Reply{target_id, quote?}
      | Edit{target_id, new_body, edit_no} | Delete{target_id, scope: everyone}
      | Reaction{target_id, emoji, on/off} | Pin{target_id, on/off}
      | Receipt{delivered|read, up_to_ids[]} | Typing{on/off}
      | Poll{...} | PollVote{...} | ExpireTimer{seconds} | ...
}
```

Rules: edits and deletes are accepted only from the original sender device's
account (checked by the receiving client against the stored original); in MLS
groups "delete for everyone" by admins requires the admin role carried in the
authenticated group context. Ordering is by local receive order plus causal
`target_id` links, not by client clocks. Receipts and typing are optional per
privacy settings and never stored by the server.

Tests: property tests for apply-order independence (edit before original arrives
is buffered), adversarial tests (edit of someone else's message is rejected,
reaction spam capped, unknown kind kept).

### F2. Per-user private state sync

Archive, pin, mute, folders, drafts, Saved Messages, recent emoji: kept in
client-store, synced to the user's own linked devices as E2EE "sync" events to
self. Never a server-readable table.

### F3. Scheduling under E2EE

The server cannot encrypt for you, so scheduled messages are either
(a) held on the sender's device and sent when due (fails if every device of the
sender is offline at that time; the app shows "will send when this device is
online"), or (b) pre-encrypted now and handed to the server with a release time.
Option (b) leaks the release time to the server and fails if recipients'
sessions rotate or group epochs change before release (MLS: message for a stale
epoch is rejected), so V2 uses (a) by default and (b) only for 1:1 with a
warning. Repeating messages: (a) only.

### F4. Search

Private search: SQLite FTS5 inside the SQLCipher database, on device. Public
channel search: separate server index over public posts only. Never a server
index of private chats.

## Feature groups

For each group: server, database, client, security, depends on, done when.

| Group | Server | Database | Client | Security notes | Depends on | Done when |
|---|---|---|---|---|---|---|
| A. Message actions (reply, quote, forward, edit, delete, reactions, pin, mentions, formatting) | none beyond delivery | none | F1 kinds, renderer, long-press menu | Content stays inside payloads; forward strips original sender unless user keeps it | F1 | Two clients in an integration test see identical state after random event order; adversarial cases rejected |
| A. Receipts, typing, unread | none | none | F1 Receipt/Typing; local counters | Opt-out settings; no server storage | F1 | |
| A. Link previews | none | none | Sender fetches preview (optional, off by default), attaches as encrypted media | Recipient never fetches; sender's IP exposed to the site, so off by default | F1, attachments | |
| A. Disappearing / view-once | none | none | Timer events + local purge (exists in client-store) | Screenshots cannot be prevented; UI says so | F1 | |
| A. Polls / quizzes / checklists | none | none | F1 kinds | Votes visible to group; anonymous polls need design review | F1 | |
| B. Archive / pin / mute / folders / Saved Messages / drafts | none | none | F2 | | F2 | |
| B. Search, media gallery, jump-to | none | none | F4, local indexes | | F4 | |
| C. Group roles, bans, slow mode, invite links, join requests | invite-link tokens (hashed), join-request queue | new tables in `delivery`/`identity` schemas with role grants | MLS proposals/commits; roles in signed group context | Server never decides membership of private groups; only routes. Removed members cannot read new epochs (spike proves) | OpenMLS stable | Removed member test, unauthorised add test, link revoked test |
| C. Public groups | community APIs (exist) | exist | UI | Explicitly non-E2EE | – | |
| D. Channels / communities | exist; add discovery, scheduled posts, aggregate views | add counters table (no per-reader rows) | UI | Labelled non-E2EE; no follower lists exposed | – | |
| E. Files, albums, progress, resume | chunked upload endpoints, per-account quota | quota table | chunked AEAD (per-chunk nonce + final MAC over chunk list) | Re-review before raising 25 MiB cap | attachment crate | |
| F. Calls | exist (TURN creds, LiveKit tokens) | none | LiveKit SDK + frame keys | Relay-only; call secret separate from frame keys; rekey on leave | call-keys | |
| G. Stories | story blobs + per-story audience tokens | story table with opaque ids, TTL | audience lists local, keys sent E2EE to audience | Audience enforced by who gets the key, plus server token | F1 | |
| H. Usernames, QR, blocking, reporting | lookup exists; report endpoint | reports table (minimal) | UI; blocking exists in client-store | Anti-enumeration (exists); report contents only what reporter chooses to forward | – | |
| I. Linked devices, backups, export, delete | exist | exist | UI + QR provisioning | | client-core | |
| J. i18n / RTL / themes / accessibility | none | none | Flutter `intl`, `Directionality` | | app shell | |
| K. Desktop / iOS | none | none | builds, keystore plugins | | app shell | |
| L. Bots, business, AI, payments | not built | not built | not built | Off until owner approves architecture | owner | |
