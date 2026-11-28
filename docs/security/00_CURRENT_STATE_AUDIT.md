# Current-State Security Audit — Velochat (as of commit `80fcecb`)

Date: 2026-11-28 · Phase 0 · Scope: everything in this repository at `main`.
Method: manual code review of every non-UI-kit source file, the Supabase migration and
the CI/deploy workflows, plus the automated checks listed in
[SECURITY_TEST_RESULTS.md](SECURITY_TEST_RESULTS.md). Row-level-security (RLS) findings
marked **Reproduced** were executed against a real PostgreSQL 16 server with synthetic users
(see `security/rls-audit/`). Everything else is **code review only** and has not been
exploited against a live deployment.

> Not finding a vulnerability is not evidence that none exists. This audit is a starting
> point for the rebuild, not a clearance.

## 1. What Velochat is today

| Area | Implementation |
|---|---|
| Client | React 18 + Vite single-page app, served as static files (GitHub Pages workflow) |
| Backend | Supabase (hosted PostgreSQL + PostgREST + Realtime + Storage + GoTrue auth). The browser talks to the database directly through PostgREST; authorization is only RLS. |
| Identity | Email + password (Supabase Auth, min length 6). Users are identified in data by **email address**. |
| "App password" | Second password (min 4 chars) bcrypt-hashed in `profile_secrets`; the "verified" state is a `sessionStorage` flag in the browser. |
| Messages | Stored as **plaintext** in `public.messages.content`. No end-to-end encryption of any kind. |
| Media | Uploaded to a **public** Storage bucket; URLs are permanent and unauthenticated. |
| Calls | Browser WebRTC (DTLS-SRTP peer-to-peer), signalling via DB rows, STUN/TURN from Google and metered.ca. |

**Bottom line:** Velochat is a conventional client-server chat app. Its server operator,
Supabase, any database dump or backup, and anyone who obtains a media URL can read private
content. None of the master prompt's E2EE / zero-access acceptance criteria (§40) are met,
and several authorization flaws let ordinary members tamper with other people's data.
This is the expected state for a prototype, and it is why the plan is a rebuild rather
than a patch (see [ADR-001](adr/ADR-001-rebuild-instead-of-patch.md)).

## 2. Findings

Severity uses CVSS-style judgement for a deployment with real users.
"Reproduced" = demonstrated in the offline RLS harness; "Code review" = read from source.

| ID | Severity | Finding | Evidence | Status |
|---|---|---|---|---|
| F-01 | Critical | **No E2EE.** Message text, media, call metadata are plaintext to the server, Supabase, DB backups and admins. | `messages.content text`; case I01 | Reproduced |
| F-02 | Critical | **Any group member can rewrite any message in that conversation, including `content` and `sender_email`** (forgery/tampering). The UPDATE policy only checks membership and has no column restriction or sender check. | case C01 | Reproduced |
| F-03 | Critical | **Any member can change group membership and admin:** remove the admin, make themselves admin, add outsiders. UPDATE on `conversations` is allowed for all participants on every column. | cases C02, C03 | Reproduced |
| F-04 | High | **Any member can delete the whole conversation for everyone**, cascading every message. | case C04 | Reproduced |
| F-05 | Critical | **Media is world-readable.** Bucket `uploads` is `public=true` and has a `select to public` policy; object names are `<user-uuid>/<timestamp>-<original filename>`, so the listing leaks user IDs and file names to unauthenticated callers. | case C09 (on a storage stub) + migration | Reproduced on stub; behaviour of real Supabase Storage list API to be confirmed |
| F-06 | High | **Account enumeration / scraping:** every signed-in user can read every profile, including **email addresses**, names, photos, bios. | case C05 | Reproduced |
| F-07 | High | **Hard-coded TURN credentials** for `global.relay.metered.ca` are committed in `src/components/chat/CallModal.jsx`. Anyone can use (and bill) the relay account. | source lines 11–22 | Code review — **rotate these credentials now** |
| F-08 | Medium | Stories of **all users** are visible to **all** signed-in users, together with the list of who viewed them. | case C06 | Reproduced |
| F-09 | Medium | Anyone can create a group containing arbitrary people (spam/harassment, no consent or invitation). | case C07 | Reproduced |
| F-10 | Medium | Call history can be forged (insert a `calls` row naming other people). Call-signal rows can be rewritten by either party. | case C08 | Reproduced |
| F-11 | Medium | **IP disclosure:** `file_url` is a free-text column, so a sender can point an "image" at their own server and learn recipients' IPs when it auto-loads. Peer-to-peer WebRTC with Google STUN exposes both parties' IPs to each other; SDP (with candidate IPs) is stored in the DB. | `MessageBubble.jsx`, `call_signals` | Code review |
| F-12 | Medium | "App password" lock is weak: 4-character minimum, no attempt limiting on `verify_app_password` RPC (online guessing), and the lock state is a client-side `sessionStorage` flag — it is a UI gate only and does not protect data. | migration, `VerifyPassword.jsx`, `ChatApp.jsx` | Code review |
| F-13 | Medium | Identity is the email string from the JWT. Email change / reuse semantics are undefined; `participant_names` are client-supplied and can impersonate display names. | migration, `NewChatDialog.jsx` | Code review |
| F-14 | Medium | Dependency advisories in production deps: 8 (4 high, 4 moderate) incl. `react-router` open-redirect→XSS, `zod`, `postcss`, `nanoid`. | `npm audit --omit=dev` | Reproduced (tool output) |
| F-15 | Low | Unused heavy dependencies widen the supply-chain surface (`@stripe/*`, `three`, `react-leaflet`, `html2canvas`, `canvas-confetti`, `recharts`, …). | `package.json` vs `src/` | Code review |
| F-16 | Low | CI actions pinned by tag, not commit SHA; no SAST, secret scanning, SBOM or dependency review in CI; no branch protection evidence. | `.github/workflows/*` | Code review |
| F-17 | Low | Static hosting on GitHub Pages cannot set CSP / security headers; tokens live in `localStorage` (Supabase default), so any XSS = account takeover. | `supabase.js`, deploy workflow | Code review |
| F-18 | Low | `unread_count` and `last_message` (plaintext preview) are stored on the shared conversation row, visible to all members and to the server. | migration | Code review |
| F-19 | Info | Realtime `postgres_changes` correctly respects RLS when the JWT is set (`supabase.js`); good. | code | Code review |

Controls that **held** in the harness (good news): non-members cannot read 1:1 messages (N01);
inserting a message with someone else's `sender_email` is rejected (N02); password hashes are
not readable (N03); anonymous users cannot read profiles (N04).

## 3. Immediate actions for the existing deployment (independent of the rebuild)

If the current app is used by real people:

1. **Rotate the metered.ca TURN credential** (F-07) and remove it from the client; issue short-lived TURN credentials from a server.
2. Ship a corrective migration for F-02/F-03/F-04/F-08/F-09/F-10: column-level UPDATE grants, sender-only edits, admin-only membership changes, per-user "leave" instead of global delete, story visibility limited to contacts.
3. Make the `uploads` bucket private and serve media through short-lived signed URLs (F-05).
4. Stop exposing email addresses in `profiles` to other users (F-06).
5. `npm audit fix` for non-breaking advisories; remove unused dependencies (F-14/F-15).
6. Tell users plainly that messages are **not** end-to-end encrypted.

Implemented in [PHASE_0_5_HOTFIXES.md](PHASE_0_5_HOTFIXES.md). Items 1 and 6 need the owner's action.

## 4. What can be reused in the rebuild

* UI/UX flows and component structure (chat list, chat window, stories, calls tab) as design reference.
* Tailwind/Radix component kit for a future web client.
* Nothing in the data model or authorization layer should be carried forward unchanged.
