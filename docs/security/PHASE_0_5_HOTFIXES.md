# Phase 0.5 — Legacy hotfixes for the current Velochat

Date: 2026-11-28. Scope: close the authorisation and exposure findings in
[00_CURRENT_STATE_AUDIT.md](00_CURRENT_STATE_AUDIT.md) for the app as it runs today.
**This does not add end-to-end encryption.** Messages are still readable by the database
operator (Supabase and the project owner) until the v2 rebuild.

## What changed

| Finding | Fix | Where |
|---|---|---|
| F-02 message tampering/forgery | Messages can no longer be updated by anyone; only the sender can delete | migration `20261128200000_phase05_security_hardening.sql` |
| F-03 membership/admin takeover | Members can only update `last_message*` as themselves; membership, admin, name and photo are immutable from the client | migration |
| F-04 delete group for everyone | Client-side delete of conversations removed | migration |
| F-05 public media | Bucket made private; reads allowed only to the owner and people who share a conversation with them; client uses 10-minute signed URLs; uploads get random names (no original file name) | migration, `src/lib/media.jsx`, `src/api/client.js` |
| F-06 email enumeration | Profiles readable only for yourself and your chat partners; starting a chat uses `find_profile_by_email` (exact match, 30 lookups/hour/user) | migration, `NewChatDialog.jsx` |
| F-07 committed TURN credentials | Removed from source; ICE servers come from the `VITE_ICE_SERVERS` build secret, STUN-only by default | `src/lib/iceServers.js`, deploy workflow |
| F-08 stories visible to everyone | Stories visible only to the author's chat partners | migration |
| F-10 forged call history | Only the database trigger writes `calls`; call-signal rows have immutable identity columns and role checks (only the callee answers/accepts/rejects) | migration |
| F-11 tracking-pixel IP leak | New media must be an object path in the sender's own folder; the client refuses to load media from any other host | migration, `src/lib/media.jsx` |
| F-12 app-password brute force | Minimum 6 characters, bcrypt cost 12, lockout after 5 failures (15 min, doubling) | migration, `SetupProfile.jsx`, `VerifyPassword.jsx` |
| F-14 dependency advisories | `react-router-dom` 6.30.6, `postcss` 8.5.34, `npm audit fix`; unused `zod` and `@hookform/resolvers` removed | `package.json`, lockfile |

## Steps the owner must do (cannot be done from a pull request)

1. **Rotate the metered.ca TURN credential now.** The old one is in public git history and stays valid until rotated.
2. Optionally add the new TURN config as the GitHub secret `VITE_ICE_SERVERS` (JSON array). It is still delivered to browsers, so prefer short-lived credentials.
3. Apply the migration to the Supabase project (SQL editor or `supabase db push`) **before** deploying the new frontend. The old frontend breaks on media display once the bucket is private.
4. Merge to `main`, which redeploys GitHub Pages.
5. Tell users plainly that chats are **not** end-to-end encrypted yet.

## Tests actually run

* `npm run lint`, `npm run typecheck`, `npm run build` all pass.
* `npm audit --omit=dev` reports 2 moderate advisories, both in `react-router` 6.x (see residuals). Before the fix it reported 8 (4 high).
* The RLS harness (`security/rls-audit/run.sh`) was run on PostgreSQL 16 with a Supabase stub.
  * Baseline (`BASELINE_ONLY=1`): **12 of 12 attack cases succeed.** Output: `RESULTS-2026-11-28-baseline.txt`.
  * Hardened: **11 of 12 attack cases are blocked** (C01–C06, C08–C12). C07 still succeeds (see residuals). All 4 controls hold. All 9 expected-behaviour cases (P01–P09: sending, media, previews, new chats and groups, lookup, stories, full call flow, media access, app password) pass. Output: `RESULTS-2026-11-28-hardened.txt`.
* **Not run:**
  * The app was not tested against a real Supabase instance. The local Supabase Docker images could not be pulled in this environment.
  * `npm run test:smoke` was not run.
  * No browser test was run.
  * Storage behaviour (private bucket, signed URLs, the `owner_id` policy) and Realtime need a manual check on a staging project before production.

## Residual risks (still open)

| Risk | Severity | Note |
|---|---|---|
| No E2EE: operator, Supabase and backups can read all messages | Critical | Fixed only by the v2 rebuild |
| C07: anyone can still create a group containing any email addresses (no invitation or consent step) | Medium | Needs an invitation/accept feature, which is a product change |
| Chat partners can still see your stories' `viewed_by` list and your uploads | Low | Narrowed from "all users" to "chat partners" |
| The `react-router` 6.x advisories have no fix in 6.x | Low | The app navigates only to fixed internal routes; no SSR. Upgrade to v7 later |
| Auth tokens are in `localStorage`, and GitHub Pages cannot set a CSP | Medium | Move hosting to a host that sets security headers |
| TURN credentials in the build environment are still visible to browsers | Medium | Needs server-issued short-lived credentials |
| The app-password lock is a UI gate, not data protection | Low | Documented; v2 replaces it |
| Conversation previews (`last_message`) are stored in plaintext | Medium | v2 |
