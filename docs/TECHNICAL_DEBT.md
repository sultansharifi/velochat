# Technical debt

Audit 2026-12-01. V1 has no real users and gets no further development (owner
decisions 2026-12-01). V1 debt is not paid down; it is deleted with V1 when V2
replaces it. Items marked fixed were handled in PR #63 before that clarification.

## V1 (legacy, frozen)

| Item | Where | Severity | Action |
|---|---|---|---|
| Message history loads the **oldest** 100 rows (`order created_date asc limit 100`); after 100 messages new ones never appear | `ChatWindow.jsx` load + 3 s poll | Critical bug | Fix in V1 |
| Group voice/video buttons ring only one other member | `ChatWindow.jsx` `contactEmail` | Critical bug (wrong person rung) | Hide in groups |
| "Delete Account" says data is permanently removed but only sets `profiles.deleted` | `SettingsTab.jsx` | Misleading privacy claim | Reword to "Deactivate" |
| Fake UI: "online", green dots, Devices "1", dead settings rows, dead search/emoji buttons, power-saving toggle with no effect, "English" with no selector | several | Misleading | Remove |
| "Telegram" brand strings and `telegram-green` token | 3 files + Tailwind | Misleading brand | Rename |
| `conversations.unread_count` shared by all members, never incremented | schema | Fake data | Hidden; real counts come from PR #60 read state |
| Optimistic temp messages matched by content, so two identical texts can collapse or duplicate | `ChatWindow.jsx mergeMessages` | Bug | Fix only if cheap during pagination fix |
| Plaintext server storage of all messages | architecture | By design of V1 | Retired by V2 |
| 3 s polling of messages and calls | ChatWindow, ChatApp | Cost / battery | Retired by V2 |
| Second "app password" stored per session as a lock | `VerifyPassword.jsx` | Weak lock | Retired by V2 app lock |
| Many unused dependencies (`three`, `@stripe/*`, `recharts`, `react-leaflet`, `moment`, `html2canvas`, `canvas-confetti`) | `package.json` | Supply-chain surface | Remove in a V1 security PR (smaller attack surface) |
| Two merged migrations share the version `20261201200000` (group_members, message_status_reply_pin) | `supabase/migrations` | Supabase CLI would reject the second | Rename one in the V1 fixes PR (no SQL change) |
| Smoke test needs service-role key, so it cannot run in CI or here | `scripts/smoke-test.mjs` | Test gap | Documented NOT RUN |

## V2

| Item | Where | Severity | Action |
|---|---|---|---|
| No client networking layer or core facade | – | Blocks every user-facing feature | Roadmap steps 1–2 |
| No Flutter app or bridge | – | Blocks release | Roadmap step 3 |
| OpenMLS on `0.10.0-rc.1` | `docs/security/OPENMLS_UPGRADE.md` | Release blocker | Track upstream; `upstream-watch.yml` |
| Attachments limited to 25 MiB, single-shot | `crates/attachment` | Feature gap | Chunked design + review |
| Per-account upload quota missing | server attachments | Abuse risk | Before public release |
| Platform keystore bindings missing | client-store expects a 32-byte key | Release blocker | With Flutter plugins |
| Crash consistency of crypto state + SQLCipher not reviewed | client-store | Release blocker | Review item in release checklist |
| SFU packet capture on a real host not done | calls | Verification gap | Before calls release |
| Moderator grants only via operator SQL | channels | Ops debt | Admin tooling later |
