# V1 end-to-end encryption (interim, until V2)

Status: added 2026-12-02 as an explicit, scoped exception to the V1 feature
freeze. V2 (libsignal + MLS, `v2/`) remains the long-term design; this is a
stop-gap so the live V1 app stops storing readable messages.

## What is encrypted

| Data | Before | Now |
| --- | --- | --- |
| New 1:1 and group text messages | readable by the server | ciphertext only |
| New photos, videos, voice messages | readable files in the bucket | encrypted before upload (`.bin`, `application/octet-stream`) |
| Captions, reply text, "group created" notice | readable | inside the encrypted message |
| Chat list preview | message text | fixed label `Encrypted message` |
| Messages sent before this change | readable | **still readable** (marked with an open-lock icon in the app) |
| Server notices ("X added Y", "X left") | readable | readable (written by database functions) |
| Call offer/answer (SDP, including the DTLS fingerprint) | readable, so the server could swap it and sit in the middle of a call | encrypted to the other person's devices and bound to the call id; a forged or replayed offer/answer stops the call |
| Who talks to whom, when, message sizes, group names/photos, profiles, stories, call ICE candidates (TURN relay addresses) | readable | readable (metadata, not covered) |

Call audio and video are encrypted between the two phones by WebRTC
(DTLS-SRTP). The offer/answer that carries each phone's DTLS fingerprint is
sealed with the message envelope (`src/lib/e2ee/callEnvelope.js`, tests
`scripts/call-signaling.test.mjs`), so neither Supabase nor Cloudflare TURN
can swap it without the call failing. Both phones also show a **call code**
(3 groups of 4 digits) derived from both DTLS fingerprints: it matches on
both sides only when nobody is in the middle, even if the key directory
were compromised. Read it aloud to check. ICE candidates stay readable: they
only hold TURN relay addresses, and a fake candidate cannot pass DTLS.

## Design

All primitives come from libsodium (`libsodium-wrappers`, exact version pinned);
nothing is home-made. Code: `src/lib/e2ee/envelope.js` (pure crypto) and
`src/lib/e2ee/index.js` (keys, directory, sending, receiving).

* **Device keys.** Each app install creates an X25519 key pair on first start
  (`crypto_box_keypair`). The private key is stored only in that browser's /
  WebView's IndexedDB. The public key is registered through
  `register_e2ee_device()`; the table `e2ee_devices` is readable only by the
  owner and by people who share a chat with them, and nobody can write it
  directly. Sign-out revokes the device and deletes the private key.
* **Messages.** For each message a fresh 32-byte key K encrypts the JSON body
  with XChaCha20-Poly1305. The associated data binds the message id (chosen by
  the client), chat id, sender email and sender device id, so the server
  cannot move a message to another chat, sender or id. K plus a BLAKE2b hash
  of the exact body ciphertext is sealed with `crypto_box` from the sender's
  device to every active device of every member, including the sender's other
  devices. The hash stops a member who knows K from swapping the body that
  other members see. The receiver checks that the sender device belongs to
  the message's sender.
* **Attachments.** Each file is encrypted with its own random key
  (XChaCha20-Poly1305); the key, nonce, type and storage path travel inside
  the encrypted message. The receiver refuses a row whose `file_url` does not
  match the path inside the message.
* **Server rules** (`supabase/migrations/20261202010000_v1_e2ee.sql`): inserts
  into `messages` must carry `e2ee` with empty `content` and type `text`;
  chat previews may only be the fixed label. An old cached app therefore
  fails to send instead of sending plaintext.
* **Verification.** The Encryption screen shows a 60-digit safety number for a
  1:1 chat (BLAKE2b over both users' active device keys). Each device remembers
  every contact's key set and shows a warning when it changes.

## Known limits (be honest about these)

1. **No forward secrecy.** Device keys are long-lived. Whoever steals a
   device's private key can read every message that was sent to that device.
   V2's Double Ratchet / MLS fixes this.
2. **Trust in the key directory.** A malicious server could add a fake device
   for someone. Members would see a "security code changed" warning in 1:1
   chats and a different safety number; group chats show no per-member
   warning. Comparing safety numbers is the defence.
3. **New devices cannot read old messages.** Messages are encrypted only for
   the devices that existed when they were sent. Clearing site data, logging
   out, or a new phone means older encrypted messages show as unreadable.
4. **Metadata is visible** (see table above).
5. **Web delivery.** The code that does the encryption is served by GitHub
   Pages; whoever controls the repository or the page can ship a version that
   leaks keys. The Android app loads the same site.
6. Members who have not opened the updated app have no key. In a 1:1 chat
   sending is blocked until they do; in a group they simply cannot read it,
   and the sender is told.

## Tests

* `npm run test:unit` — `scripts/e2ee.test.mjs`: round trips, wrong device,
  copied envelope, wrong sender key, body swap by a member, bit flips, file
  tampering, safety numbers.
* `npm run test:e2ee-browser` — real Chromium (Playwright): IndexedDB keys,
  libsodium WebAssembly, multi-device, encrypted photo, a tampering server,
  sign-out. Uses a fake in-memory server.
* `security/rls-audit` — the migration on PostgreSQL 16: plaintext insert
  refused (E01), readable preview refused (E02), directory not writable and
  other users' devices not revocable (E03), device limit (E04), legitimate
  flows (P01–P03, P10, P13). Results: `RESULTS-2026-12-02-v1-e2ee.txt`.

## One-day media (added 2026-12-02)

Photos, videos and voice messages sent in chats are uploaded as
`<user-id>/t-<uuid>.bin`. From 24 hours after upload the storage rule
(`20261202030000_media_expiry.sql`) lets only the uploader read the file, so
recipients cannot open it any more, and the chat shows "expired after 24
hours". The uploader's app deletes its own expired `t-` files from storage on
start and every hour (`src/lib/mediaExpiry.js`); Supabase does not allow
deleting storage files from SQL, so a file whose sender never opens the app
again stays in storage (unreadable to others) until they do. Text messages,
profile and group photos, and stories are not affected. To keep photos, remove
`'image'` from `EXPIRING_KINDS`.
