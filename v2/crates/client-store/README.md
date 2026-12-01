# velochat-client-store

Encrypted on-device store for Velochat clients (Phase 2). It keeps the
libsignal state of one device (identity key pair, contacts' identity keys,
Double Ratchet sessions, EC and Kyber prekeys) in a SQLCipher database, the
same approach Signal's apps use.

* Every page, including schema and indexes, is encrypted (AES-256) and
  authenticated (HMAC-SHA512). The file shows no SQLite header, no table
  names, no contact addresses and no key material (test st03).
* The 32-byte key is random, kept in the platform keystore (Android
  Keystore / iOS Keychain) by the app, and passed as a raw SQLCipher key.
  A wrong key is refused, never read as an empty store (st03).
* A flipped bit in any page is refused (st04).
* Sessions, consumed prekeys and trusted identity keys survive restarts;
  replaying a first message after a restart fails (st01, st02, st05).
* OpenMLS group state (epoch secrets, ratchet tree, KeyPackage private
  keys, the MLS signature key) is kept in OpenMLS's own `MemoryStorage`,
  loaded from the store with `load_mls` and written back with `save_mls`
  after each MLS operation. A save writes only changed rows, in one
  transaction, so a crash leaves the last saved state, never half an
  operation (st07). No stored OpenMLS byte run appears in the file (st08).
* Message history (`insert_message`, `messages`, `delete_message`,
  `delete_conversation`, `purge_expired`, `next_expiry`): newest first with
  keyset paging; a duplicate delivery never overwrites the first copy;
  bodies are opaque app bytes up to 64 KiB (h01, h02, h04). Disappearing
  messages are never returned after `expires_at` and are deleted on purge
  and on every open, so a killed app still loses them (h03). With
  `secure_delete`, deleted and expired text is gone even from free pages:
  the test decrypts every page with the key and searches it (h05).
* Safety numbers (`safety_number`, `compare_scanned`): libsignal's
  fingerprint, version 2, 5200 iterations, over both account ids and
  identity keys: 60 digits and a QR payload, checked against libsignal's
  test vector (sf01, sf02). A server that swaps a contact's key after first
  contact is refused (`UntrustedIdentity`), also after a restart, and a swap
  before first contact makes the two phones' numbers differ (sf03).
  Verification state (`mark_verified`, `verification`,
  `accept_new_identity`, `clear_verified`) persists; after a key change the
  contact shows "changed since verified" until verified again (sf04).
* Encrypted backups (`RecoveryKey`, `export_backup`, `restore_backup`):
  sealed with AES-256-GCM under a key derived by HKDF-SHA256 from a random
  256-bit recovery key, which the user writes down (52 Crockford base32
  characters; no PIN or password option). The sealed file is itself a
  SQLCipher database under another HKDF key, so no plaintext is written to
  disk at any point. A backup keeps the identity key pair, contacts' keys,
  verified marks and history; it leaves out ratchet sessions, prekeys, MLS
  state and disappearing messages (b01). A wrong key, any flipped bit or a
  truncated file is refused and leaves no store behind (b02, b03); the blob
  holds no plaintext, key or address and differs on every export (b04); a
  restore never overwrites an existing store (b05).
* Message requests and blocking (`conversation_state`, `accept`, `block`,
  `unblock`, `delete_request`, `message_requests`): a conversation the user
  has not accepted is a request (the app shares no profile key, read
  receipts or typing with it); blocking deletes the history and drops later
  messages before they are stored, also after restart and restore; a
  deleted request can come back as a new one (r01–r04). Schema v5 marks
  conversations that existed before as accepted.
* Keystore contract (`KeyVault`, `create_in_vault`, `open_in_vault`,
  `wipe`): each app implements `KeyVault` over its platform keystore
  (Android Keystore wrapping key, iOS Keychain item
  `AfterFirstUnlockThisDeviceOnly`, desktop credential store). A store is
  created only at an empty path, with a fresh key saved and read back from
  the vault before any database byte is written; the key never appears on
  disk, raw or hex (v01). A missing key is `KeyMissing`, never a new empty
  store over the old one (v02); create never replaces a store or its key
  (v03); a vault that keeps nothing stops creation before any file (v05).
  `wipe` deletes the key first, so a copy of the file taken earlier stays
  unreadable (v04). The native keystore plugins come with the apps.
* The store refuses to run on a SQLite build without SQLCipher, and checks
  it runs SQLite >= 3.54 (RUSTSEC-2026-0459) on OpenSSL (st06).

No cryptography is implemented here. It is a separate Cargo workspace
because SQLCipher needs OpenSSL (built from source), which the server's
policy bans; `deny.toml` allows `openssl-sys` only through `libsqlite3-sys`.

Not yet covered: keystore bindings for Android/iOS, uploading the backup
(the server side is `PUT/GET/DELETE /v1/backup`), and atomic multi-store
writes (a crash between libsignal's separate store calls can lose the
latest ratchet step, as in libsignal's own stores).

```
cargo test --locked
cargo deny --locked check
```
