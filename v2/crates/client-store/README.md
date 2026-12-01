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
* The store refuses to run on a SQLite build without SQLCipher, and checks
  it runs SQLite >= 3.54 (RUSTSEC-2026-0459) on OpenSSL (st06).

No cryptography is implemented here. It is a separate Cargo workspace
because SQLCipher needs OpenSSL (built from source), which the server's
policy bans; `deny.toml` allows `openssl-sys` only through `libsqlite3-sys`.

Not yet covered: keystore bindings for Android/iOS, attachments,
encrypted backup with the recovery key, and atomic multi-store
writes (a crash between libsignal's separate store calls can lose the
latest ratchet step, as in libsignal's own stores).

```
cargo test --locked
cargo deny --locked check
```
