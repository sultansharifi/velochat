# velochat-client-core

The one API the Velochat apps call (roadmap step 2). Owns the SQLCipher store
(`client-store`) and the API client (`client-net`).

What works now (tested end to end against the real server binary):

- Sign up on a new device with a passkey; sign in on another device with the
  same passkey (each device has its own identity key).
- Prekeys generated on the device and published (one-time keys refilled when
  low); Kyber keys uploaded in chunks under the body limit.
- 1:1 messages as sealed-sender libsignal messages: the server stores neither
  the plaintext nor the sender. Payloads are padded to 160-byte classes.
- Message-event model (`event.rs`): text, reply, edit, delete for everyone,
  reactions; delete for me. Edits/deletes are accepted only from the original
  sender's account, checked on the sending and the receiving side.
- Device-list repair: a 409 device mismatch drops sessions with removed devices
  and starts sessions with new ones, then resends.
- Envelopes are acknowledged only after being stored.
- Message requests and blocking (store); sending to a blocked contact is refused.
- Changed contact identity keys stop sending (`Error::IdentityChanged`) until
  the user accepts the new safety number.

Not yet: groups (MLS), attachments in messages, receipts/typing, sync of sent
messages to your own other devices, edits that arrive before their original
(currently ignored), sealed-sender *unidentified* send.

Tests:

```sh
cargo build -p velochat-server --bin velochat-server        # in v2/
VELOCHAT_TEST_DATABASE_URL=postgresql://postgres@localhost:5432/postgres \
VELOCHAT_SERVER_BIN=$PWD/../../target/debug/velochat-server \
  cargo test -- --ignored
```

The server runs as a child process: linking it into this workspace would put
sqlx next to SQLCipher and their `sqlite3` native links conflict.
