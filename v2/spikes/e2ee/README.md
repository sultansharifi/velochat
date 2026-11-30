# E2EE library spike (Phase 1 → Phase 2 gate)

Goal: prove, with running tests, that the libraries chosen in ADR-003 give
Velochat the end-to-end properties it needs before any app code depends on them.

* **1:1 chats:** [libsignal](https://github.com/signalapp/libsignal) `v0.108.7`
  (`libsignal-protocol`): PQXDH (X25519 + Kyber1024) and Double Ratchet. AGPL-3.0.
* **Groups:** [OpenMLS](https://github.com/openmls/openmls) `0.9.2` (RFC 9420),
  suite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`, ciphertext-only wire format. MIT.

Every message in the tests is serialized to bytes and handed over as the server
would relay it. No test talks to a real server or database.

## Run

```sh
sudo apt-get install protobuf-compiler   # libsignal's build needs protoc
cd v2/spikes/e2ee
cargo test --locked
cargo deny --locked check
```

## Results (all passing)

| Test | Property |
|---|---|
| t01 | First message uses a PQXDH bundle with a Kyber prekey; relay bytes never contain the plaintext |
| t02 | 50 round trips through the Double Ratchet |
| t03 | Out-of-order delivery decrypts |
| t04 | Replayed message rejected (`DuplicatedMessage`) |
| t05 | One flipped bit in body or MAC rejected |
| t06 | A third device cannot decrypt |
| t07 | A bundle with a different identity key for a known contact is refused (`UntrustedIdentity`), so a server cannot silently swap keys |
| t08 | A prekey not signed by the contact's identity key is refused (`SignatureValidationFailed`) |
| t09 | Safety numbers match for the real pair and differ for an impostor |
| t10 | One-time prekeys are single use: a second session built from the same bundle fails |
| g01 | Group message reaches all members; relay bytes contain neither plaintext nor sender name |
| g02 | A removed member cannot read new messages |
| g03 | Same, even if the removed client ignores its removal and keeps old keys |
| g04 | A new member cannot read messages sent before joining |
| g05 | Tampered group message rejected |
| g06 | An outsider can neither inject into nor read the group |
| g07 | Replayed group message rejected |
| g08 | Self-update rotates the epoch keys (post-compromise security) and the group keeps working |

## Findings that affect production

1. **libsignal is not on crates.io.** It is pinned as a git dependency by tag,
   and the build needs `protoc`. cargo-deny allows only the two Signal git sources.
   The licence (AGPL-3.0) matches Velochat's.
2. **OpenMLS crypto provider advisory.** `openmls_rust_crypto` 0.6 and hpke-rs
   pull in `crypto-bigint` 0.5.5 through p256/p384. That version has an open
   advisory, RUSTSEC-2026-0387 (constant-time issues), fixed only in 0.7.6.
   Velochat's suite uses no P-256/P-384 code, so the spike ignores the advisory
   with that reason. Production must not ship with it. Options:
   * an OpenMLS release on `elliptic-curve` 0.14 (0.10 is in RC), or
   * a provider without NIST curves.
   The same provider also pins `curve25519-dalek` 4.1.3 (RUSTSEC-2026-0620,
   AVX-512 backend only, which on 4.x needs nightly); also ignored in the
   spike only. The server and libsignal use the fixed 5.1.0.
   `openmls_libcrux_crypto` 0.4 currently fails to build next to libsignal
   because of a `libcrux-ml-kem` feature/`rand` version clash.
3. **libsignal needs a small device number.** `ProtocolAddress` takes a
   device id in 1..=127, while the server names devices by UUID. Migration
   0007 assigns a per-account number and bundles return it (s05).
4. **Sealed sender is required, not optional.** An unsealed first message
   carries the sender's identity key in clear (s05 shows it). With sealed
   sender the stored envelope holds neither the sender's account nor key;
   the recipient learns both only after decrypting and checking the server
   certificate against the trust root (s05).
5. **`openmls_basic_credential` is not needed.** It also pulls in p256/p384.
   The spike uses a 20-line Ed25519 signer on `ed25519-dalek` instead.
6. **Group writes are authorised by an MLS exporter secret.** Each epoch's
   token is `export_secret("velochat-ds-token", "", 32)`; the server stores
   only its SHA-256 and the previous epoch's hash. A committer takes the next
   token from `pending_commit().export_secret(...)` before merging. A commit
   that loses a race gets `stale_epoch`; the client must
   `clear_pending_commit`, apply the winning commit and build a new one (m03).

## Not covered yet (Phase 2 work)

* Deriving the access key from a libsignal/zkgroup profile key and sharing
  profile keys between contacts (s06 uses a random 16-byte key).
* Network-level metadata: the server still sees the sender's IP address.
* Persistent encrypted client-side stores.
* Prekey replenishment on the server.
* The Flutter/FFI boundary.
* Performance on phones.
