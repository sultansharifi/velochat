# E2EE library spike (Phase 1 → Phase 2 gate)

Goal: prove, with running tests, that the libraries chosen in ADR-003 give
Velochat the end-to-end properties it needs before any app code depends on them.

* **1:1 chats:** [libsignal](https://github.com/signalapp/libsignal) `v0.108.7`
  (`libsignal-protocol`): PQXDH (X25519 + Kyber1024) and Double Ratchet. AGPL-3.0.
* **Groups:** [OpenMLS](https://github.com/openmls/openmls) `0.10.0-rc.1` with `openmls_rust_crypto` `0.7.0-rc.1` (RFC 9420),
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
2. **OpenMLS on a release candidate (production gate).** OpenMLS 0.9.2 with
   `openmls_rust_crypto` 0.6 pulled in two crates with open advisories:
   `crypto-bigint` 0.5.5 (RUSTSEC-2026-0387, via p256/p384) and
   `curve25519-dalek` 4.1.3 (RUSTSEC-2026-0620, via ed25519-dalek 2 /
   x25519-dalek 2). The only fixed OpenMLS line is 0.10, still a release
   candidate. The spike now pins `openmls =0.10.0-rc.1`,
   `openmls_rust_crypto =0.7.0-rc.1` and `openmls_traits =0.7.0-rc.1`
   (exact pins, so nothing drifts), which brings `crypto-bigint` 0.7 and
   `curve25519-dalek` 5.1 and lets cargo-deny run with **no ignored
   advisories**. All 27 spike tests pass unchanged apart from two API
   changes (exported secrets are a typed, zeroized `ExportedSecret`; the
   Ed25519 signer is ed25519-dalek 3). Production must move to the stable
   0.10.0 / 0.7.0 releases when they ship, and re-run this suite.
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
7. **One profile key, three uses.** The zkgroup `ProfileKey` gives the
   profile key version (read capability, bound to the account id), the
   commitment, and the unidentified access key. Contacts receive the key in
   a sealed message; rotating it cuts a blocked contact off from both the
   profile and anonymous sending (s07). Profile fields are AES-256-GCM
   under the profile key, padded to Signal's bucket sizes.

## Not covered yet (Phase 2 work)

* zkgroup profile key credentials (server-issued, for proving profile key
  knowledge in groups); s07 stores the commitment they will need.
* Network-level metadata: the server still sees the sender's IP address.
* Persistent encrypted client-side stores.
* Prekey replenishment on the server.
* The Flutter/FFI boundary.
* Performance on phones.
