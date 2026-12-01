# OpenMLS: moving from release candidates to stable

Status, 2026-12-01: OpenMLS **0.10.0-rc.1** (traits, crypto provider,
memory storage and basic credential **0.7.0-rc.1**) is pinned exactly in
`v2/spikes/e2ee` and `v2/crates/client-store`. We moved to the release
candidate on 2026-11-30 because 0.9.x pulled `crypto-bigint` 0.5 and
`curve25519-dalek` 4.x with open advisories (RUSTSEC-2026-0387,
RUSTSEC-2026-0620). No stable 0.10.0 is on crates.io yet. For reference,
0.9.0 went from rc.1 to stable in about three weeks (3 to 25 August 2026).

Production must not ship on a release candidate. The weekly
`Upstream watch` workflow (`v2/scripts/openmls_stable_watch.py`) fails as
soon as the stable versions are published.

## Steps when the watch turns red

1. In both manifests, change every `=0.10.0-rc.N` / `=0.7.0-rc.N` pin to
   the exact stable version (`=0.10.0`, `=0.7.0`), then
   `cargo update -p openmls` in each workspace.
2. Read the OpenMLS changelog between the RC and the stable release.
   Anything touching the storage format (`openmls_memory_storage`
   serialization), the wire format or the ciphersuite list needs a look
   before going on: client-store persists OpenMLS's key-value rows as they
   are.
3. Re-run, and record the results in SECURITY_TEST_RESULTS.md:
   * `v2/spikes/e2ee`: `cargo test --locked -- --include-ignored`
     (MLS g01–g11, server m01–m03) with the database running;
   * `v2/crates/client-store`: `cargo test --locked` (st07, st08 load and
     save MLS state; a store written by the RC must still load);
   * `cargo deny --locked check` in both, with no advisory ignores added.
4. If the stable release changes the storage format, add a client-store
   migration with a test that opens a store written by the RC.
5. Delete the watch workflow and script once no pin is a release candidate.

## If no stable release comes before launch

Stay on the RC only with an explicit owner sign-off in RISK_REGISTER.md,
and check the RC's changes against upstream's issue tracker before each
release. Do not fall back to 0.9.x: its advisories are the reason we moved.
