# velochat-client-net

Typed HTTP client for the Velochat v2 API. Roadmap step 1 of
`docs/IMPLEMENTATION_ROADMAP.md`; `client-core` (step 2) builds on it and the
Flutter app reaches it only through `client-core`.

- rustls only, `https` required except loopback (tests).
- Access token refreshed once on 401 with an Ed25519 proof of possession
  (`server::pop`); refresh is never retried, because a replayed refresh token
  is treated as theft and revokes the session.
- Retries with jittered backoff only for repeatable requests: GETs other than
  bundle claims, acks, logout, and sends that carry an idempotency key.
- 409 `device_mismatch` is surfaced as `Error::DeviceMismatch { missing, extra }`.
- Tokens are zeroized and redacted from `Debug`.

Tests:

```sh
cargo test -p velochat-client-net                       # stub-server transport tests
VELOCHAT_TEST_DATABASE_URL=postgresql://postgres@localhost:5432/postgres \
  cargo test -p velochat-client-net -- --ignored        # against the real server + PostgreSQL
```
