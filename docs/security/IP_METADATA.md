# IP address metadata

Who can learn a user's IP address, and what Velochat does about each one.
Covers threat model rows T13 (IP disclosure via calls) and L1 (linking by IP).

| Observer | What it could learn | Mitigation | Status |
|---|---|---|---|
| Other call participant | Your IP from WebRTC ICE candidates in a direct call | Calls are **relay-only** (`iceTransportPolicy: "relay"`) whenever a TURN relay is configured; STUN URLs are dropped so no STUN operator sees your IP either. Without TURN the call still connects directly and the console warns. `src/lib/icePolicy.js`, tests `scripts/ice-policy.test.mjs` | Done (v1 web app) |
| Velochat edge (Caddy) | Client IP on every request | The access log deletes `remote_ip`, `remote_port`, `client_ip`, all headers and the query string. CI starts the real Caddyfile, sends requests and fails if an IP or token reaches the log (`edge` job in `.github/workflows/v2.yml`) | Done |
| Velochat API server | Client IP (forwarded by Caddy) | Used only in memory for rate limiting (IPv6 bucketed per /64), never logged and never stored. The database schema has no IP column. Test `crates/server/tests/no_ip_logs.rs` logs at TRACE level, including error and rate-limit paths, and fails if the peer IP, the forwarded IP or a token appears | Done |
| Velochat database | Nothing about IPs | No IP column anywhere; sealed sender means the server does not learn who sent a 1:1 message, so an IP cannot be tied to a sender through the database | Done |
| TURN relay operator | Both participants' IPs during a call (not the content, which is DTLS-SRTP encrypted end to end) | v2 runs its own coturn on `media-1` with logging off, so no third party is involved. The v1 app currently uses Cloudflare TURN | v2 plan |
| Network observer / hosting provider | That you talk to Velochat, and when | Not hidden by design. Users who need this can run the app over a VPN or Tor. Built-in proxy support (a Signal-style TLS proxy) would cost extra infrastructure and is not planned for the 1,000-user stage | Open (documented) |
| Push services (FCM/APNs) | Device token and delivery times | Push payload carries no content or sender; tokens rotate (L1) | Planned with mobile push |

## What is not claimed
* The server necessarily sees the IP address of each TCP connection. Velochat
  promises it is not written down, not that it is never seen.
* Hosting-provider and Caddy error logs (not access logs) may contain an IP
  during a TLS failure. Keep Caddy's default logger at `ERROR` and rotate it
  daily on the server; this is an operational setting, not tested in CI.
