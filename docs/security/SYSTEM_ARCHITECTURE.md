# Master System Architecture

Status: **Phase 0 design — nothing in this document is implemented yet.**
Applies to the rebuilt platform (working name *Velochat v2*). The current Velochat is
treated as a legacy prototype ([ADR-001](adr/ADR-001-rebuild-instead-of-patch.md)).

## 1. Design goals (in priority order)

1. Confidentiality and integrity of private content even if the server, database, backups or cloud provider are compromised (assume breach).
2. Minimise metadata the server can see or retain.
3. Availability for 1,000 registered users on a ~US$100–150/month budget, with a clear path to 10k → 1M+.
4. Simplicity: a modular monolith, a single PostgreSQL, no Kubernetes or microservices at stage 1.

## 2. Context diagram

```mermaid
flowchart LR
  subgraph Devices["User devices (trust: the user)"]
    M[Mobile app<br/>Flutter UI + Rust core<br/>libsignal / OpenMLS]
    D[Desktop app<br/>same Rust core]
    W[Web client<br/>LATER, reduced-trust label]
  end
  subgraph Edge["Edge (untrusted for content)"]
    LB[Caddy reverse proxy<br/>TLS 1.3, rate limits]
  end
  subgraph Core["Core server (sees ciphertext + minimal metadata)"]
    API[Modular monolith<br/>Rust / axum]
  end
  subgraph Data["Private network only"]
    PG[(PostgreSQL 16)]
    OBJ[(Object storage<br/>encrypted blobs only)]
  end
  subgraph Media["Media plane"]
    SFU[LiveKit SFU<br/>E2EE frames, no keys]
    TURN[coturn]
  end
  subgraph Ext["Third parties (minimised)"]
    PUSH[APNs / FCM<br/>content-free wake-ups]
    MAIL[Transactional email<br/>optional, recovery notices]
    BK[(Off-site backup<br/>separate account)]
  end
  M & D & W -->|HTTPS + WebSocket| LB --> API
  API --> PG
  M & D -->|signed URL, ciphertext| OBJ
  M & D -->|SRTP + SFrame-style E2EE| SFU
  M & D --> TURN
  API --> PUSH
  API --> MAIL
  PG -. encrypted backups .-> BK
```

## 3. Components of the modular monolith

One binary, separate Rust crates with enforced boundaries (each module owns its tables and is
called only through its interface):

| Module | Responsibility | Sees plaintext content? |
|---|---|---|
| `identity` | Accounts, usernames, passkey (WebAuthn) credentials, registration lock, recovery | No |
| `devices` | Device registration, device-linking approvals, device list, revocation | No |
| `keys` | Public prekey bundles (libsignal), MLS KeyPackages, key-transparency log | No — public keys only |
| `delivery` | Store-and-forward queue of opaque encrypted envelopes, ACK/deletion, TTL, dedup | No |
| `groups` | Group/MLS delivery service: ordering of commits, membership *intent* authorisation for admin roles | No (MLS content is encrypted; server sees group IDs and sizes) |
| `media` | Issues short-lived upload/download URLs for encrypted blobs, quotas | No |
| `calls` | Signalling relay, room tokens for LiveKit, short-lived TURN credentials | No (media is E2EE) |
| `channels` | **Public** channels/communities (not E2EE, clearly labelled), moderation | Yes — public content only |
| `abuse` | Rate limits, user-initiated reports (reporter submits the content they choose) | Only what a reporter submits |
| `admin` | Operator tooling: account suspension, audit-log view. **No message-reading capability exists.** | No |
| `audit` | Append-only, hash-chained security audit log | No |

## 4. Trust boundaries

| # | Boundary | Crossing data | Control |
|---|---|---|---|
| TB1 | Device ↔ Internet | Encrypted envelopes, auth tokens | TLS 1.3, certificate pinning on mobile, E2EE inside |
| TB2 | Edge ↔ App | HTTP/WebSocket requests | mTLS or loopback-only, request size/time limits |
| TB3 | App ↔ PostgreSQL | SQL | Private network, TLS, least-privilege DB roles, parameterised queries |
| TB4 | Device ↔ Object storage | Ciphertext blobs | Short-lived signed URLs, random IDs, private bucket |
| TB5 | App ↔ Third parties | Push tokens, emails | Content-free payloads, per-vendor risk register |
| TB6 | Operator ↔ Production | SSH, deploys, secrets | Hardware keys, JIT access, 2-person rule, audit log |
| TB7 | CI/CD ↔ Production | Signed artifacts | Signed builds, provenance, protected branches |
| TB8 | Device ↔ Device (crypto) | Identity keys | Safety numbers, key transparency, key-change warnings |

## 5. Key flows (summary — details in [DATA_FLOW_AND_DATABASE.md](DATA_FLOW_AND_DATABASE.md))

* **Send 1:1 message:** client encrypts with libsignal session (PQXDH + Double Ratchet/SPQR) → wraps in sealed-sender envelope → `POST /v1/messages` with a per-recipient-device envelope → server queues opaque bytes → recipient device fetches over WebSocket → ACK → server deletes.
* **Group message:** client encrypts with MLS application message → server fans out to member devices in MLS epoch order → ACK/delete.
* **Media:** client generates random AES-256-GCM key, encrypts file locally, uploads ciphertext via signed URL, sends `{blob_id, key, digest}` inside the E2EE message.
* **Calls:** signalling inside E2EE messages; media via LiveKit SFU with frame-level E2EE keys derived from the conversation (never sent to the SFU); optional TURN-relay-only mode to hide IPs from peers.

## 6. Scaling path (from [SCALABILITY_PLAN](INFRASTRUCTURE_1000_USERS.md#5-scaling-path))

| Stage | Users | Shape |
|---|---|---|
| 1 | 1k | 1 app VM + 1 DB VM + 1 media VM, object storage, off-site backup |
| 2 | 10k–100k | 2+ app instances behind LB, PG primary + replica, Redis for presence/fan-out, separate LiveKit nodes |
| 3 | 1M+ | Delivery service split out, partitioned message queue tables by recipient, regional edges, automated failover |

Moves between stages are triggered by measured load (see the plan), not by anticipation.

## 7. Explicit non-goals for v2.0

* No server-side search, AI, translation or link previews over private content.
* No message "backup to server" that the company can read.
* No claim of anonymity; IP and timing metadata are reduced, not eliminated.
* No web client claiming mobile-equivalent security in the first release.
