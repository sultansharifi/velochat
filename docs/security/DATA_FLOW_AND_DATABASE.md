# Database and Data Flow Design

Status: Phase 0 design. Schema is illustrative; migrations are written in Phase 1 and reviewed against this document.

## 1. Data-flow diagrams

### 1.1 1:1 message (sealed sender)
```mermaid
sequenceDiagram
  participant A as Alice device
  participant S as Server (delivery)
  participant B as Bob device(s)
  A->>S: GET /v1/keys/{bob_account}/devices (rate-limited, auth)
  S-->>A: signed prekey bundles (incl. ML-KEM prekey) + KT proof
  A->>A: verify KT proof / identity key vs stored; PQXDH; encrypt per Bob device
  A->>S: PUT /v1/messages (sealed-sender envelopes, delivery token, idempotency key)
  S->>S: store opaque envelope per device (TTL 30d), no sender stored
  S-->>B: WebSocket push "new envelope" (or content-free APNs/FCM wake)
  B->>S: fetch envelopes
  B->>B: unseal, verify sender cert + session, decrypt
  B->>S: ACK(envelope_id)
  S->>S: hard-delete envelope row
```

### 1.2 Group message (MLS)
```mermaid
sequenceDiagram
  participant M as Member device
  participant DS as Server (MLS delivery service)
  participant G as Other member devices
  M->>DS: POST /v1/groups/{gid}/messages (MLS PrivateMessage, epoch n)
  DS->>DS: check sender device is in group roster for epoch n (metadata only)
  DS-->>G: fan-out envelope per device
  G->>G: MLS decrypt, verify sender leaf signature
  Note over M,DS: Commits (add/remove) are ordered by DS;<br/>clients reject commits not authorised by group policy
```

### 1.3 Encrypted attachment
```mermaid
sequenceDiagram
  participant A as Sender
  participant S as Server (media)
  participant O as Object storage
  participant B as Recipient
  A->>A: random key K, AES-256-GCM encrypt, digest D
  A->>S: POST /v1/attachments (size) → quota check
  S-->>A: blob_id (random 128-bit) + signed PUT URL (5 min)
  A->>O: PUT ciphertext
  A->>B: (inside E2EE message) {blob_id, K, D, mime, size}
  B->>S: GET signed URL for blob_id (auth, recipient check)
  B->>O: GET ciphertext → verify D → decrypt → sandboxed decode
```

## 2. Trust-zoned schemas
Separate PostgreSQL schemas with separate roles; the app role gets only what each module needs.

| Schema | Contents | Readable by |
|---|---|---|
| `identity` | accounts, usernames, passkey public credentials, registration-lock state | `identity_svc` |
| `devices` | device ids, device public identity keys, push tokens (encrypted at column level with a server key, rotated) | `devices_svc` |
| `keys` | signed prekeys, one-time prekeys, ML-KEM prekeys, MLS KeyPackages, KT log | `keys_svc` |
| `delivery` | envelopes (`bytea` ciphertext), recipient device, expiry | `delivery_svc` (admin role has **no** SELECT on `payload`) |
| `groups` | group id, epoch, roster of device leaf indexes, encrypted group-context blob | `groups_svc` |
| `media` | blob id, size, owner device, expiry, quota counters | `media_svc` |
| `channels` | public channel posts (not E2EE), moderation state | `channels_svc` |
| `audit` | append-only hash-chained events (INSERT only; no UPDATE/DELETE grant) | `auditor` (read) |

## 3. Core tables (illustrative)

```sql
create table identity.accounts (
  id            uuid primary key,              -- random, never shown to other users
  username      citext unique,                 -- user-chosen handle, optional
  created_day   date not null,                 -- day granularity only
  reglock_hash  bytea,                         -- Argon2id of registration-lock PIN (+ server-side attempt counter)
  reglock_fails int not null default 0,
  deleted_at    timestamptz
);

create table devices.devices (
  id              uuid primary key,
  account_id      uuid not null references identity.accounts(id) on delete cascade,
  identity_key    bytea not null,              -- public
  registration_id int not null,
  push_token_enc  bytea,                       -- encrypted, rotatable
  linked_at       timestamptz not null,
  revoked_at      timestamptz
);

create table delivery.envelopes (
  id             uuid primary key,
  recipient_dev  uuid not null references devices.devices(id) on delete cascade,
  payload        bytea not null,               -- opaque ciphertext, padded
  idempotency    bytea not null,               -- sender-chosen, dedup within TTL
  expires_at     timestamptz not null default now() + interval '30 days',
  unique (recipient_dev, idempotency)
);
-- No sender column. No plaintext preview column. Rows deleted on ACK or expiry.
```

## 4. Database security controls
* PostgreSQL bound to the private network interface only; `pg_hba.conf` allows only app host IPs with `scram-sha-256` + TLS (`hostssl`).
* Roles: `migrator` (DDL, used only in deploy job), per-module service roles (DML on own schema), `auditor` (read audit), `backup` (replication). Application never connects as superuser.
* `pgaudit` for DDL and role changes; logs exclude bind parameters.
* Encryption at rest: provider disk encryption **plus** LUKS on the data volume (key in secrets store, unlocked at boot via operator or Tang/Clevis — decide in Phase 1).
* All queries through `sqlx` with bound parameters; CI rejects string-built SQL (lint rule).
* Synthetic data only in dev/test; no production dumps outside production.
* Backups: `pgBackRest` (or WAL-G) encrypted with a backup-only key → off-site bucket in a separate provider account with object lock.

## 5. Data minimisation summary
Not collected: contact lists (unless opt-in discovery), message content, message previews, sender of 1:1 messages, location, device fingerprint beyond OS type/version needed for push, IP addresses in long-term storage.
