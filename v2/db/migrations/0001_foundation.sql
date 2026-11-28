-- Velochat v2 — migration 0001: trust-zoned foundation.
--
-- Design: docs/security/DATA_FLOW_AND_DATABASE.md §2–§4.
--   * One schema per trust zone; one NOLOGIN service role per module.
--   * Service roles get only the DML their module needs, on their own schema.
--   * The server stores ciphertext and public keys only. No plaintext
--     message, preview, sender of a sealed envelope, or contact list here.
--   * audit.events is append-only and hash-chained.
--
-- Run as the migration owner (role velochat_migrator or a superuser in dev).
-- Login roles for the application are created per environment and granted
-- membership in exactly one *_svc role; they are not created here.

begin;

-- ---------------------------------------------------------------------------
-- Roles (cluster-global, so created idempotently)
-- ---------------------------------------------------------------------------
do $$
declare
  r text;
begin
  foreach r in array array[
    'velochat_migrator', 'identity_svc', 'devices_svc', 'keys_svc',
    'delivery_svc', 'media_svc', 'auditor', 'ops_readonly'
  ] loop
    if not exists (select 1 from pg_roles where rolname = r) then
      begin
        execute format('create role %I nologin noinherit', r);
      exception when duplicate_object or unique_violation then
        -- Another session created it concurrently (roles are cluster-wide).
        null;
      end;
    end if;
  end loop;
end $$;

-- Nobody gets anything by default.
revoke all on schema public from public;
revoke create on schema public from public;

create schema if not exists identity;
create schema if not exists devices;
create schema if not exists keys;
create schema if not exists delivery;
create schema if not exists media;
create schema if not exists audit;

revoke all on schema identity, devices, keys, delivery, media, audit from public;

-- ---------------------------------------------------------------------------
-- identity
-- ---------------------------------------------------------------------------
create table identity.accounts (
  id             uuid primary key default gen_random_uuid(),
  -- Optional user-chosen handle, stored lower-case. Discovery is rate-limited
  -- in the API (Phase 3); there is no email or phone column by design.
  username       text unique
                 check (username is null or username ~ '^[a-z][a-z0-9_]{4,31}$'),
  created_day    date not null default current_date,   -- day granularity only
  reglock_hash   bytea,                                -- Argon2id output (computed in the app)
  reglock_fails  integer not null default 0 check (reglock_fails >= 0),
  reglock_until  timestamptz,
  deleted_at     timestamptz
);

-- WebAuthn / passkey public credentials (ADR-005). Public material only.
create table identity.passkeys (
  credential_id  bytea primary key check (octet_length(credential_id) between 16 and 1023),
  account_id     uuid not null references identity.accounts(id) on delete cascade,
  public_key     bytea not null check (octet_length(public_key) <= 1024),
  sign_count     bigint not null default 0 check (sign_count >= 0),
  created_at     timestamptz not null default now(),
  last_used_day  date
);
create index passkeys_account_idx on identity.passkeys (account_id);

-- ---------------------------------------------------------------------------
-- devices
-- ---------------------------------------------------------------------------
create table devices.devices (
  id               uuid primary key default gen_random_uuid(),
  account_id       uuid not null references identity.accounts(id) on delete cascade,
  identity_key     bytea not null check (octet_length(identity_key) between 32 and 64),  -- public
  registration_id  integer not null check (registration_id between 1 and 16380),
  push_token_enc   bytea,           -- encrypted by the app with a rotatable server key
  linked_at        timestamptz not null default now(),
  revoked_at       timestamptz
);
create index devices_account_idx on devices.devices (account_id) where revoked_at is null;

-- ---------------------------------------------------------------------------
-- keys: public prekeys and MLS KeyPackages. Signatures are verified by
-- clients (and by the app on upload); the DB just bounds sizes.
-- ---------------------------------------------------------------------------
create table keys.signed_prekeys (
  device_id   uuid not null references devices.devices(id) on delete cascade,
  key_id      integer not null check (key_id >= 0),
  public_key  bytea not null check (octet_length(public_key) between 32 and 64),
  signature   bytea not null check (octet_length(signature) = 64),
  created_at  timestamptz not null default now(),
  primary key (device_id, key_id)
);

create table keys.kem_prekeys (           -- ML-KEM (Kyber) prekeys for PQXDH
  device_id   uuid not null references devices.devices(id) on delete cascade,
  key_id      integer not null check (key_id >= 0),
  public_key  bytea not null check (octet_length(public_key) between 1000 and 2000),
  signature   bytea not null check (octet_length(signature) = 64),
  last_resort boolean not null default false,
  created_at  timestamptz not null default now(),
  primary key (device_id, key_id)
);

create table keys.one_time_prekeys (
  device_id   uuid not null references devices.devices(id) on delete cascade,
  key_id      integer not null check (key_id >= 0),
  public_key  bytea not null check (octet_length(public_key) between 32 and 64),
  primary key (device_id, key_id)
);

create table keys.mls_key_packages (
  id          uuid primary key default gen_random_uuid(),
  device_id   uuid not null references devices.devices(id) on delete cascade,
  key_package bytea not null check (octet_length(key_package) <= 16384),
  last_resort boolean not null default false,
  created_at  timestamptz not null default now()
);
create index mls_key_packages_device_idx on keys.mls_key_packages (device_id);

-- A one-time prekey is handed out at most once, even under concurrency.
create function keys.claim_one_time_prekey(target uuid)
returns table (key_id integer, public_key bytea)
language sql
volatile
set search_path = ''
as $$
  delete from keys.one_time_prekeys k
  where (k.device_id, k.key_id) = (
    select o.device_id, o.key_id from keys.one_time_prekeys o
    where o.device_id = target
    order by o.key_id
    limit 1
    for update skip locked
  )
  returning k.key_id, k.public_key;
$$;

-- ---------------------------------------------------------------------------
-- delivery: opaque envelopes. No sender column, no preview column.
-- ---------------------------------------------------------------------------
create table delivery.envelopes (
  id             uuid primary key default gen_random_uuid(),
  recipient_dev  uuid not null references devices.devices(id) on delete cascade,
  payload        bytea not null check (octet_length(payload) between 1 and 262144),
  idempotency    bytea not null check (octet_length(idempotency) between 16 and 32),
  created_at     timestamptz not null default now(),
  expires_at     timestamptz not null default now() + interval '30 days',
  check (expires_at > created_at and expires_at <= created_at + interval '30 days'),
  unique (recipient_dev, idempotency)
);
create index envelopes_recipient_idx on delivery.envelopes (recipient_dev, created_at);
create index envelopes_expiry_idx on delivery.envelopes (expires_at);

create function delivery.purge_expired()
returns bigint
language sql
volatile
set search_path = ''
as $$
  with d as (delete from delivery.envelopes where expires_at <= now() returning 1)
  select count(*) from d;
$$;

-- ---------------------------------------------------------------------------
-- media: metadata for encrypted blobs held in object storage.
-- ---------------------------------------------------------------------------
create table media.blobs (
  id            uuid primary key default gen_random_uuid(),
  owner_device  uuid not null references devices.devices(id) on delete cascade,
  size_bytes    bigint not null check (size_bytes between 1 and 104857600),  -- 100 MiB
  created_at    timestamptz not null default now(),
  expires_at    timestamptz not null default now() + interval '30 days',
  check (expires_at > created_at and expires_at <= created_at + interval '45 days')
);
create index blobs_owner_idx on media.blobs (owner_device);

-- ---------------------------------------------------------------------------
-- audit: append-only, hash-chained security events.
-- hash = sha256(prev_hash || canonical row text). Tampering with or deleting
-- any row breaks every later hash; audit.verify_chain() finds the first break.
-- ---------------------------------------------------------------------------
create table audit.events (
  id          bigint generated always as identity primary key,
  occurred_at timestamptz not null default now(),
  event_type  text not null check (event_type ~ '^[a-z][a-z0-9_.]{2,63}$'),
  account_id  uuid,     -- subject, if any; never message content
  device_id   uuid,
  prev_hash   bytea not null,
  hash        bytea not null
);

create function audit.row_digest(prev bytea, e audit.events)
returns bytea
language sql
stable
set search_path = ''
as $$
  select sha256(
    prev
    || convert_to(
         concat_ws('|', e.id::text, to_char(e.occurred_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'),
                   e.event_type, coalesce(e.account_id::text, ''), coalesce(e.device_id::text, '')),
         'UTF8')
  );
$$;

create function audit.chain_before_insert()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  last_hash bytea;
begin
  -- Serialise appends so two inserts never share a predecessor.
  perform pg_advisory_xact_lock(hashtext('audit.events.chain'));
  select e.hash into last_hash from audit.events e order by e.id desc limit 1;
  new.occurred_at := now();
  new.prev_hash := coalesce(last_hash, '\x'::bytea);
  new.hash := audit.row_digest(new.prev_hash, new);
  return new;
end;
$$;

create trigger events_chain
before insert on audit.events
for each row execute function audit.chain_before_insert();

create function audit.reject_mutation()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'audit.events is append-only';
end;
$$;

-- Applies to every role including the table owner (superusers can still
-- disable triggers; that is what the hash chain and off-host log shipping
-- are for).
create trigger events_no_update before update or delete on audit.events
for each row execute function audit.reject_mutation();
create trigger events_no_truncate before truncate on audit.events
for each statement execute function audit.reject_mutation();

-- Returns the id of the first row whose hash does not verify, or null.
create function audit.verify_chain()
returns bigint
language plpgsql
stable
set search_path = ''
as $$
declare
  prev bytea := '\x'::bytea;
  e audit.events;
begin
  for e in select * from audit.events order by id loop
    if e.prev_hash <> prev or e.hash <> audit.row_digest(prev, e) then
      return e.id;
    end if;
    prev := e.hash;
  end loop;
  return null;
end;
$$;

-- ---------------------------------------------------------------------------
-- Grants: least privilege per module.
-- ---------------------------------------------------------------------------
revoke all on all tables in schema identity, devices, keys, delivery, media, audit from public;
revoke all on all functions in schema identity, devices, keys, delivery, media, audit from public;

grant usage on schema identity to identity_svc;
grant select, insert, update, delete on identity.accounts, identity.passkeys to identity_svc;

grant usage on schema devices to devices_svc;
grant usage on schema identity to devices_svc;
grant select (id, deleted_at) on identity.accounts to devices_svc;
grant select, insert, update on devices.devices to devices_svc;

grant usage on schema keys to keys_svc;
grant usage on schema devices to keys_svc;
grant select (id, account_id, revoked_at) on devices.devices to keys_svc;
grant select, insert, delete on keys.signed_prekeys, keys.kem_prekeys,
  keys.one_time_prekeys, keys.mls_key_packages to keys_svc;
grant execute on function keys.claim_one_time_prekey(uuid) to keys_svc;

grant usage on schema delivery to delivery_svc;
grant usage on schema devices to delivery_svc;
grant select (id, revoked_at) on devices.devices to delivery_svc;
grant select, insert, delete on delivery.envelopes to delivery_svc;
grant execute on function delivery.purge_expired() to delivery_svc;

grant usage on schema media to media_svc;
grant usage on schema devices to media_svc;
grant select (id, account_id, revoked_at) on devices.devices to media_svc;
grant select, insert, delete on media.blobs to media_svc;

-- Every service may append audit events (only these columns); none may read.
grant usage on schema audit to identity_svc, devices_svc, keys_svc, delivery_svc, media_svc;
grant insert (event_type, account_id, device_id) on audit.events
  to identity_svc, devices_svc, keys_svc, delivery_svc, media_svc;

grant usage on schema audit to auditor;
grant select on audit.events to auditor;
grant execute on function audit.verify_chain() to auditor;

-- Operators can see queue depth and expiry, never ciphertext.
grant usage on schema delivery to ops_readonly;
grant select (id, recipient_dev, created_at, expires_at) on delivery.envelopes to ops_readonly;

-- Service roles never get DDL.
alter default privileges in schema identity, devices, keys, delivery, media, audit
  revoke all on tables from public;
alter default privileges in schema identity, devices, keys, delivery, media, audit
  revoke all on functions from public;

commit;
