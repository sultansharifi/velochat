-- Velochat v2 — migration 0002: session tokens (SR-A03).
--
-- Token model (docs/security/SECURITY_ARCHITECTURE.md "Sessions"):
--   * Access tokens: opaque 256-bit random values, valid 15 minutes.
--   * Refresh tokens: opaque, single-use, rotated on every refresh, 30 days.
--   * Every login of a device starts a "family". Presenting a refresh token
--     that was already used (a sign it was stolen and replayed) revokes the
--     whole family, including the live access token.
--   * Only SHA-256 hashes of tokens are stored. A database dump does not
--     contain usable tokens.
-- Not yet: binding refresh to a device-key signature (proof of possession);
-- that lands with device registration and is tracked in the PR.

begin;

do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'auth_svc') then
    begin
      create role auth_svc nologin noinherit;
    exception when duplicate_object or unique_violation then
      null; -- created concurrently by another session
    end;
  end if;
end $$;

create schema if not exists auth;
revoke all on schema auth from public;

create table auth.session_families (
  id             uuid primary key default gen_random_uuid(),
  account_id     uuid not null references identity.accounts(id) on delete cascade,
  device_id      uuid not null references devices.devices(id) on delete cascade,
  created_at     timestamptz not null default now(),
  revoked_at     timestamptz,
  revoke_reason  text check (revoke_reason in ('logout', 'refresh_reuse', 'device_revoked', 'logout_all'))
);
create index session_families_account_idx on auth.session_families (account_id) where revoked_at is null;
create index session_families_device_idx on auth.session_families (device_id) where revoked_at is null;

create table auth.refresh_tokens (
  token_hash  bytea primary key check (octet_length(token_hash) = 32),
  family_id   uuid not null references auth.session_families(id) on delete cascade,
  generation  integer not null check (generation >= 0),
  issued_at   timestamptz not null default now(),
  expires_at  timestamptz not null default now() + interval '30 days',
  used_at     timestamptz,
  check (expires_at > issued_at and expires_at <= issued_at + interval '30 days'),
  unique (family_id, generation)
);

create table auth.access_tokens (
  token_hash  bytea primary key check (octet_length(token_hash) = 32),
  family_id   uuid not null references auth.session_families(id) on delete cascade,
  issued_at   timestamptz not null default now(),
  expires_at  timestamptz not null default now() + interval '15 minutes',
  check (expires_at > issued_at and expires_at <= issued_at + interval '15 minutes')
);
create index access_tokens_family_idx on auth.access_tokens (family_id);
create index access_tokens_expiry_idx on auth.access_tokens (expires_at);
create index refresh_tokens_expiry_idx on auth.refresh_tokens (expires_at);

-- Start a family for a device of an account and store its first token pair.
-- The caller (login flow) must already have authenticated the device.
create function auth.start_session(acct uuid, dev uuid, refresh_hash bytea, access_hash bytea)
returns uuid
language plpgsql
volatile
set search_path = ''
as $$
declare
  fam uuid;
begin
  if not exists (
    select 1 from devices.devices d
    join identity.accounts a on a.id = d.account_id
    where d.id = dev and d.account_id = acct
      and d.revoked_at is null and a.deleted_at is null
  ) then
    raise exception 'device not active for account' using errcode = '28000';
  end if;
  insert into auth.session_families (account_id, device_id) values (acct, dev) returning id into fam;
  insert into auth.refresh_tokens (token_hash, family_id, generation) values (refresh_hash, fam, 0);
  insert into auth.access_tokens (token_hash, family_id) values (access_hash, fam);
  return fam;
end;
$$;

-- Rotate a refresh token. Returns one of:
--   'ok'       new pair stored, old refresh token consumed, old access tokens dropped
--   'invalid'  unknown token
--   'expired'  token past its expiry
--   'revoked'  family already revoked
--   'reused'   token was already used: the whole family is now revoked
create function auth.rotate_refresh(presented_hash bytea, new_refresh_hash bytea, new_access_hash bytea)
returns text
language plpgsql
volatile
set search_path = ''
as $$
declare
  t auth.refresh_tokens;
  f auth.session_families;
begin
  select * into t from auth.refresh_tokens where token_hash = presented_hash for update;
  if not found then
    return 'invalid';
  end if;
  select * into f from auth.session_families where id = t.family_id for update;
  if f.revoked_at is not null then
    return 'revoked';
  end if;
  if t.used_at is not null then
    update auth.session_families
      set revoked_at = now(), revoke_reason = 'refresh_reuse'
      where id = f.id;
    delete from auth.access_tokens where family_id = f.id;
    return 'reused';
  end if;
  if t.expires_at <= now() then
    return 'expired';
  end if;
  if exists (
    select 1 from devices.devices d join identity.accounts a on a.id = d.account_id
    where d.id = f.device_id and (d.revoked_at is not null or a.deleted_at is not null)
  ) then
    update auth.session_families set revoked_at = now(), revoke_reason = 'device_revoked' where id = f.id;
    delete from auth.access_tokens where family_id = f.id;
    return 'revoked';
  end if;

  update auth.refresh_tokens set used_at = now() where token_hash = t.token_hash;
  delete from auth.access_tokens where family_id = f.id;
  insert into auth.refresh_tokens (token_hash, family_id, generation)
    values (new_refresh_hash, f.id, t.generation + 1);
  insert into auth.access_tokens (token_hash, family_id) values (new_access_hash, f.id);
  return 'ok';
end;
$$;

-- Resolve an access token to its principal, or no row.
create function auth.authenticate(access_hash bytea)
returns table (account_id uuid, device_id uuid, family_id uuid)
language sql
stable
set search_path = ''
as $$
  select f.account_id, f.device_id, f.id
  from auth.access_tokens a
  join auth.session_families f on f.id = a.family_id
  join devices.devices d on d.id = f.device_id
  join identity.accounts acc on acc.id = f.account_id
  where a.token_hash = access_hash
    and a.expires_at > now()
    and f.revoked_at is null
    and d.revoked_at is null
    and acc.deleted_at is null;
$$;

create function auth.revoke_family(fam uuid, reason text)
returns void
language sql
volatile
set search_path = ''
as $$
  update auth.session_families set revoked_at = now(), revoke_reason = reason
    where id = fam and revoked_at is null;
  delete from auth.access_tokens where family_id = fam;
$$;

create function auth.revoke_account(acct uuid)
returns integer
language plpgsql
volatile
set search_path = ''
as $$
declare
  n integer;
begin
  delete from auth.access_tokens a using auth.session_families f
    where a.family_id = f.id and f.account_id = acct;
  update auth.session_families set revoked_at = now(), revoke_reason = 'logout_all'
    where account_id = acct and revoked_at is null;
  get diagnostics n = row_count;
  return n;
end;
$$;

create function auth.purge_expired()
returns bigint
language sql
volatile
set search_path = ''
as $$
  with a as (delete from auth.access_tokens where expires_at <= now() returning 1),
       r as (delete from auth.refresh_tokens where expires_at <= now() - interval '1 day' returning 1)
  select (select count(*) from a) + (select count(*) from r);
$$;

revoke all on all tables in schema auth from public;
revoke all on all functions in schema auth from public;

-- auth_svc works only through the functions above plus reading its own tables.
grant usage on schema auth to auth_svc;
grant usage on schema identity, devices to auth_svc;
grant select (id, deleted_at) on identity.accounts to auth_svc;
grant select (id, account_id, revoked_at) on devices.devices to auth_svc;
grant select, insert, update, delete on auth.session_families, auth.refresh_tokens, auth.access_tokens to auth_svc;
grant execute on function
  auth.start_session(uuid, uuid, bytea, bytea),
  auth.rotate_refresh(bytea, bytea, bytea),
  auth.authenticate(bytea),
  auth.revoke_family(uuid, text),
  auth.revoke_account(uuid),
  auth.purge_expired()
to auth_svc;
grant usage on schema audit to auth_svc;
grant insert (event_type, account_id, device_id) on audit.events to auth_svc;

alter default privileges in schema auth revoke all on tables from public;
alter default privileges in schema auth revoke all on functions from public;

commit;
