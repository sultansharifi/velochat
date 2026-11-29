-- Velochat v2 — migration 0004: passkey (WebAuthn) registration and login (ADR-005).
--
-- * WebAuthn ceremony state lives only on the server, single-use, 5 minutes.
-- * Registration creates account + passkey + first device + session in one
--   transaction; login on a new device creates that device + session.
-- * Passkey credentials are public-key material (webauthn-rs `Passkey`,
--   serialized as JSON); no secrets are stored.

begin;

alter table identity.passkeys alter column public_key drop not null;
alter table identity.passkeys add column if not exists credential jsonb;
alter table identity.passkeys add constraint passkeys_material_present
  check (public_key is not null or credential is not null);
alter table identity.passkeys add constraint passkeys_credential_size
  check (credential is null or octet_length(credential::text) <= 8192);

create table auth.webauthn_ceremonies (
  id          uuid primary key default gen_random_uuid(),
  kind        text not null check (kind in ('register', 'login')),
  state       jsonb not null,
  account_id  uuid not null,            -- new account id (register) or existing (login)
  username    text,
  created_at  timestamptz not null default now(),
  expires_at  timestamptz not null default now() + interval '5 minutes',
  check (expires_at > created_at and expires_at <= created_at + interval '10 minutes'),
  check (octet_length(state::text) <= 16384)
);
create index webauthn_ceremonies_expiry_idx on auth.webauthn_ceremonies (expires_at);

create function auth.create_ceremony(k text, st jsonb, acct uuid, uname text)
returns uuid
language sql
volatile
set search_path = ''
as $$
  insert into auth.webauthn_ceremonies (kind, state, account_id, username)
  values (k, st, acct, uname)
  returning id;
$$;

-- Consume a ceremony exactly once. Expired or wrong-kind ceremonies are
-- deleted and return nothing.
create function auth.take_ceremony(cid uuid, k text)
returns table (state jsonb, account_id uuid, username text)
language sql
volatile
set search_path = ''
as $$
  with gone as (
    delete from auth.webauthn_ceremonies c where c.id = cid returning c.*
  )
  select g.state, g.account_id, g.username from gone g
  where g.kind = k and g.expires_at > now();
$$;

create function auth.register_account(
  acct uuid, uname text, cred_id bytea, cred jsonb,
  ik bytea, reg_id integer, ak bytea,
  refresh_hash bytea, access_hash bytea)
returns uuid  -- device id
language plpgsql
volatile
set search_path = ''
as $$
declare
  dev uuid;
begin
  insert into identity.accounts (id, username) values (acct, uname);
  insert into identity.passkeys (credential_id, account_id, credential) values (cred_id, acct, cred);
  insert into devices.devices (account_id, identity_key, registration_id, auth_key)
    values (acct, ik, reg_id, ak) returning id into dev;
  perform auth.start_session(acct, dev, refresh_hash, access_hash);
  insert into audit.events (event_type, account_id, device_id) values ('account.registered', acct, dev);
  return dev;
end;
$$;

-- Passkeys of an active account, for starting a login ceremony.
create function auth.login_passkeys(uname text)
returns table (account_id uuid, credential jsonb)
language sql
stable
set search_path = ''
as $$
  select a.id, p.credential
  from identity.accounts a
  join identity.passkeys p on p.account_id = a.id
  where a.username = uname and a.deleted_at is null and p.credential is not null;
$$;

create function auth.login_new_device(
  acct uuid, cred_id bytea, cred jsonb,
  ik bytea, reg_id integer, ak bytea,
  refresh_hash bytea, access_hash bytea)
returns uuid
language plpgsql
volatile
set search_path = ''
as $$
declare
  dev uuid;
begin
  update identity.passkeys
    set credential = cred, last_used_day = current_date
    where credential_id = cred_id and account_id = acct;
  if not found then
    raise exception 'passkey does not belong to account' using errcode = '28000';
  end if;
  insert into devices.devices (account_id, identity_key, registration_id, auth_key)
    values (acct, ik, reg_id, ak) returning id into dev;
  perform auth.start_session(acct, dev, refresh_hash, access_hash);
  insert into audit.events (event_type, account_id, device_id) values ('device.signed_in', acct, dev);
  return dev;
end;
$$;

create function auth.purge_ceremonies()
returns bigint
language sql
volatile
set search_path = ''
as $$
  with d as (delete from auth.webauthn_ceremonies where expires_at <= now() returning 1)
  select count(*) from d;
$$;

revoke all on auth.webauthn_ceremonies from public;
revoke all on function auth.create_ceremony(text, jsonb, uuid, text), auth.take_ceremony(uuid, text),
  auth.register_account(uuid, text, bytea, jsonb, bytea, integer, bytea, bytea, bytea),
  auth.login_passkeys(text),
  auth.login_new_device(uuid, bytea, jsonb, bytea, integer, bytea, bytea, bytea),
  auth.purge_ceremonies() from public;

grant select, insert, delete on auth.webauthn_ceremonies to auth_svc;
grant insert (id, username) on identity.accounts to auth_svc;
grant select (id, username, deleted_at) on identity.accounts to auth_svc;
grant select (credential_id, account_id, credential), insert (credential_id, account_id, credential),
  update (credential, last_used_day) on identity.passkeys to auth_svc;
grant insert (account_id, identity_key, registration_id, auth_key) on devices.devices to auth_svc;
grant execute on function auth.create_ceremony(text, jsonb, uuid, text), auth.take_ceremony(uuid, text),
  auth.register_account(uuid, text, bytea, jsonb, bytea, integer, bytea, bytea, bytea),
  auth.login_passkeys(text),
  auth.login_new_device(uuid, bytea, jsonb, bytea, integer, bytea, bytea, bytea),
  auth.purge_ceremonies() to auth_svc;

commit;
