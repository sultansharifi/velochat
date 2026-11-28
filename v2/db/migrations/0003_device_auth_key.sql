-- Velochat v2 — migration 0003: device-bound refresh (SR-A03, proof of possession).
--
-- Each device registers an Ed25519 public "auth key". Refreshing a session
-- requires a signature by the matching private key, which never leaves the
-- device (platform keystore). A stolen refresh token alone is useless.
-- This key is separate from the libsignal identity key, which is used only
-- for end-to-end encryption.

begin;

alter table devices.devices
  add column if not exists auth_key bytea
  check (auth_key is null or octet_length(auth_key) = 32);

-- Public key of the device that owns an unused, unrevoked refresh token.
-- Returns null if the token is unknown, or the device has no auth key.
create or replace function auth.refresh_auth_key(presented_hash bytea)
returns bytea
language sql
stable
set search_path = ''
as $$
  select d.auth_key
  from auth.refresh_tokens t
  join auth.session_families f on f.id = t.family_id
  join devices.devices d on d.id = f.device_id
  where t.token_hash = presented_hash;
$$;

revoke all on function auth.refresh_auth_key(bytea) from public;
grant execute on function auth.refresh_auth_key(bytea) to auth_svc;
grant select (auth_key) on devices.devices to auth_svc;

commit;
