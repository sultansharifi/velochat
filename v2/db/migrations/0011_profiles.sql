-- Velochat v2 — migration 0011: encrypted profiles (zkgroup profile keys).
--
-- Each account has a 32-byte profile key (libsignal zkgroup ProfileKey),
-- shared only with contacts inside end-to-end encrypted messages. From it
-- clients derive:
--   * the profile key version, a 32-byte value bound to (key, account id).
--     Only someone who knows the key can compute it, so it is the
--     capability for reading the profile;
--   * the profile key commitment, stored for zkgroup credentials later;
--   * the unidentified access key (migration 0008).
-- The server stores the version, the commitment and AES-GCM ciphertexts of
-- name, about and emoji, padded by the client to fixed sizes so lengths
-- leak nothing beyond the bucket. It never sees the profile key.
-- Rotating the key (for example after blocking someone) replaces the row,
-- so holders of the old key can no longer read the profile.

begin;

create table keys.profiles (
  account_id   uuid primary key references identity.accounts(id) on delete cascade,
  version      bytea not null check (octet_length(version) = 32),
  commitment   bytea not null check (octet_length(commitment) between 1 and 256),
  -- 12-byte nonce + padded plaintext + 16-byte tag. Padding buckets:
  -- name 53 or 257, about 128, 254 or 512, emoji 32.
  name         bytea not null check (octet_length(name) in (81, 285)),
  about        bytea check (about is null or octet_length(about) in (156, 282, 540)),
  about_emoji  bytea check (about_emoji is null or octet_length(about_emoji) = 60),
  updated_at   timestamptz not null default now()
);
grant select, insert, update, delete on keys.profiles to keys_svc;

-- Set the calling device's account profile. Same version: the commitment
-- must not change, ciphertexts are replaced. New version: key rotation,
-- the whole row is replaced.
create function keys.set_profile(
  dev uuid, ver bytea, commit bytea, enc_name bytea, enc_about bytea, enc_emoji bytea)
returns void
language plpgsql
volatile
set search_path = ''
as $$
declare
  acct uuid;
  old record;
begin
  select d.account_id into acct from devices.devices d
    join identity.accounts a on a.id = d.account_id
    where d.id = dev and d.revoked_at is null and a.deleted_at is null;
  if acct is null then
    raise exception 'device not active' using errcode = '28000';
  end if;
  select p.version, p.commitment into old from keys.profiles p where p.account_id = acct for update;
  if found and old.version = ver and old.commitment <> commit then
    raise exception 'commitment does not match this version' using errcode = '22023';
  end if;
  insert into keys.profiles (account_id, version, commitment, name, about, about_emoji)
    values (acct, ver, commit, enc_name, enc_about, enc_emoji)
    on conflict (account_id) do update
      set version = excluded.version, commitment = excluded.commitment, name = excluded.name,
          about = excluded.about, about_emoji = excluded.about_emoji, updated_at = now();
end;
$$;

-- Read a profile by account and version. Unknown account, deleted
-- account, no profile and wrong version all return no row.
create function keys.get_profile(target uuid, ver bytea)
returns table (name bytea, about bytea, about_emoji bytea)
language sql
stable
set search_path = ''
as $$
  select p.name, p.about, p.about_emoji
  from keys.profiles p join identity.accounts a on a.id = p.account_id
  where p.account_id = target and p.version = ver and a.deleted_at is null;
$$;

revoke all on function keys.set_profile(uuid, bytea, bytea, bytea, bytea, bytea),
  keys.get_profile(uuid, bytea) from public;
grant execute on function keys.set_profile(uuid, bytea, bytea, bytea, bytea, bytea),
  keys.get_profile(uuid, bytea) to keys_svc;

commit;
