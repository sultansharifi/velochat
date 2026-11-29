-- Velochat v2 — migration 0005: prekey directory for libsignal (PQXDH).
--
-- Devices upload public prekeys; a sender fetches one bundle per active
-- device of the recipient account. Everything here is public key material.
-- Signatures are verified by the fetching client (libsignal refuses a bundle
-- whose prekeys are not signed by the identity key, spike test t08), so the
-- server only bounds sizes and counts.
--
-- Runs as keys_svc, which can read a device's public identity key and
-- registration id but nothing about sessions, passkeys or messages.

begin;

grant select (identity_key, registration_id, linked_at) on devices.devices to keys_svc;
grant usage on schema identity to keys_svc;
-- Fix for 0001: claiming a one-time prekey takes a row lock (FOR UPDATE SKIP
-- LOCKED), which PostgreSQL only allows with UPDATE privilege. Without this,
-- keys.claim_one_time_prekey failed for keys_svc (the 0001 tests ran it as
-- the owner). key_id is the narrowest column to grant.
grant update (key_id) on keys.one_time_prekeys, keys.kem_prekeys to keys_svc;
grant select (id, deleted_at) on identity.accounts to keys_svc;

-- Upper bound on stored one-time prekeys per device (EC and Kyber each).
create function keys.max_one_time() returns integer
language sql immutable set search_path = '' as $$ select 200 $$;

-- Replace this device's signed prekey and last-resort Kyber prekey, and add
-- one-time prekeys. One call per upload; all-or-nothing.
create function keys.upload(
  dev uuid,
  spk_id integer, spk bytea, spk_sig bytea,
  kem_id integer, kem bytea, kem_sig bytea,
  otp_ids integer[], otps bytea[],
  okem_ids integer[], okems bytea[], okem_sigs bytea[])
returns void
language plpgsql
volatile
set search_path = ''
as $$
begin
  if not exists (select 1 from devices.devices d where d.id = dev and d.revoked_at is null) then
    raise exception 'device not active' using errcode = '28000';
  end if;
  if coalesce(array_length(otp_ids, 1), 0) <> coalesce(array_length(otps, 1), 0)
     or coalesce(array_length(okem_ids, 1), 0) <> coalesce(array_length(okems, 1), 0)
     or coalesce(array_length(okem_ids, 1), 0) <> coalesce(array_length(okem_sigs, 1), 0) then
    raise exception 'array length mismatch' using errcode = '22023';
  end if;

  if spk is not null then
    delete from keys.signed_prekeys where device_id = dev;
    insert into keys.signed_prekeys (device_id, key_id, public_key, signature)
      values (dev, spk_id, spk, spk_sig);
  end if;
  if kem is not null then
    delete from keys.kem_prekeys where device_id = dev and last_resort;
    insert into keys.kem_prekeys (device_id, key_id, public_key, signature, last_resort)
      values (dev, kem_id, kem, kem_sig, true);
  end if;
  insert into keys.one_time_prekeys (device_id, key_id, public_key)
    select dev, i, k from unnest(otp_ids, otps) as u(i, k);
  insert into keys.kem_prekeys (device_id, key_id, public_key, signature, last_resort)
    select dev, i, k, s, false from unnest(okem_ids, okems, okem_sigs) as u(i, k, s);

  if (select count(*) from keys.one_time_prekeys where device_id = dev) > keys.max_one_time()
     or (select count(*) from keys.kem_prekeys where device_id = dev and not last_resort) > keys.max_one_time() then
    raise exception 'too many one-time prekeys' using errcode = '54000';
  end if;
end;
$$;

-- One bundle per active device of an active account. Claims (deletes) one
-- EC one-time prekey and one Kyber one-time prekey per device when present;
-- otherwise the Kyber last-resort key is returned and the EC one is null.
-- Devices without a signed prekey or Kyber prekey are skipped.
create function keys.fetch_bundles(target_account uuid)
returns table (
  device_id uuid, identity_key bytea, registration_id integer,
  spk_id integer, spk bytea, spk_sig bytea,
  kem_id integer, kem bytea, kem_sig bytea,
  otp_id integer, otp bytea)
language plpgsql
volatile
set search_path = ''
as $$
declare
  d record;
  s record;
  k record;
  o record;
begin
  for d in
    select dv.id, dv.identity_key, dv.registration_id
    from devices.devices dv
    join identity.accounts a on a.id = dv.account_id
    where dv.account_id = target_account and dv.revoked_at is null and a.deleted_at is null
    order by dv.linked_at
  loop
    select sp.key_id, sp.public_key, sp.signature into s
      from keys.signed_prekeys sp where sp.device_id = d.id
      order by sp.created_at desc limit 1;
    continue when not found;

    delete from keys.kem_prekeys kp
      where (kp.device_id, kp.key_id) = (
        select x.device_id, x.key_id from keys.kem_prekeys x
        where x.device_id = d.id and not x.last_resort
        order by x.key_id limit 1 for update skip locked)
      returning kp.key_id, kp.public_key, kp.signature into k;
    if not found then
      select x.key_id, x.public_key, x.signature into k
        from keys.kem_prekeys x where x.device_id = d.id and x.last_resort
        order by x.created_at desc limit 1;
      continue when not found;
    end if;

    select c.key_id, c.public_key into o from keys.claim_one_time_prekey(d.id) c;

    device_id := d.id; identity_key := d.identity_key; registration_id := d.registration_id;
    spk_id := s.key_id; spk := s.public_key; spk_sig := s.signature;
    kem_id := k.key_id; kem := k.public_key; kem_sig := k.signature;
    otp_id := o.key_id; otp := o.public_key;
    return next;
  end loop;
end;
$$;

-- Remaining one-time prekeys, so a device knows when to upload more.
create function keys.counts(dev uuid)
returns table (ec bigint, kem bigint)
language sql
stable
set search_path = ''
as $$
  select (select count(*) from keys.one_time_prekeys where device_id = dev),
         (select count(*) from keys.kem_prekeys where device_id = dev and not last_resort);
$$;

revoke all on function keys.max_one_time(), keys.upload(uuid, integer, bytea, bytea, integer, bytea, bytea,
  integer[], bytea[], integer[], bytea[], bytea[]), keys.fetch_bundles(uuid), keys.counts(uuid) from public;
grant execute on function keys.max_one_time(), keys.upload(uuid, integer, bytea, bytea, integer, bytea, bytea,
  integer[], bytea[], integer[], bytea[], bytea[]), keys.fetch_bundles(uuid), keys.counts(uuid) to keys_svc;

commit;
