-- Velochat v2 — migration 0009: MLS KeyPackage directory (groups).
--
-- Group members are added from KeyPackages that each device publishes.
-- A KeyPackage is signed with the device's MLS signature key, so a server
-- that swapped in its own KeyPackage would need a key the client accepts.
-- To make that impossible, each device publishes its MLS signature public
-- key signed with its libsignal identity key (the key users compare in
-- safety numbers). A client adding a member checks both signatures:
-- identity key -> MLS signature key -> KeyPackage. The server bounds sizes
-- and counts only.

begin;

create table keys.mls_identities (
  device_id      uuid primary key references devices.devices(id) on delete cascade,
  signature_key  bytea not null check (octet_length(signature_key) = 32),  -- Ed25519 public
  signature      bytea not null check (octet_length(signature) = 64),      -- by the identity key
  updated_at     timestamptz not null default now()
);
grant select, insert, update on keys.mls_identities to keys_svc;
-- Claiming a KeyPackage locks its row (FOR UPDATE), which needs UPDATE.
grant update (id) on keys.mls_key_packages to keys_svc;

create function keys.max_key_packages() returns integer
language sql immutable set search_path = '' as $$ select 100 $$;

-- Set the device's vouched MLS signature key; optionally replace its
-- last-resort KeyPackage and add one-time KeyPackages. All-or-nothing.
create function keys.upload_mls(
  dev uuid, sig_key bytea, sig bytea, last_resort bytea, kps bytea[])
returns void
language plpgsql
volatile
set search_path = ''
as $$
begin
  if not exists (select 1 from devices.devices d where d.id = dev and d.revoked_at is null) then
    raise exception 'device not active' using errcode = '28000';
  end if;
  if (sig_key is null) <> (sig is null) or array_position(kps, null) is not null then
    raise exception 'bad upload' using errcode = '22023';
  end if;
  if sig_key is not null then
    insert into keys.mls_identities (device_id, signature_key, signature) values (dev, sig_key, sig)
      on conflict (device_id) do update
        set signature_key = excluded.signature_key, signature = excluded.signature, updated_at = now();
    -- KeyPackages signed with an older signature key are now useless.
    delete from keys.mls_key_packages where device_id = dev;
  end if;
  if not exists (select 1 from keys.mls_identities i where i.device_id = dev) then
    raise exception 'set the MLS signature key first' using errcode = '22023';
  end if;
  if last_resort is not null then
    delete from keys.mls_key_packages where device_id = dev and keys.mls_key_packages.last_resort;
    insert into keys.mls_key_packages (device_id, key_package, last_resort) values (dev, upload_mls.last_resort, true);
  end if;
  insert into keys.mls_key_packages (device_id, key_package)
    select dev, k from unnest(coalesce(kps, '{}')) k;
  if (select count(*) from keys.mls_key_packages p where p.device_id = dev and not p.last_resort)
     > keys.max_key_packages() then
    raise exception 'too many key packages' using errcode = '54000';
  end if;
end;
$$;

-- One KeyPackage per active device of an active account, with the data a
-- client needs to verify it. A one-time KeyPackage is claimed (deleted);
-- otherwise the last-resort one is returned. Devices without an MLS
-- identity or any KeyPackage are skipped.
create function keys.claim_key_packages(target_account uuid)
returns table (device_id uuid, device_number smallint, identity_key bytea,
               signature_key bytea, signature bytea, key_package bytea)
language plpgsql
volatile
set search_path = ''
as $$
declare
  d record;
  kp bytea;
begin
  for d in
    select dv.id, dv.device_number, dv.identity_key, i.signature_key, i.signature
    from devices.devices dv
    join identity.accounts a on a.id = dv.account_id
    join keys.mls_identities i on i.device_id = dv.id
    where dv.account_id = target_account and dv.revoked_at is null and a.deleted_at is null
    order by dv.device_number
  loop
    delete from keys.mls_key_packages p
      where p.id = (select x.id from keys.mls_key_packages x
                    where x.device_id = d.id and not x.last_resort
                    order by x.created_at, x.id limit 1 for update skip locked)
      returning p.key_package into kp;
    if kp is null then
      select x.key_package into kp from keys.mls_key_packages x
        where x.device_id = d.id and x.last_resort order by x.created_at desc limit 1;
      continue when kp is null;
    end if;
    device_id := d.id; device_number := d.device_number; identity_key := d.identity_key;
    signature_key := d.signature_key; signature := d.signature; key_package := kp;
    return next;
    kp := null;
  end loop;
end;
$$;

create function keys.key_package_count(dev uuid)
returns bigint
language sql
stable
set search_path = ''
as $$
  select count(*) from keys.mls_key_packages where device_id = dev and not last_resort;
$$;

revoke all on function keys.max_key_packages(), keys.upload_mls(uuid, bytea, bytea, bytea, bytea[]),
  keys.claim_key_packages(uuid), keys.key_package_count(uuid) from public;
grant execute on function keys.max_key_packages(), keys.upload_mls(uuid, bytea, bytea, bytea, bytea[]),
  keys.claim_key_packages(uuid), keys.key_package_count(uuid) to keys_svc;

commit;
