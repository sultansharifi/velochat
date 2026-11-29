-- Velochat v2 — migration 0008: unidentified (sealed-sender) delivery.
--
-- With sealed sender the envelope hides the sender, but an authenticated
-- send still tells the server who is sending at request time. Here a sender
-- proves only that it knows the recipient's unidentified access key, which
-- the recipient derives from its profile key and shares with contacts
-- inside end-to-end encrypted messages. The server stores only a SHA-256 of
-- the 16-byte key, so a database leak does not let anyone send as a contact.
-- Unknown recipient and wrong key fail the same way (no account probing).

begin;

create table delivery.access_keys (
  account_id  uuid primary key references identity.accounts(id) on delete cascade,
  key_hash    bytea not null check (octet_length(key_hash) = 32),
  updated_at  timestamptz not null default now()
);
grant select, insert, update on delivery.access_keys to delivery_svc;

-- Shared store step for authenticated and unidentified sends: exact device
-- set of target_account (minus `exclude`), all-or-nothing, idempotent,
-- bounded queue. Returns the device-set difference.
create function delivery.deliver(
  exclude uuid, target_account uuid, devs uuid[], payloads bytea[], idem bytea)
returns table (missing uuid[], extra uuid[])
language plpgsql
volatile
set search_path = ''
as $$
declare
  expected uuid[];
  n integer := coalesce(array_length(devs, 1), 0);
begin
  if n = 0 or n <> coalesce(array_length(payloads, 1), 0)
     or (select count(distinct x) from unnest(devs) x) <> n
     or array_position(devs, null) is not null
     or array_position(payloads, null) is not null then
    raise exception 'bad device or payload list' using errcode = '22023';
  end if;

  select coalesce(array_agg(dv.id order by dv.id), '{}') into expected
    from devices.devices dv
    join identity.accounts a on a.id = dv.account_id
    where dv.account_id = target_account and dv.revoked_at is null
      and a.deleted_at is null and dv.id is distinct from exclude;
  if cardinality(expected) = 0 then
    raise exception 'no such recipient' using errcode = 'P0002';
  end if;

  missing := array(select e from unnest(expected) e except select x from unnest(devs) x order by 1);
  extra := array(select x from unnest(devs) x except select e from unnest(expected) e order by 1);
  if cardinality(missing) > 0 or cardinality(extra) > 0 then
    return next;
    return;
  end if;

  insert into delivery.envelopes (recipient_dev, payload, idempotency)
    select x, p, idem from unnest(devs, payloads) as u(x, p)
    on conflict (recipient_dev, idempotency) do nothing;

  if exists (select 1 from unnest(devs) x
             where (select count(*) from delivery.envelopes e where e.recipient_dev = x)
                   > delivery.max_pending()) then
    raise exception 'recipient queue full' using errcode = '54000';
  end if;
  return next;
end;
$$;

-- Authenticated send (0006), now on the shared step. Behaviour unchanged.
create or replace function delivery.send(
  sender uuid, target_account uuid, devs uuid[], payloads bytea[], idem bytea)
returns table (missing uuid[], extra uuid[])
language plpgsql
volatile
set search_path = ''
as $$
begin
  if not exists (select 1 from devices.devices d where d.id = sender and d.revoked_at is null) then
    raise exception 'sender device not active' using errcode = '28000';
  end if;
  return query select * from delivery.deliver(sender, target_account, devs, payloads, idem);
end;
$$;

-- The account of an active device sets (or rotates) its access key hash.
create function delivery.set_access_key(dev uuid, hash bytea)
returns void
language plpgsql
volatile
set search_path = ''
as $$
declare
  acct uuid;
begin
  select d.account_id into acct from devices.devices d where d.id = dev and d.revoked_at is null;
  if acct is null then
    raise exception 'device not active' using errcode = '28000';
  end if;
  insert into delivery.access_keys (account_id, key_hash) values (acct, hash)
    on conflict (account_id) do update set key_hash = excluded.key_hash, updated_at = now();
end;
$$;

-- Send without identifying the sender: proof is the recipient's access key.
create function delivery.send_unidentified(
  target_account uuid, presented_hash bytea, devs uuid[], payloads bytea[], idem bytea)
returns table (missing uuid[], extra uuid[])
language plpgsql
volatile
set search_path = ''
as $$
begin
  if presented_hash is null or not exists (
       select 1 from delivery.access_keys k
       join identity.accounts a on a.id = k.account_id and a.deleted_at is null
       where k.account_id = target_account and k.key_hash = presented_hash) then
    raise exception 'unidentified access denied' using errcode = '28000';
  end if;
  return query select * from delivery.deliver(null, target_account, devs, payloads, idem);
end;
$$;

revoke all on function delivery.deliver(uuid, uuid, uuid[], bytea[], bytea),
  delivery.set_access_key(uuid, bytea),
  delivery.send_unidentified(uuid, bytea, uuid[], bytea[], bytea) from public;
grant execute on function delivery.deliver(uuid, uuid, uuid[], bytea[], bytea),
  delivery.set_access_key(uuid, bytea),
  delivery.send_unidentified(uuid, bytea, uuid[], bytea[], bytea) to delivery_svc;

commit;
