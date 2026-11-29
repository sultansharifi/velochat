-- Velochat v2 — migration 0006: encrypted message delivery (store and forward).
--
-- A sender posts one opaque envelope per active device of the recipient
-- account. The server never sees plaintext and stores no sender: the
-- envelopes table has no sender column (see 0001). The sender's identity
-- is inside the ciphertext, authenticated by the Signal session.
--
-- The device list must match exactly. When it does not, nothing is stored
-- and the caller learns which devices are missing or extra, so the client
-- can fetch new bundles (or drop stale sessions) and retry. This is how a
-- newly linked device starts receiving and a revoked one stops.
--
-- Runs as delivery_svc, which can see device ids, owner account and
-- revocation but no keys, sessions or passkeys.

begin;

grant select (account_id) on devices.devices to delivery_svc;
grant usage on schema identity to delivery_svc;
grant select (id, deleted_at) on identity.accounts to delivery_svc;

-- Upper bound on undelivered envelopes per recipient device, so one sender
-- cannot fill the disk. A client that is offline for long gets a gap,
-- which the Signal ratchet tolerates.
create function delivery.max_pending() returns integer
language sql immutable set search_path = '' as $$ select 5000 $$;

-- Store one envelope per device of target_account (excluding the sending
-- device itself, so a user can sync their own other devices). Returns the
-- device-set difference; both arrays empty means stored. Retries with the
-- same idempotency key store nothing twice.
create function delivery.send(
  sender uuid, target_account uuid, devs uuid[], payloads bytea[], idem bytea)
returns table (missing uuid[], extra uuid[])
language plpgsql
volatile
set search_path = ''
as $$
declare
  expected uuid[];
  n integer := coalesce(array_length(devs, 1), 0);
begin
  if not exists (select 1 from devices.devices d where d.id = sender and d.revoked_at is null) then
    raise exception 'sender device not active' using errcode = '28000';
  end if;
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
      and a.deleted_at is null and dv.id <> sender;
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

-- Oldest undelivered envelopes for an active device, at most 100.
create function delivery.fetch(dev uuid, max_rows integer)
returns table (id uuid, payload bytea, created_at timestamptz)
language sql
stable
set search_path = ''
as $$
  select e.id, e.payload, e.created_at
  from delivery.envelopes e
  join devices.devices d on d.id = e.recipient_dev and d.revoked_at is null
  where e.recipient_dev = dev and e.expires_at > now()
  order by e.created_at, e.id
  limit least(greatest(coalesce(max_rows, 1), 1), 100);
$$;

-- Delete envelopes the device has processed. Only its own; others' ids are
-- silently ignored. Returns how many were removed.
create function delivery.ack(dev uuid, ids uuid[])
returns bigint
language sql
volatile
set search_path = ''
as $$
  with d as (
    delete from delivery.envelopes e
    where e.recipient_dev = dev and e.id = any(ids)
    returning 1)
  select count(*) from d;
$$;

revoke all on function delivery.max_pending(), delivery.send(uuid, uuid, uuid[], bytea[], bytea),
  delivery.fetch(uuid, integer), delivery.ack(uuid, uuid[]) from public;
grant execute on function delivery.max_pending(), delivery.send(uuid, uuid, uuid[], bytea[], bytea),
  delivery.fetch(uuid, integer), delivery.ack(uuid, uuid[]) to delivery_svc;

commit;
