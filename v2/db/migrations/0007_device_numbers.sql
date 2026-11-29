-- Velochat v2 — migration 0007: per-account device numbers.
--
-- libsignal addresses a device as (account, n) with n in 1..=127, and a
-- sealed-sender certificate carries n. The server names devices by UUID,
-- so each device also gets a small number, unique among the account's
-- active devices. New numbers count up and are not reused while the account
-- has fewer than 127 numbers in its history, so a stale session for an
-- unlinked device is not silently pointed at a new one; after that the
-- lowest free number is reused.

begin;

alter table devices.devices add column device_number smallint;

update devices.devices d set device_number = n.rn
  from (select id, row_number() over (partition by account_id order by linked_at, id) as rn
        from devices.devices) n
  where n.id = d.id;

alter table devices.devices
  alter column device_number set not null,
  add constraint devices_device_number_range check (device_number between 1 and 127);
create unique index devices_active_number_idx on devices.devices (account_id, device_number)
  where revoked_at is null;

create function devices.assign_device_number()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  nxt integer;
begin
  if new.device_number is not null then
    return new;
  end if;
  -- Serialise number assignment per account.
  perform pg_advisory_xact_lock(hashtextextended('velochat.device_number:' || new.account_id::text, 0));
  select coalesce(max(d.device_number), 0) + 1 into nxt
    from devices.devices d where d.account_id = new.account_id;
  if nxt > 127 then
    select min(g) into nxt from generate_series(1, 127) g
      where not exists (select 1 from devices.devices d
                        where d.account_id = new.account_id and d.device_number = g
                          and d.revoked_at is null);
    if nxt is null then
      raise exception 'too many active devices' using errcode = '54000';
    end if;
  end if;
  new.device_number := nxt;
  return new;
end;
$$;
revoke all on function devices.assign_device_number() from public;

create trigger devices_assign_number before insert on devices.devices
  for each row execute function devices.assign_device_number();

grant select (device_number) on devices.devices to keys_svc;

commit;
