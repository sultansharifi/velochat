-- Velochat v2 — migration 0012: push tokens for content-free wake-ups.
--
-- A push is only a wake-up: it carries no sender, no message, no
-- conversation and no count. On wake-up the app fetches its envelopes over
-- the normal authenticated API and shows the notification itself, from
-- decrypted content. FCM/APNs therefore learn only that some device got
-- something at some time.
--
-- One token per device. A token moved to another device (reinstall) is
-- taken off the old one, so one phone is never woken for two devices.
-- Tokens of revoked devices or deleted accounts are never returned.

begin;

create table delivery.push_tokens (
  device_id   uuid primary key references devices.devices(id) on delete cascade,
  platform    text not null check (platform in ('fcm', 'apns')),
  token       text not null check (length(token) between 32 and 4096
                                   and token ~ '^[A-Za-z0-9:_.-]+$'),
  updated_at  timestamptz not null default now(),
  unique (platform, token)
);
grant select, insert, update, delete on delivery.push_tokens to delivery_svc;

create function delivery.set_push_token(dev uuid, plat text, tok text)
returns void
language plpgsql
volatile
set search_path = ''
as $$
begin
  if not exists (
       select 1 from devices.devices d
       join identity.accounts a on a.id = d.account_id and a.deleted_at is null
       where d.id = dev and d.revoked_at is null) then
    raise exception 'device not active' using errcode = '28000';
  end if;
  delete from delivery.push_tokens where platform = plat and token = tok and device_id <> dev;
  insert into delivery.push_tokens (device_id, platform, token) values (dev, plat, tok)
    on conflict (device_id) do update
      set platform = excluded.platform, token = excluded.token, updated_at = now();
end;
$$;

-- The device turns push off (or logs out).
create function delivery.clear_push_token(dev uuid)
returns void
language sql
volatile
set search_path = ''
as $$
  delete from delivery.push_tokens where device_id = dev;
$$;

-- FCM/APNs said the token is no longer valid.
create function delivery.drop_push_token(plat text, tok text)
returns void
language sql
volatile
set search_path = ''
as $$
  delete from delivery.push_tokens where platform = plat and token = tok;
$$;

-- Tokens to wake after a delivery to `devs`.
create function delivery.push_targets(devs uuid[])
returns table (platform text, token text)
language sql
stable
set search_path = ''
as $$
  select p.platform, p.token
  from delivery.push_tokens p
  join devices.devices d on d.id = p.device_id and d.revoked_at is null
  join identity.accounts a on a.id = d.account_id and a.deleted_at is null
  where p.device_id = any(devs);
$$;

revoke all on function delivery.set_push_token(uuid, text, text),
  delivery.clear_push_token(uuid),
  delivery.drop_push_token(text, text),
  delivery.push_targets(uuid[]) from public;
grant execute on function delivery.set_push_token(uuid, text, text),
  delivery.clear_push_token(uuid),
  delivery.drop_push_token(text, text),
  delivery.push_targets(uuid[]) to delivery_svc;

commit;
