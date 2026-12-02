-- End-to-end encryption for V1 messages and attachments.
--
-- After this migration the server only stores ciphertext for new messages:
--   * every app install (device) has its own key pair, created on the device;
--     only the PUBLIC key is stored here (e2ee_devices). Private keys never
--     leave the device.
--   * clients can no longer insert readable messages: content must be empty
--     and the encrypted envelope goes in messages.e2ee.
--   * the chat list preview is a fixed "Encrypted message" label.
--   * attachments are uploaded already encrypted (application/octet-stream).
--
-- Old messages written before this migration stay readable by the server
-- (they were never encrypted). Server-generated notices such as "X left the
-- group" also stay plain text. See docs/security/V1_E2EE.md.

begin;

-- ---------------------------------------------------------------------------
-- Public key directory: one row per app install.
-- ---------------------------------------------------------------------------
create table if not exists public.e2ee_devices (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  email text not null,
  public_key text not null,
  created_at timestamptz not null default now(),
  revoked_at timestamptz,
  constraint e2ee_devices_key_len check (length(decode(public_key, 'base64')) = 32),
  constraint e2ee_devices_email_lower check (email = lower(email))
);
create unique index if not exists e2ee_devices_public_key_idx on public.e2ee_devices (public_key);
create index if not exists e2ee_devices_email_idx on public.e2ee_devices (email) where revoked_at is null;

alter table public.e2ee_devices enable row level security;
revoke all on public.e2ee_devices from anon, authenticated;
grant select on public.e2ee_devices to authenticated;

-- You see your own devices and the devices of people you share a chat with
-- (needed to encrypt to them and to check who sent a message).
drop policy if exists "own and contacts' device keys" on public.e2ee_devices;
create policy "own and contacts' device keys"
on public.e2ee_devices for select to authenticated
using (
  user_id = auth.uid()
  or public.shares_conversation_with_email(email)
);

-- Registering and revoking go through these functions only.
create or replace function public.register_e2ee_device(pub text)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  me text := public.current_email();
  new_id uuid;
begin
  if auth.uid() is null or me = '' then
    raise exception 'Not authenticated' using errcode = '28000';
  end if;
  if pub is null or length(pub) > 64 or length(decode(pub, 'base64')) <> 32 then
    raise exception 'Invalid public key' using errcode = '22023';
  end if;
  if (select count(*) from public.e2ee_devices
      where user_id = auth.uid() and revoked_at is null) >= 10 then
    raise exception 'Too many devices. Sign out on an old device first.' using errcode = '54000';
  end if;
  insert into public.e2ee_devices (user_id, email, public_key)
  values (auth.uid(), me, pub)
  returning id into new_id;
  return new_id;
end;
$$;

create or replace function public.revoke_e2ee_device(device uuid)
returns void
language sql
security definer
set search_path = ''
as $$
  update public.e2ee_devices
  set revoked_at = now()
  where id = device and user_id = auth.uid() and revoked_at is null;
$$;

revoke all on function public.register_e2ee_device(text) from public, anon;
revoke all on function public.revoke_e2ee_device(uuid) from public, anon;
grant execute on function public.register_e2ee_device(text) to authenticated;
grant execute on function public.revoke_e2ee_device(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- Messages: new rows from the app must be encrypted.
-- ---------------------------------------------------------------------------
alter table public.messages add column if not exists e2ee text;
alter table public.messages drop constraint if exists messages_e2ee_size;
alter table public.messages add constraint messages_e2ee_size check (e2ee is null or length(e2ee) <= 1000000);

drop policy if exists "participants can create messages" on public.messages;
create policy "participants can create messages"
on public.messages for insert to authenticated
with check (
  sender_email = (auth.jwt() ->> 'email')
  and created_by = auth.uid()
  and e2ee is not null
  and content = ''
  and message_type = 'text'
  and (file_url is null or split_part(file_url, '/', 1) = auth.uid()::text)
  and exists (
    select 1 from public.conversations c
    where c.id = conversation_id and (auth.jwt() ->> 'email') = any(c.participant_emails)
  )
);

-- ---------------------------------------------------------------------------
-- Chat list preview: never the message text any more.
-- ---------------------------------------------------------------------------
drop policy if exists "participants can update last message" on public.conversations;
create policy "participants can update last message"
on public.conversations for update to authenticated
using ((auth.jwt() ->> 'email') = any(participant_emails))
with check (
  (auth.jwt() ->> 'email') = any(participant_emails)
  and last_sender_email = (auth.jwt() ->> 'email')
  and last_message = 'Encrypted message'
);

drop policy if exists "authenticated users can create conversations" on public.conversations;
create policy "authenticated users can create conversations"
on public.conversations for insert to authenticated
with check (
  (auth.jwt() ->> 'email') = any(participant_emails)
  and created_by = auth.uid()
  and cardinality(participant_emails) between 2 and 256
  and cardinality(participant_names) = cardinality(participant_emails)
  and unread_count = 0
  and last_message in ('', 'Encrypted message')
  and (
    (is_group and group_admin_email = (auth.jwt() ->> 'email'))
    or (not is_group and cardinality(participant_emails) = 2 and group_admin_email is null)
  )
  and (group_photo is null or split_part(group_photo, '/', 1) = auth.uid()::text)
);

-- Old previews held readable message text; replace it with a neutral label
-- (those old messages were never encrypted, so they are not called that).
update public.conversations set last_message = 'Message'
where last_message not in ('', 'Encrypted message');

-- ---------------------------------------------------------------------------
-- Encrypted attachments are opaque bytes.
-- ---------------------------------------------------------------------------
update storage.buckets
set allowed_mime_types = array(
  select distinct unnest(coalesce(allowed_mime_types, '{}') || array['application/octet-stream'])
)
where id = 'uploads';

commit;
