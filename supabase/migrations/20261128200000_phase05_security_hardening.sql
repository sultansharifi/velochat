-- Phase 0.5 security hardening for the legacy Velochat schema.
-- Fixes the authorization findings in docs/security/00_CURRENT_STATE_AUDIT.md
-- (F-02 .. F-12). It does NOT add end-to-end encryption: messages remain
-- readable by the server operator until the v2 rebuild.

-- Stop with a clear message if the base schema has not been applied.
do $$
begin
  if to_regclass('public.conversations') is null then
    raise exception 'Base schema missing: run supabase/migrations/20260715220000_initial_schema.sql first, in this same Supabase project.';
  end if;
end $$;

-- ---------------------------------------------------------------------------
-- Helpers (security definer so policies don't recurse through RLS)
-- ---------------------------------------------------------------------------
create or replace function public.current_email()
returns text
language sql
stable
set search_path = ''
as $$
  select lower(coalesce(auth.jwt() ->> 'email', ''));
$$;

create or replace function public.shares_conversation_with_email(other_email text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.conversations c
    where public.current_email() = any(c.participant_emails)
      and lower(other_email) = any(c.participant_emails)
  );
$$;

create or replace function public.shares_conversation_with_user(other_user uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.profiles p
    join public.conversations c on p.email = any(c.participant_emails)
    where p.id = other_user
      and public.current_email() = any(c.participant_emails)
  );
$$;

revoke all on function public.shares_conversation_with_email(text) from public, anon;
revoke all on function public.shares_conversation_with_user(uuid) from public, anon;
grant execute on function public.current_email() to authenticated;
grant execute on function public.shares_conversation_with_email(text) to authenticated;
grant execute on function public.shares_conversation_with_user(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- F-02: messages can no longer be edited by anyone; only the sender deletes.
-- New media references must point at the sender's own folder in the bucket
-- (blocks tracking URLs pointing at third-party hosts, F-11).
-- ---------------------------------------------------------------------------
drop policy if exists "participants can update messages" on public.messages;
revoke update on public.messages from authenticated;

drop policy if exists "participants can create messages" on public.messages;
create policy "participants can create messages"
on public.messages for insert to authenticated
with check (
  sender_email = (auth.jwt() ->> 'email')
  and created_by = auth.uid()
  and (file_url is null or split_part(file_url, '/', 1) = auth.uid()::text)
  and exists (
    select 1 from public.conversations c
    where c.id = conversation_id and (auth.jwt() ->> 'email') = any(c.participant_emails)
  )
);

-- ---------------------------------------------------------------------------
-- F-03 / F-04 / F-09: conversations
--   * members may only bump the "last message" columns, as themselves
--   * membership, admin, name and photo are immutable from the client
--   * nobody can delete a conversation for everyone from the client
--   * creators must be themselves and the admin of groups they create
-- ---------------------------------------------------------------------------
drop policy if exists "participants can update conversations" on public.conversations;
revoke update on public.conversations from authenticated;
grant update (last_message, last_message_time, last_sender_email) on public.conversations to authenticated;
create policy "participants can update last message"
on public.conversations for update to authenticated
using ((auth.jwt() ->> 'email') = any(participant_emails))
with check (
  (auth.jwt() ->> 'email') = any(participant_emails)
  and last_sender_email = (auth.jwt() ->> 'email')
);

drop policy if exists "participants can delete conversations" on public.conversations;
revoke delete on public.conversations from authenticated;

drop policy if exists "authenticated users can create conversations" on public.conversations;
create policy "authenticated users can create conversations"
on public.conversations for insert to authenticated
with check (
  (auth.jwt() ->> 'email') = any(participant_emails)
  and created_by = auth.uid()
  and cardinality(participant_emails) between 2 and 256
  and cardinality(participant_names) = cardinality(participant_emails)
  and unread_count = 0
  and (
    (is_group and group_admin_email = (auth.jwt() ->> 'email'))
    or (not is_group and cardinality(participant_emails) = 2 and group_admin_email is null)
  )
  and (group_photo is null or split_part(group_photo, '/', 1) = auth.uid()::text)
);

-- ---------------------------------------------------------------------------
-- F-06: profiles visible only to yourself and people you share a chat with.
-- Exact-email lookup for starting a chat goes through a rate-limited RPC.
-- ---------------------------------------------------------------------------
drop policy if exists "authenticated users can find profiles" on public.profiles;
create policy "users see own and contacts' profiles"
on public.profiles for select to authenticated
using (
  id = auth.uid()
  or (deleted = false and public.shares_conversation_with_email(email))
);

create table if not exists public.profile_lookups (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);
create index if not exists profile_lookups_user_time_idx on public.profile_lookups (user_id, created_at desc);
alter table public.profile_lookups enable row level security;
revoke all on public.profile_lookups from anon, authenticated;

create or replace function public.find_profile_by_email(target text)
returns table (display_name text, full_name text, profile_photo text)
language plpgsql
security definer
set search_path = ''
as $$
begin
  if auth.uid() is null then
    raise exception 'Not authenticated';
  end if;
  if (select count(*) from public.profile_lookups
      where user_id = auth.uid() and created_at > now() - interval '1 hour') >= 30 then
    raise exception 'Too many lookups, try again later';
  end if;
  insert into public.profile_lookups (user_id) values (auth.uid());
  delete from public.profile_lookups where created_at < now() - interval '1 day';

  return query
    select p.display_name, p.full_name, p.profile_photo
    from public.profiles p
    where p.email = lower(trim(target)) and p.deleted = false
    limit 1;
end;
$$;
revoke all on function public.find_profile_by_email(text) from public, anon;
grant execute on function public.find_profile_by_email(text) to authenticated;

-- ---------------------------------------------------------------------------
-- F-08: stories visible only to the author and people sharing a chat with them.
-- ---------------------------------------------------------------------------
drop policy if exists "authenticated users can read active stories" on public.stories;
create policy "contacts can read active stories"
on public.stories for select to authenticated
using (
  expires_at > now()
  and (user_email = (auth.jwt() ->> 'email') or public.shares_conversation_with_email(user_email))
);

drop policy if exists "users can create their stories" on public.stories;
create policy "users can create their stories"
on public.stories for insert to authenticated
with check (
  user_email = (auth.jwt() ->> 'email')
  and created_by = auth.uid()
  and split_part(file_url, '/', 1) = auth.uid()::text
);

create or replace function public.mark_story_viewed(story_id uuid)
returns void
language sql
security definer
set search_path = ''
as $$
  update public.stories s
  set viewed_by = array_append(s.viewed_by, auth.jwt() ->> 'email')
  where s.id = story_id
    and s.expires_at > now()
    and not ((auth.jwt() ->> 'email') = any(s.viewed_by))
    and (s.user_email = (auth.jwt() ->> 'email') or public.shares_conversation_with_email(s.user_email));
$$;

-- ---------------------------------------------------------------------------
-- F-10: call history is written only by the trigger; signal rows have
-- immutable identity columns and role-specific writable fields.
-- ---------------------------------------------------------------------------
drop policy if exists "participants can create calls" on public.calls;
drop policy if exists "participants can update calls" on public.calls;
revoke insert, update, delete on public.calls from authenticated;

-- The trigger now runs as owner so it can write call history for both users.
alter function public.handle_call_signal_status() security definer;

drop policy if exists "participants can delete call signals" on public.call_signals;
revoke delete on public.call_signals from authenticated;
revoke update on public.call_signals from authenticated;
grant update (status, answer_sdp, caller_ice, callee_ice) on public.call_signals to authenticated;

drop policy if exists "callers can create call signals" on public.call_signals;
create policy "callers can create call signals"
on public.call_signals for insert to authenticated
with check (
  caller_email = (auth.jwt() ->> 'email')
  and created_by = auth.uid()
  and status = 'pending'
  and answer_sdp is null
  and callee_ice is null
  and public.shares_conversation_with_email(callee_email)
);

create or replace function public.guard_call_signal_update()
returns trigger
language plpgsql
set search_path = ''
as $$
declare
  me text := auth.jwt() ->> 'email';
begin
  if me is null then
    return new; -- service role / maintenance
  end if;
  if new.answer_sdp is distinct from old.answer_sdp or new.callee_ice is distinct from old.callee_ice then
    if me <> old.callee_email then
      raise exception 'Only the callee can answer';
    end if;
  end if;
  if new.caller_ice is distinct from old.caller_ice and me <> old.caller_email then
    raise exception 'Only the caller can set caller ICE';
  end if;
  if new.status is distinct from old.status then
    if old.status in ('ended', 'rejected') then
      raise exception 'Call already finished';
    end if;
    if new.status not in ('active', 'ended', 'rejected') then
      raise exception 'Invalid call status';
    end if;
    if new.status in ('active', 'rejected') and me <> old.callee_email then
      raise exception 'Only the callee can accept or reject';
    end if;
  end if;
  return new;
end;
$$;

drop trigger if exists call_signals_guard on public.call_signals;
create trigger call_signals_guard
before update on public.call_signals
for each row execute function public.guard_call_signal_update();

-- ---------------------------------------------------------------------------
-- F-12: app password — longer minimum and attempt limiting with lockout.
-- ---------------------------------------------------------------------------
alter table public.profile_secrets
  add column if not exists failed_attempts integer not null default 0,
  add column if not exists locked_until timestamptz;

create or replace function public.set_app_password(password text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if auth.uid() is null or length(password) < 6 then
    raise exception 'A password of at least 6 characters is required';
  end if;

  insert into public.profile_secrets (id, app_password_hash)
  values (auth.uid(), extensions.crypt(password, extensions.gen_salt('bf', 12)))
  on conflict (id) do update
    set app_password_hash = excluded.app_password_hash,
        failed_attempts = 0,
        locked_until = null,
        updated_date = now();
end;
$$;

create or replace function public.verify_app_password(password text)
returns boolean
language plpgsql
volatile
security definer
set search_path = ''
as $$
declare
  rec public.profile_secrets%rowtype;
begin
  select * into rec from public.profile_secrets where id = auth.uid() for update;
  if not found then
    return false;
  end if;
  if rec.locked_until is not null and rec.locked_until > now() then
    raise exception 'Too many attempts. Try again later.';
  end if;
  if rec.app_password_hash = extensions.crypt(password, rec.app_password_hash) then
    update public.profile_secrets set failed_attempts = 0, locked_until = null where id = rec.id;
    return true;
  end if;
  update public.profile_secrets
    set failed_attempts = rec.failed_attempts + 1,
        locked_until = case
          when rec.failed_attempts + 1 >= 5
            then now() + make_interval(mins => 15 * power(2, least(rec.failed_attempts + 1 - 5, 6))::int)
          else null
        end
    where id = rec.id;
  return false;
end;
$$;

-- ---------------------------------------------------------------------------
-- F-05: private media bucket. Objects are readable by their owner and by
-- people who share a conversation with the owner; never anonymously.
-- Clients request short-lived signed URLs (src/lib/media.jsx).
-- ---------------------------------------------------------------------------
update storage.buckets set public = false where id = 'uploads';

drop policy if exists "public can view uploaded media" on storage.objects;
create policy "owners and contacts can read media"
on storage.objects for select to authenticated
using (
  bucket_id = 'uploads'
  and (
    owner_id = auth.uid()::text
    or public.shares_conversation_with_user(nullif(owner_id, '')::uuid)
  )
);
