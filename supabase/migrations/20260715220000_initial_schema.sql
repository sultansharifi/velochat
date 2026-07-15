-- Velochat independent Supabase backend
create extension if not exists pgcrypto with schema extensions;

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text not null unique,
  full_name text,
  display_name text,
  profile_photo text,
  bio text,
  profile_setup_done boolean not null default false,
  deleted boolean not null default false,
  created_date timestamptz not null default now(),
  updated_date timestamptz not null default now()
);

-- The app's secondary lock password is isolated and hashed server-side.
create table public.profile_secrets (
  id uuid primary key references auth.users(id) on delete cascade,
  app_password_hash text not null,
  updated_date timestamptz not null default now()
);

create table public.conversations (
  id uuid primary key default gen_random_uuid(),
  participant_emails text[] not null default '{}',
  participant_names text[] not null default '{}',
  is_group boolean not null default false,
  group_name text,
  group_photo text,
  group_admin_email text,
  invite_link text unique,
  last_message text not null default '',
  last_message_time timestamptz not null default now(),
  last_sender_email text,
  unread_count integer not null default 0,
  created_by uuid references auth.users(id) on delete set null default auth.uid(),
  created_date timestamptz not null default now(),
  updated_date timestamptz not null default now()
);

create table public.messages (
  id uuid primary key default gen_random_uuid(),
  conversation_id uuid not null references public.conversations(id) on delete cascade,
  sender_email text not null default coalesce(auth.jwt() ->> 'email', ''),
  sender_name text,
  content text not null default '',
  message_type text not null default 'text' check (message_type in ('text', 'image', 'video', 'audio')),
  file_url text,
  read_by text[] not null default '{}',
  created_by uuid references auth.users(id) on delete set null default auth.uid(),
  created_date timestamptz not null default now(),
  updated_date timestamptz not null default now()
);

create table public.stories (
  id uuid primary key default gen_random_uuid(),
  user_email text not null default coalesce(auth.jwt() ->> 'email', ''),
  user_name text,
  user_photo text,
  file_url text not null,
  media_type text not null check (media_type in ('image', 'video')),
  caption text,
  viewed_by text[] not null default '{}',
  expires_at timestamptz not null default (now() + interval '24 hours'),
  created_by uuid references auth.users(id) on delete cascade default auth.uid(),
  created_date timestamptz not null default now(),
  updated_date timestamptz not null default now()
);

create table public.calls (
  id uuid primary key default gen_random_uuid(),
  signal_id uuid unique,
  caller_email text not null,
  callee_email text not null,
  caller_name text,
  callee_name text,
  call_type text not null check (call_type in ('voice', 'video')),
  status text not null default 'completed',
  duration_seconds integer not null default 0,
  created_by uuid references auth.users(id) on delete set null default auth.uid(),
  created_date timestamptz not null default now(),
  updated_date timestamptz not null default now()
);

create table public.call_signals (
  id uuid primary key default gen_random_uuid(),
  caller_email text not null,
  callee_email text not null,
  caller_name text,
  callee_name text,
  call_type text not null check (call_type in ('voice', 'video')),
  status text not null default 'pending',
  offer_sdp text,
  answer_sdp text,
  caller_ice text,
  callee_ice text,
  started_at timestamptz,
  ended_at timestamptz,
  created_by uuid references auth.users(id) on delete cascade default auth.uid(),
  created_date timestamptz not null default now(),
  updated_date timestamptz not null default now()
);

alter table public.calls
  add constraint calls_signal_id_fkey
  foreign key (signal_id) references public.call_signals(id) on delete set null;

create index conversations_participants_idx on public.conversations using gin (participant_emails);
create index conversations_last_message_idx on public.conversations (last_message_time desc);
create index messages_conversation_created_idx on public.messages (conversation_id, created_date);
create index stories_expires_idx on public.stories (expires_at desc);
create index calls_participants_idx on public.calls (caller_email, callee_email, created_date desc);
create index call_signals_participants_idx on public.call_signals (caller_email, callee_email, status);

create or replace function public.set_updated_date()
returns trigger
language plpgsql
security invoker
set search_path = ''
as $$
begin
  new.updated_date = now();
  return new;
end;
$$;

create trigger profiles_set_updated before update on public.profiles for each row execute function public.set_updated_date();
create trigger profile_secrets_set_updated before update on public.profile_secrets for each row execute function public.set_updated_date();
create trigger conversations_set_updated before update on public.conversations for each row execute function public.set_updated_date();
create trigger messages_set_updated before update on public.messages for each row execute function public.set_updated_date();
create trigger stories_set_updated before update on public.stories for each row execute function public.set_updated_date();
create trigger calls_set_updated before update on public.calls for each row execute function public.set_updated_date();
create trigger call_signals_set_updated before update on public.call_signals for each row execute function public.set_updated_date();

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer set search_path = ''
as $$
begin
  insert into public.profiles (id, email, full_name)
  values (new.id, new.email, new.raw_user_meta_data ->> 'full_name');
  return new;
end;
$$;

create trigger on_auth_user_created
after insert on auth.users
for each row execute function public.handle_new_user();

create or replace function public.handle_call_signal_status()
returns trigger
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if new.status = 'active' and old.status is distinct from 'active' then
    new.started_at = now();
  end if;

  if new.status in ('ended', 'rejected')
    and old.status not in ('ended', 'rejected') then
    new.ended_at = now();
    insert into public.calls (
      signal_id,
      caller_email,
      callee_email,
      caller_name,
      callee_name,
      call_type,
      status,
      duration_seconds
    )
    values (
      new.id,
      new.caller_email,
      new.callee_email,
      new.caller_name,
      new.callee_name,
      new.call_type,
      case when old.status = 'active' then 'completed' else 'missed' end,
      case
        when old.status = 'active'
          then greatest(0, extract(epoch from (now() - coalesce(old.started_at, old.created_date)))::integer)
        else 0
      end
    )
    on conflict (signal_id) do nothing;
  end if;

  return new;
end;
$$;

create trigger call_signal_status
before update of status on public.call_signals
for each row execute function public.handle_call_signal_status();

create or replace function public.set_app_password(password text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if auth.uid() is null or length(password) < 4 then
    raise exception 'A password of at least 4 characters is required';
  end if;

  insert into public.profile_secrets (id, app_password_hash)
  values (auth.uid(), extensions.crypt(password, extensions.gen_salt('bf')))
  on conflict (id) do update
    set app_password_hash = excluded.app_password_hash,
        updated_date = now();
end;
$$;

create or replace function public.verify_app_password(password text)
returns boolean
language sql
security definer
set search_path = ''
stable
as $$
  select exists (
    select 1
    from public.profile_secrets
    where id = auth.uid()
      and app_password_hash = extensions.crypt(password, app_password_hash)
  );
$$;

create or replace function public.mark_story_viewed(story_id uuid)
returns void
language sql
security definer
set search_path = ''
as $$
  update public.stories
  set viewed_by = array_append(viewed_by, auth.jwt() ->> 'email')
  where id = story_id
    and expires_at > now()
    and not ((auth.jwt() ->> 'email') = any(viewed_by));
$$;

revoke all on public.profile_secrets from anon, authenticated;
grant execute on function public.set_app_password(text) to authenticated;
grant execute on function public.verify_app_password(text) to authenticated;
grant execute on function public.mark_story_viewed(uuid) to authenticated;

alter table public.profiles enable row level security;
alter table public.profile_secrets enable row level security;
alter table public.conversations enable row level security;
alter table public.messages enable row level security;
alter table public.stories enable row level security;
alter table public.calls enable row level security;
alter table public.call_signals enable row level security;

create policy "authenticated users can find profiles"
on public.profiles for select to authenticated using (deleted = false or id = auth.uid());
create policy "users can update their profile"
on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());
revoke update on public.profiles from authenticated;
grant update (display_name, profile_photo, bio, profile_setup_done, deleted) on public.profiles to authenticated;

create policy "participants can read conversations"
on public.conversations for select to authenticated
using ((auth.jwt() ->> 'email') = any(participant_emails));
create policy "authenticated users can create conversations"
on public.conversations for insert to authenticated
with check ((auth.jwt() ->> 'email') = any(participant_emails));
create policy "participants can update conversations"
on public.conversations for update to authenticated
using ((auth.jwt() ->> 'email') = any(participant_emails))
with check ((auth.jwt() ->> 'email') = any(participant_emails));
create policy "participants can delete conversations"
on public.conversations for delete to authenticated
using ((auth.jwt() ->> 'email') = any(participant_emails));

create policy "participants can read messages"
on public.messages for select to authenticated
using (exists (
  select 1 from public.conversations c
  where c.id = conversation_id and (auth.jwt() ->> 'email') = any(c.participant_emails)
));
create policy "participants can create messages"
on public.messages for insert to authenticated
with check (
  sender_email = (auth.jwt() ->> 'email') and exists (
    select 1 from public.conversations c
    where c.id = conversation_id and (auth.jwt() ->> 'email') = any(c.participant_emails)
  )
);
create policy "participants can update messages"
on public.messages for update to authenticated
using (exists (
  select 1 from public.conversations c
  where c.id = conversation_id and (auth.jwt() ->> 'email') = any(c.participant_emails)
));
create policy "senders can delete messages"
on public.messages for delete to authenticated using (sender_email = (auth.jwt() ->> 'email'));

create policy "authenticated users can read active stories"
on public.stories for select to authenticated using (expires_at > now());
create policy "users can create their stories"
on public.stories for insert to authenticated with check (user_email = (auth.jwt() ->> 'email'));
create policy "users can update their stories"
on public.stories for update to authenticated
using (user_email = (auth.jwt() ->> 'email'))
with check (user_email = (auth.jwt() ->> 'email'));
create policy "users can delete their stories"
on public.stories for delete to authenticated using (user_email = (auth.jwt() ->> 'email'));

create policy "participants can read calls"
on public.calls for select to authenticated
using ((auth.jwt() ->> 'email') in (caller_email, callee_email));
create policy "participants can create calls"
on public.calls for insert to authenticated
with check ((auth.jwt() ->> 'email') in (caller_email, callee_email));
create policy "participants can update calls"
on public.calls for update to authenticated
using ((auth.jwt() ->> 'email') in (caller_email, callee_email));

create policy "participants can read call signals"
on public.call_signals for select to authenticated
using ((auth.jwt() ->> 'email') in (caller_email, callee_email));
create policy "callers can create call signals"
on public.call_signals for insert to authenticated
with check (caller_email = (auth.jwt() ->> 'email'));
create policy "participants can update call signals"
on public.call_signals for update to authenticated
using ((auth.jwt() ->> 'email') in (caller_email, callee_email))
with check ((auth.jwt() ->> 'email') in (caller_email, callee_email));
create policy "participants can delete call signals"
on public.call_signals for delete to authenticated
using ((auth.jwt() ->> 'email') in (caller_email, callee_email));

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'uploads',
  'uploads',
  true,
  52428800,
  array['image/jpeg', 'image/png', 'image/webp', 'image/gif', 'video/mp4', 'video/webm', 'video/quicktime', 'audio/webm']
)
on conflict (id) do nothing;

create policy "public can view uploaded media"
on storage.objects for select to public using (bucket_id = 'uploads');
create policy "users can upload to their folder"
on storage.objects for insert to authenticated
with check (bucket_id = 'uploads' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "users can update their uploads"
on storage.objects for update to authenticated
using (bucket_id = 'uploads' and owner_id = auth.uid()::text);
create policy "users can delete their uploads"
on storage.objects for delete to authenticated
using (bucket_id = 'uploads' and owner_id = auth.uid()::text);

alter publication supabase_realtime add table public.conversations;
alter publication supabase_realtime add table public.messages;
alter publication supabase_realtime add table public.stories;
alter publication supabase_realtime add table public.calls;
alter publication supabase_realtime add table public.call_signals;
