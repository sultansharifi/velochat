-- Velochat v2 — migration 0016: public channels with moderation (Phase 4).
--
-- Channels are broadcast feeds: the channel's admins post, any signed-in
-- account reads. They are NOT end-to-end encrypted: the server stores the
-- posts in the clear so anyone can read them, and the API marks every
-- channel and post with "e2ee": false so the apps can say so. Private
-- conversations and groups never use these tables.
--
-- What is deliberately not stored:
--   * who reads or follows a channel (following is kept on the device);
--   * which admin wrote a post (a channel speaks as itself);
--   * report text: a report is a post id and a reason category.
--
-- Moderation: anyone signed in can report a post (once per post); instance
-- moderators (rows in channels.moderators, added by the operator only) see
-- open reports, remove posts and suspend channels. Every moderator action
-- is written to the hash-chained audit log. A channel's own admins can
-- delete their posts. A channel whose last owner is gone is deleted.

begin;

do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'channels_svc') then
    begin
      create role channels_svc nologin noinherit;
    exception when duplicate_object or unique_violation then
      null;
    end;
  end if;
end $$;

create schema channels;
revoke all on schema channels from public;

create table channels.channels (
  id            uuid primary key default gen_random_uuid(),
  handle        text not null unique check (handle ~ '^[a-z][a-z0-9_]{4,31}$'),
  title         text not null check (length(title) between 1 and 128),
  about         text not null default '' check (length(about) <= 1024),
  created_at    timestamptz not null default now(),
  suspended_at  timestamptz,
  suspend_reason text check (suspend_reason in ('spam', 'violence', 'sexual_minors', 'illegal', 'harassment', 'other'))
);

create table channels.admins (
  channel_id  uuid not null references channels.channels(id) on delete cascade,
  account_id  uuid not null references identity.accounts(id) on delete cascade,
  role        text not null check (role in ('owner', 'admin')),
  primary key (channel_id, account_id)
);
create index on channels.admins (account_id);

create table channels.posts (
  id          uuid primary key default gen_random_uuid(),
  channel_id  uuid not null references channels.channels(id) on delete cascade,
  body        text not null check (length(body) between 1 and 4096),
  created_at  timestamptz not null default now(),
  removed_at  timestamptz,
  remove_reason text check (remove_reason in ('admin', 'spam', 'violence', 'sexual_minors', 'illegal', 'harassment', 'other'))
);
create index on channels.posts (channel_id, created_at desc);

create table channels.reports (
  post_id      uuid not null references channels.posts(id) on delete cascade,
  reporter_id  uuid not null references identity.accounts(id) on delete cascade,
  reason       text not null check (reason in ('spam', 'violence', 'sexual_minors', 'illegal', 'harassment', 'other')),
  created_at   timestamptz not null default now(),
  resolved_at  timestamptz,
  primary key (post_id, reporter_id)
);
create index on channels.reports (reporter_id, created_at);

-- Instance moderators. Added and removed by the operator (migration owner)
-- only; channels_svc can read the table but never change it.
create table channels.moderators (
  account_id  uuid primary key references identity.accounts(id) on delete cascade,
  added_at    timestamptz not null default now()
);

-- A channel with no owner left (owner account deleted) is deleted.
create function channels.drop_ownerless()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if old.role = 'owner' and not exists (
       select 1 from channels.admins where channel_id = old.channel_id and role = 'owner') then
    delete from channels.channels where id = old.channel_id;
  end if;
  return null;
end;
$$;
create trigger admins_drop_ownerless after delete on channels.admins
for each row execute function channels.drop_ownerless();

create function channels.active_account(acct uuid)
returns boolean
language sql
stable
set search_path = ''
as $$
  select exists (select 1 from identity.accounts where id = acct and deleted_at is null);
$$;

create function channels.limits(out owned integer, out posts_per_day integer,
                                out reports_per_day integer, out admins integer)
language sql immutable set search_path = '' as $$ select 10, 200, 50, 20 $$;

-- Create a channel owned by `acct`. 23505 if the handle is taken,
-- VL429 beyond the per-account limit.
create function channels.create_channel(acct uuid, h text, t text, ab text)
returns uuid
language plpgsql
volatile
set search_path = ''
as $$
declare
  cid uuid;
begin
  if not channels.active_account(acct) then
    raise exception 'account not active' using errcode = '28000';
  end if;
  perform pg_advisory_xact_lock(hashtext('channels.create'), hashtext(acct::text));
  if (select count(*) from channels.admins where account_id = acct and role = 'owner')
       >= (select owned from channels.limits()) then
    raise exception 'channel limit reached' using errcode = 'VL429';
  end if;
  insert into channels.channels (handle, title, about) values (h, t, coalesce(ab, ''))
    returning id into cid;
  insert into channels.admins (channel_id, account_id, role) values (cid, acct, 'owner');
  return cid;
end;
$$;

create function channels.is_admin(acct uuid, cid uuid, need_owner boolean)
returns boolean
language sql
stable
set search_path = ''
as $$
  select exists (
    select 1 from channels.admins ad
    join identity.accounts a on a.id = ad.account_id and a.deleted_at is null
    where ad.channel_id = cid and ad.account_id = acct
      and (not need_owner or ad.role = 'owner'));
$$;

-- The owner adds or removes an admin (not another owner, not itself).
create function channels.set_admin(owner uuid, cid uuid, target uuid, make_admin boolean)
returns boolean
language plpgsql
volatile
set search_path = ''
as $$
begin
  if not channels.is_admin(owner, cid, true) or owner = target then
    return false;
  end if;
  if make_admin then
    if not channels.active_account(target)
       or (select count(*) from channels.admins where channel_id = cid)
            >= (select admins from channels.limits()) then
      return false;
    end if;
    insert into channels.admins (channel_id, account_id, role) values (cid, target, 'admin')
      on conflict do nothing;
  else
    delete from channels.admins where channel_id = cid and account_id = target and role = 'admin';
  end if;
  return true;
end;
$$;

-- An admin publishes. NULL if not an admin or the channel is suspended;
-- VL429 beyond the daily limit per channel.
create function channels.publish(acct uuid, cid uuid, b text)
returns uuid
language plpgsql
volatile
set search_path = ''
as $$
declare
  pid uuid;
begin
  if not channels.is_admin(acct, cid, false)
     or exists (select 1 from channels.channels where id = cid and suspended_at is not null) then
    return null;
  end if;
  perform pg_advisory_xact_lock(hashtext('channels.publish'), hashtext(cid::text));
  if (select count(*) from channels.posts
      where channel_id = cid and created_at > now() - interval '1 day')
       >= (select posts_per_day from channels.limits()) then
    raise exception 'post limit reached' using errcode = 'VL429';
  end if;
  insert into channels.posts (channel_id, body) values (cid, b) returning id into pid;
  return pid;
end;
$$;

-- An admin of the post's channel deletes it (hard delete).
create function channels.delete_post(acct uuid, pid uuid)
returns boolean
language plpgsql
volatile
set search_path = ''
as $$
declare
  cid uuid;
begin
  select channel_id into cid from channels.posts where id = pid;
  if cid is null or not channels.is_admin(acct, cid, false) then
    return false;
  end if;
  delete from channels.posts where id = pid;
  return true;
end;
$$;

-- A channel as readers see it; nothing for unknown or suspended channels.
create function channels.channel_by_handle(h text)
returns table (id uuid, handle text, title text, about text, created_at timestamptz)
language sql
stable
set search_path = ''
as $$
  select c.id, c.handle, c.title, c.about, c.created_at
  from channels.channels c where c.handle = h and c.suspended_at is null;
$$;

-- Newest posts first, before `before` (keyset pagination), at most 100.
create function channels.read_posts(cid uuid, before timestamptz, lim integer)
returns table (id uuid, body text, created_at timestamptz)
language sql
stable
set search_path = ''
as $$
  select p.id, p.body, p.created_at
  from channels.posts p
  join channels.channels c on c.id = p.channel_id and c.suspended_at is null
  where p.channel_id = cid and p.removed_at is null
    and (before is null or p.created_at < before)
  order by p.created_at desc, p.id desc
  limit least(greatest(lim, 1), 100);
$$;

-- Report a visible post. False for unknown or removed posts or a repeat
-- report; VL429 beyond the daily limit per reporter.
create function channels.report(acct uuid, pid uuid, why text)
returns boolean
language plpgsql
volatile
set search_path = ''
as $$
begin
  if not channels.active_account(acct) then
    return false;
  end if;
  if not exists (
       select 1 from channels.posts p join channels.channels c on c.id = p.channel_id
       where p.id = pid and p.removed_at is null and c.suspended_at is null) then
    return false;
  end if;
  if (select count(*) from channels.reports
      where reporter_id = acct and created_at > now() - interval '1 day')
       >= (select reports_per_day from channels.limits()) then
    raise exception 'report limit reached' using errcode = 'VL429';
  end if;
  insert into channels.reports (post_id, reporter_id, reason) values (pid, acct, why)
    on conflict do nothing;
  return found;
end;
$$;

create function channels.is_moderator(acct uuid)
returns boolean
language sql
stable
set search_path = ''
as $$
  select exists (
    select 1 from channels.moderators m
    join identity.accounts a on a.id = m.account_id and a.deleted_at is null
    where m.account_id = acct);
$$;

-- Open reports, one row per post, most reported first. Reporters are not
-- shown to moderators. Raises 42501 for non-moderators.
create function channels.mod_queue(acct uuid, lim integer)
returns table (post_id uuid, channel_id uuid, handle text, body text,
               reports bigint, reasons text[], first_reported timestamptz)
language plpgsql
stable
set search_path = ''
as $$
begin
  if not channels.is_moderator(acct) then
    raise exception 'not a moderator' using errcode = '42501';
  end if;
  return query
    select p.id, c.id, c.handle, p.body, count(*),
           array_agg(distinct r.reason order by r.reason), min(r.created_at)
    from channels.reports r
    join channels.posts p on p.id = r.post_id and p.removed_at is null
    join channels.channels c on c.id = p.channel_id
    where r.resolved_at is null
    group by p.id, c.id, c.handle, p.body
    order by count(*) desc, min(r.created_at)
    limit least(greatest(lim, 1), 100);
end;
$$;

-- Moderator decisions; each is audited with the moderator's account id.
-- action: 'remove' (hide the post), 'dismiss' (keep it), 'suspend' (hide
-- the whole channel). Returns false if the target does not exist.
create function channels.moderate(acct uuid, pid uuid, action text, why text)
returns boolean
language plpgsql
volatile
security definer
set search_path = ''
as $$
declare
  cid uuid;
begin
  if not channels.is_moderator(acct) then
    raise exception 'not a moderator' using errcode = '42501';
  end if;
  if action not in ('remove', 'dismiss', 'suspend')
     or (action <> 'dismiss' and coalesce(why, '') not in ('spam', 'violence', 'sexual_minors', 'illegal', 'harassment', 'other')) then
    raise exception 'bad moderation action' using errcode = '22023';
  end if;
  select channel_id into cid from channels.posts where id = pid;
  if cid is null then
    return false;
  end if;
  if action = 'remove' then
    update channels.posts set removed_at = now(), remove_reason = why where id = pid;
  elsif action = 'suspend' then
    update channels.posts set removed_at = now(), remove_reason = why where id = pid;
    update channels.channels set suspended_at = now(), suspend_reason = why where id = cid;
  end if;
  update channels.reports set resolved_at = now() where post_id = pid and resolved_at is null;
  insert into audit.events (event_type, account_id)
    values ('channel.moderation.' || action, acct);
  return true;
end;
$$;

-- What the account administers, for its data export.
create function channels.export_for(acct uuid)
returns jsonb
language sql
stable
security definer
set search_path = ''
as $$
  select jsonb_build_object(
    'administered', coalesce((
      select jsonb_agg(jsonb_build_object('id', c.id, 'handle', c.handle, 'title', c.title,
                                          'role', ad.role, 'posts',
                                          (select count(*) from channels.posts p where p.channel_id = c.id))
                       order by c.created_at)
      from channels.admins ad join channels.channels c on c.id = ad.channel_id
      where ad.account_id = acct), '[]'::jsonb),
    'reports_made', (select count(*) from channels.reports r where r.reporter_id = acct),
    'moderator', exists (select 1 from channels.moderators m where m.account_id = acct));
$$;

revoke all on all tables in schema channels from public;
revoke all on all functions in schema channels from public;
grant usage on schema channels to channels_svc;
grant usage on schema identity to channels_svc;
grant select (id, deleted_at) on identity.accounts to channels_svc;
grant select, insert, update, delete on channels.channels, channels.admins, channels.posts,
  channels.reports to channels_svc;
grant select on channels.moderators to channels_svc;
grant execute on function
  channels.active_account(uuid), channels.limits(), channels.create_channel(uuid, text, text, text),
  channels.is_admin(uuid, uuid, boolean), channels.set_admin(uuid, uuid, uuid, boolean),
  channels.publish(uuid, uuid, text), channels.delete_post(uuid, uuid),
  channels.channel_by_handle(text), channels.read_posts(uuid, timestamptz, integer),
  channels.report(uuid, uuid, text), channels.is_moderator(uuid),
  channels.mod_queue(uuid, integer), channels.moderate(uuid, uuid, text, text),
  channels.export_for(uuid)
  to channels_svc;
-- The account API (auth_svc) adds the channel part to the data export.
grant usage on schema channels to auth_svc;
grant execute on function channels.export_for(uuid) to auth_svc;

commit;
