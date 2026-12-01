-- Velochat v2 — migration 0017: communities, i.e. groups of public
-- channels (Phase 4).
--
-- A community is a public directory page: a handle, a title, an about
-- text and an ordered list of channels. Like channels it is NOT end-to-end
-- encrypted, and the API says so ("e2ee": false). It has one owner and no
-- member list: the server still keeps no record of who reads or follows
-- anything.
--
-- Rules:
--   * the community's owner adds a channel only if they also own that
--     channel, so nobody can list someone else's channel in their
--     community; a channel is in at most one community;
--   * the community's owner or the channel's owner can take a channel out;
--   * suspended channels do not show in a community; instance moderators
--     can suspend a whole community (audited);
--   * when the owner's account is deleted the community goes with it (its
--     channels stay, they belong to their own owners).

begin;

create table channels.communities (
  id             uuid primary key default gen_random_uuid(),
  handle         text not null unique check (handle ~ '^[a-z][a-z0-9_]{4,31}$'),
  title          text not null check (length(title) between 1 and 128),
  about          text not null default '' check (length(about) <= 1024),
  owner_id       uuid not null references identity.accounts(id) on delete cascade,
  created_at     timestamptz not null default now(),
  suspended_at   timestamptz,
  suspend_reason text check (suspend_reason in ('spam', 'violence', 'sexual_minors', 'illegal', 'harassment', 'other'))
);
create index on channels.communities (owner_id);

create table channels.community_channels (
  community_id  uuid not null references channels.communities(id) on delete cascade,
  channel_id    uuid not null unique references channels.channels(id) on delete cascade,
  added_at      timestamptz not null default now(),
  primary key (community_id, channel_id)
);

create function channels.community_limits(out owned integer, out channels_per_community integer)
language sql immutable set search_path = '' as $$ select 5, 50 $$;

-- Create a community owned by `acct`. 23505 if the handle is taken,
-- VL429 beyond the per-account limit.
create function channels.create_community(acct uuid, h text, t text, ab text)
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
  perform pg_advisory_xact_lock(hashtext('channels.create_community'), hashtext(acct::text));
  if (select count(*) from channels.communities where owner_id = acct)
       >= (select owned from channels.community_limits()) then
    raise exception 'community limit reached' using errcode = 'VL429';
  end if;
  insert into channels.communities (handle, title, about, owner_id)
    values (h, t, coalesce(ab, ''), acct)
    returning id into cid;
  return cid;
end;
$$;

create function channels.owns_community(acct uuid, comm uuid)
returns boolean
language sql
stable
set search_path = ''
as $$
  select exists (
    select 1 from channels.communities c
    where c.id = comm and c.owner_id = acct and c.suspended_at is null)
  and channels.active_account(acct);
$$;

-- The community's owner lists one of their own channels. False if the
-- caller does not own both, the channel is already in a community, or the
-- community is full.
create function channels.community_add_channel(acct uuid, comm uuid, chan uuid)
returns boolean
language plpgsql
volatile
set search_path = ''
as $$
begin
  if not channels.owns_community(acct, comm) or not channels.is_admin(acct, chan, true) then
    return false;
  end if;
  perform pg_advisory_xact_lock(hashtext('channels.community_add'), hashtext(comm::text));
  if (select count(*) from channels.community_channels where community_id = comm)
       >= (select channels_per_community from channels.community_limits()) then
    return false;
  end if;
  insert into channels.community_channels (community_id, channel_id) values (comm, chan)
    on conflict do nothing;
  return found;
end;
$$;

-- The community's owner or the channel's owner takes a channel out.
create function channels.community_remove_channel(acct uuid, comm uuid, chan uuid)
returns boolean
language plpgsql
volatile
set search_path = ''
as $$
begin
  if not (channels.owns_community(acct, comm) or channels.is_admin(acct, chan, true)) then
    return false;
  end if;
  delete from channels.community_channels where community_id = comm and channel_id = chan;
  return found;
end;
$$;

-- A community as readers see it; nothing for unknown or suspended ones.
create function channels.community_by_handle(h text)
returns table (id uuid, handle text, title text, about text, created_at timestamptz)
language sql
stable
set search_path = ''
as $$
  select c.id, c.handle, c.title, c.about, c.created_at
  from channels.communities c where c.handle = h and c.suspended_at is null;
$$;

-- The community's visible channels, in the order they were added.
create function channels.community_list(comm uuid)
returns table (id uuid, handle text, title text)
language sql
stable
set search_path = ''
as $$
  select ch.id, ch.handle, ch.title
  from channels.community_channels cc
  join channels.communities c on c.id = cc.community_id and c.suspended_at is null
  join channels.channels ch on ch.id = cc.channel_id and ch.suspended_at is null
  where cc.community_id = comm
  order by cc.added_at, ch.handle;
$$;

-- A moderator suspends a community (its channels are untouched). Audited.
-- False if it does not exist; 42501 for non-moderators.
create function channels.suspend_community(acct uuid, comm uuid, why text)
returns boolean
language plpgsql
volatile
security definer
set search_path = ''
as $$
begin
  if not channels.is_moderator(acct) then
    raise exception 'not a moderator' using errcode = '42501';
  end if;
  if coalesce(why, '') not in ('spam', 'violence', 'sexual_minors', 'illegal', 'harassment', 'other') then
    raise exception 'bad moderation reason' using errcode = '22023';
  end if;
  update channels.communities set suspended_at = now(), suspend_reason = why
    where id = comm and suspended_at is null;
  if not found then
    return false;
  end if;
  insert into audit.events (event_type, account_id)
    values ('channel.moderation.suspend_community', acct);
  return true;
end;
$$;

-- The export gains the communities the account owns.
create or replace function channels.export_for(acct uuid)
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
    'communities_owned', coalesce((
      select jsonb_agg(jsonb_build_object('id', m.id, 'handle', m.handle, 'title', m.title,
                                          'channels',
                                          (select count(*) from channels.community_channels cc
                                           where cc.community_id = m.id))
                       order by m.created_at)
      from channels.communities m where m.owner_id = acct), '[]'::jsonb),
    'reports_made', (select count(*) from channels.reports r where r.reporter_id = acct),
    'moderator', exists (select 1 from channels.moderators m where m.account_id = acct));
$$;

revoke all on channels.communities, channels.community_channels from public;
revoke all on function
  channels.community_limits(), channels.create_community(uuid, text, text, text),
  channels.owns_community(uuid, uuid), channels.community_add_channel(uuid, uuid, uuid),
  channels.community_remove_channel(uuid, uuid, uuid), channels.community_by_handle(text),
  channels.community_list(uuid), channels.suspend_community(uuid, uuid, text)
  from public;
-- channels_svc may not set suspended_at itself: only suspend_community
-- (security definer, moderators only) does.
grant select, insert, delete on channels.communities to channels_svc;
grant select, insert, delete on channels.community_channels to channels_svc;
grant execute on function
  channels.community_limits(), channels.create_community(uuid, text, text, text),
  channels.owns_community(uuid, uuid), channels.community_add_channel(uuid, uuid, uuid),
  channels.community_remove_channel(uuid, uuid, uuid), channels.community_by_handle(text),
  channels.community_list(uuid), channels.suspend_community(uuid, uuid, text)
  to channels_svc;

commit;
