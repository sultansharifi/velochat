-- Velochat v2 — migration 0010: MLS group delivery and commit ordering.
--
-- MLS needs every member to apply the same commits in the same order. The
-- server orders them per group with an epoch counter: a commit is accepted
-- only for the current epoch, so two members committing at once cannot fork
-- the group; the loser processes the winner's commit and retries.
--
-- The server keeps no member list. Writes to a group are authorised by a
-- token that every member derives from the MLS exporter secret of the
-- current epoch; the server stores only its SHA-256. A commit presents the
-- current token and the hash of the next epoch's token. A removed member
-- does not learn the next epoch's secret, so its old token stops working at
-- the removal commit (it is told "stale" for one epoch, and nothing is
-- stored). Group ids are random, chosen by the creating client.

begin;

create table delivery.groups (
  group_id    bytea primary key check (octet_length(group_id) between 16 and 64),
  epoch       bigint not null default 0 check (epoch >= 0),
  token_hash  bytea not null check (octet_length(token_hash) = 32),
  -- Previous epoch's token hash, so a member who lost a commit race is told
  -- "stale" (and syncs) instead of "denied". It never authorises a write.
  prev_token_hash bytea check (octet_length(prev_token_hash) = 32),
  updated_at  timestamptz not null default now()
);
grant select, insert, update on delivery.groups to delivery_svc;

create function delivery.create_group(gid bytea, token_hash bytea)
returns void
language sql
volatile
set search_path = ''
as $$
  insert into delivery.groups (group_id, token_hash) values (gid, token_hash);
$$;

-- Authorise a write to the group. For an application message
-- (commit_epoch null) the token must match the current epoch. For a commit,
-- commit_epoch must equal the current epoch too; then the epoch advances and
-- next_hash becomes the token hash. Returns (accepted, epoch). A commit for
-- an old epoch, or any write with the previous epoch's token, returns
-- (false, current epoch) and changes nothing.
create function delivery.group_authorize(
  gid bytea, presented_hash bytea, commit_epoch bigint, next_hash bytea)
returns table (accepted boolean, epoch bigint)
language plpgsql
volatile
set search_path = ''
as $$
declare
  g record;
begin
  select x.epoch, x.token_hash, x.prev_token_hash into g
    from delivery.groups x where x.group_id = gid for update;
  if not found or presented_hash is null then
    raise exception 'group access denied' using errcode = '28000';
  end if;
  if g.token_hash <> presented_hash then
    if g.prev_token_hash = presented_hash then
      accepted := false; epoch := g.epoch;
      return next;
      return;
    end if;
    raise exception 'group access denied' using errcode = '28000';
  end if;
  if commit_epoch is null then
    if next_hash is not null then
      raise exception 'next token only with a commit' using errcode = '22023';
    end if;
    accepted := true; epoch := g.epoch;
    return next;
    return;
  end if;
  if next_hash is null or octet_length(next_hash) <> 32 then
    raise exception 'commit needs the next token hash' using errcode = '22023';
  end if;
  if commit_epoch <> g.epoch then
    accepted := false; epoch := g.epoch;
    return next;
    return;
  end if;
  update delivery.groups x
    set epoch = x.epoch + 1, prev_token_hash = x.token_hash, token_hash = next_hash, updated_at = now()
    where x.group_id = gid;
  accepted := true; epoch := g.epoch + 1;
  return next;
end;
$$;

revoke all on function delivery.create_group(bytea, bytea),
  delivery.group_authorize(bytea, bytea, bigint, bytea) from public;
grant execute on function delivery.create_group(bytea, bytea),
  delivery.group_authorize(bytea, bytea, bigint, bytea) to delivery_svc;

commit;
