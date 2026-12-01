-- Velochat v2 — migration 0014: username discovery with anti-scraping
-- limits (Phase 3, SR-V04, threat L2).
--
-- A signed-in account can resolve an exact username to an account id, and
-- nothing else: no prefix or fuzzy search, no listing, no profile (the
-- profile is readable only with the profile key, shared end to end).
--
-- Every lookup counts, found or not, so probing for names costs as much as
-- finding them: 30 per rolling hour window and 100 per day per account.
-- Over the limit the function raises SQLSTATE VL429 and nothing is
-- counted. Together with the per-IP rate limit and passkey sign-up, this
-- bounds what one account (or a farm of them) can enumerate.

begin;

create table identity.lookup_quota (
  account_id  uuid primary key references identity.accounts(id) on delete cascade,
  hour_start  timestamptz not null,
  hour_count  integer not null check (hour_count >= 0),
  day_start   timestamptz not null,
  day_count   integer not null check (day_count >= 0)
);

create function identity.lookup_limits(out per_hour integer, out per_day integer)
language sql immutable set search_path = '' as $$ select 30, 100 $$;

create function identity.lookup_username(requester uuid, uname text)
returns uuid
language plpgsql
volatile
set search_path = ''
as $$
declare
  q identity.lookup_quota;
  lim record;
  found uuid;
begin
  select * into lim from identity.lookup_limits();
  insert into identity.lookup_quota (account_id, hour_start, hour_count, day_start, day_count)
    values (requester, now(), 0, now(), 0)
    on conflict (account_id) do nothing;
  select * into q from identity.lookup_quota where account_id = requester for update;
  if q.hour_start <= now() - interval '1 hour' then
    q.hour_start := now();
    q.hour_count := 0;
  end if;
  if q.day_start <= now() - interval '1 day' then
    q.day_start := now();
    q.day_count := 0;
  end if;
  if q.hour_count >= lim.per_hour or q.day_count >= lim.per_day then
    raise exception 'username lookup limit reached' using errcode = 'VL429';
  end if;
  update identity.lookup_quota
    set hour_start = q.hour_start, hour_count = q.hour_count + 1,
        day_start = q.day_start, day_count = q.day_count + 1
    where account_id = requester;
  select a.id into found from identity.accounts a
    where a.username = uname and a.deleted_at is null;
  return found;
end;
$$;

revoke all on function identity.lookup_limits(), identity.lookup_username(uuid, text) from public;
grant usage on schema identity to auth_svc;
grant select, insert, update on identity.lookup_quota to auth_svc;
grant execute on function identity.lookup_limits(), identity.lookup_username(uuid, text) to auth_svc;

commit;
