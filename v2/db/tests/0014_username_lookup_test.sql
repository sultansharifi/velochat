-- Tests for migration 0014 (username lookup limits). New fixtures:
-- searcher ...c00, target ...c10 (username 'carla_found'), deleted
-- account ...c20, second searcher ...c30.
\set ON_ERROR_STOP 1
set client_min_messages = notice;

insert into identity.accounts (id, username, deleted_at) values
  ('00000000-0000-0000-0000-000000000c00', 'sam_searcher', null),
  ('00000000-0000-0000-0000-000000000c10', 'carla_found', null),
  ('00000000-0000-0000-0000-000000000c20', 'dora_deleted', now()),
  ('00000000-0000-0000-0000-000000000c30', 'otto_other', null);

create or replace function t.look(who text, name text) returns text language sql as $f$
  select format($q$select coalesce(identity.lookup_username(%L, %L)::text, 'none')$q$, who, name)
$f$;
grant execute on function t.look(text, text) to public;

select t.expect('UL01 an exact username resolves to the account id',
  t.val('auth_svc', t.look('00000000-0000-0000-0000-000000000c00', 'carla_found')),
  '00000000-0000-0000-0000-000000000c10');
select t.expect('UL02 no prefix, pattern or case-folded match',
  t.val('auth_svc', t.look('00000000-0000-0000-0000-000000000c00', 'carla'))
  || t.val('auth_svc', t.look('00000000-0000-0000-0000-000000000c00', 'carla_%'))
  || t.val('auth_svc', t.look('00000000-0000-0000-0000-000000000c00', 'CARLA_FOUND')),
  'nonenonenone');
select t.expect('UL03 a deleted account is not found',
  t.val('auth_svc', t.look('00000000-0000-0000-0000-000000000c00', 'dora_deleted')), 'none');
select t.expect('UL04 misses count like hits',
  (select hour_count::text || '/' || day_count::text from identity.lookup_quota
   where account_id = '00000000-0000-0000-0000-000000000c00'), '5/5');
do $$ begin
  for i in 1..25 loop
    perform identity.lookup_username('00000000-0000-0000-0000-000000000c00', 'nobody_' || i);
  end loop;
end $$;
select t.expect('UL05 the 31st lookup in an hour is refused, found or not',
  t.try('auth_svc', t.look('00000000-0000-0000-0000-000000000c00', 'carla_found'))
  || t.try('auth_svc', t.look('00000000-0000-0000-0000-000000000c00', 'nobody_x')), 'VL429VL429');
select t.expect('UL06 refused lookups are not counted',
  (select hour_count::text from identity.lookup_quota where account_id = '00000000-0000-0000-0000-000000000c00'), '30');
select t.expect('UL07 another account has its own quota',
  t.val('auth_svc', t.look('00000000-0000-0000-0000-000000000c30', 'carla_found')),
  '00000000-0000-0000-0000-000000000c10');
update identity.lookup_quota set hour_start = now() - interval '61 minutes'
  where account_id = '00000000-0000-0000-0000-000000000c00';
select t.expect('UL08 a new hour allows lookups again',
  t.val('auth_svc', t.look('00000000-0000-0000-0000-000000000c00', 'carla_found')),
  '00000000-0000-0000-0000-000000000c10');
select t.expect('UL08b the hour count restarts, the day keeps counting',
  (select hour_count || '/' || day_count from identity.lookup_quota
   where account_id = '00000000-0000-0000-0000-000000000c00'), '1/31');
update identity.lookup_quota set hour_count = 0, day_count = 100
  where account_id = '00000000-0000-0000-0000-000000000c00';
select t.expect('UL09 the daily limit holds even in a fresh hour',
  t.try('auth_svc', t.look('00000000-0000-0000-0000-000000000c00', 'carla_found')), 'VL429');
update identity.lookup_quota set day_start = now() - interval '25 hours'
  where account_id = '00000000-0000-0000-0000-000000000c00';
select t.expect('UL10 a new day allows lookups again',
  t.try('auth_svc', t.look('00000000-0000-0000-0000-000000000c00', 'carla_found')), 'ok');
select t.expect('UL10b the daily count restarts',
  (select day_count::text from identity.lookup_quota where account_id = '00000000-0000-0000-0000-000000000c00'), '1');
select t.expect('UL11 other services cannot look up usernames or read quotas',
  t.try('keys_svc', t.look('00000000-0000-0000-0000-000000000c00', 'carla_found'))
  || t.try('delivery_svc', 'select * from identity.lookup_quota'), '4250142501');
select t.expect('UL12 auth_svc cannot read the username column directly beyond what it had',
  t.try('auth_svc', 'select reglock_hash from identity.accounts'), '42501');
delete from identity.accounts where id = '00000000-0000-0000-0000-000000000c00';
select t.expect('UL13 the quota row goes with the account',
  (select count(*)::text from identity.lookup_quota where account_id = '00000000-0000-0000-0000-000000000c00'), '0');
