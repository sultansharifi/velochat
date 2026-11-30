-- Tests for migration 0011 (encrypted profiles). Reuses fixtures from
-- earlier tests: account ...100 (device 101, revoked 103) and deleted
-- account ...300 (device 301).
\set ON_ERROR_STOP 1
set client_min_messages = notice;

create or replace function t.prof(dev text, ver text, com text, name_len int, about_len int, emoji_len int)
returns text language sql as $f$
  select format($q$select keys.set_profile(%L, decode(%L, 'hex'), decode(%L, 'hex'),
    decode(repeat('aa', %s), 'hex'), %s, %s)$q$,
    dev, ver, com, name_len,
    case when about_len is null then 'null' else format('decode(repeat(''bb'', %s), ''hex'')', about_len) end,
    case when emoji_len is null then 'null' else format('decode(repeat(''cc'', %s), ''hex'')', emoji_len) end)
$f$;
grant execute on function t.prof(text, text, text, int, int, int) to public;

create or replace function t.getp(acct text, ver text) returns text language sql as $f$
  select format($q$select coalesce((select octet_length(name) || '/' || coalesce(octet_length(about)::text, '-')
    || '/' || coalesce(octet_length(about_emoji)::text, '-')
    from keys.get_profile(%L, decode(%L, 'hex'))), 'none')$q$, acct, ver)
$f$;
grant execute on function t.getp(text, text) to public;

select t.expect('P01 active device sets a profile',
  t.try('keys_svc', t.prof('00000000-0000-0000-0000-000000000101', repeat('01', 32), repeat('c1', 97), 81, 156, 60)), 'ok');
select t.expect('P02 the right version reads it',
  t.val('keys_svc', t.getp('00000000-0000-0000-0000-000000000100', repeat('01', 32))), '81/156/60');
select t.expect('P03 a wrong version reads nothing',
  t.val('keys_svc', t.getp('00000000-0000-0000-0000-000000000100', repeat('02', 32))), 'none');
select t.expect('P04 unknown account reads nothing',
  t.val('keys_svc', t.getp('00000000-0000-0000-0000-000000000999', repeat('01', 32))), 'none');
select t.expect('P05 same version, same commitment: ciphertexts replaced',
  t.try('keys_svc', t.prof('00000000-0000-0000-0000-000000000101', repeat('01', 32), repeat('c1', 97), 285, null, null))
  || t.val('keys_svc', t.getp('00000000-0000-0000-0000-000000000100', repeat('01', 32))), 'ok285/-/-');
select t.expect('P06 same version with another commitment is refused',
  t.try('keys_svc', t.prof('00000000-0000-0000-0000-000000000101', repeat('01', 32), repeat('c2', 97), 81, null, null)), '22023');
select t.expect('P07 rotation: a new version replaces the row and the old version reads nothing',
  t.try('keys_svc', t.prof('00000000-0000-0000-0000-000000000101', repeat('03', 32), repeat('c3', 97), 81, 540, null))
  || t.val('keys_svc', t.getp('00000000-0000-0000-0000-000000000100', repeat('01', 32)))
  || t.val('keys_svc', t.getp('00000000-0000-0000-0000-000000000100', repeat('03', 32))), 'oknone81/540/-');
select t.expect('P08 one row per account',
  (select count(*)::text from keys.profiles where account_id = '00000000-0000-0000-0000-000000000100'), '1');
select t.expect('P09 a name outside the padding buckets is refused',
  t.try('keys_svc', t.prof('00000000-0000-0000-0000-000000000101', repeat('03', 32), repeat('c3', 97), 80, null, null)), '23514');
select t.expect('P10 an about outside the padding buckets is refused',
  t.try('keys_svc', t.prof('00000000-0000-0000-0000-000000000101', repeat('03', 32), repeat('c3', 97), 81, 157, null)), '23514');
select t.expect('P11 an emoji outside its bucket is refused',
  t.try('keys_svc', t.prof('00000000-0000-0000-0000-000000000101', repeat('03', 32), repeat('c3', 97), 81, null, 61)), '23514');
select t.expect('P12 a short version is refused',
  t.try('keys_svc', t.prof('00000000-0000-0000-0000-000000000101', repeat('03', 31), repeat('c3', 97), 81, null, null)), '23514');
select t.expect('P13 revoked device cannot set a profile',
  t.try('keys_svc', t.prof('00000000-0000-0000-0000-000000000103', repeat('04', 32), repeat('c4', 97), 81, null, null)), '28000');
select t.expect('P14 deleted account cannot set a profile',
  t.try('keys_svc', t.prof('00000000-0000-0000-0000-000000000301', repeat('05', 32), repeat('c5', 97), 81, null, null)), '28000');
insert into keys.profiles (account_id, version, commitment, name)
  values ('00000000-0000-0000-0000-000000000300', decode(repeat('06', 32), 'hex'), decode(repeat('c6', 97), 'hex'),
          decode(repeat('aa', 81), 'hex'));
select t.expect('P15 a deleted account''s profile reads nothing',
  t.val('keys_svc', t.getp('00000000-0000-0000-0000-000000000300', repeat('06', 32))), 'none');
select t.expect('P16 the server holds no plaintext column',
  (select count(*)::text from information_schema.columns
   where table_schema = 'keys' and table_name = 'profiles'
     and column_name in ('profile_key', 'display_name', 'plain_name')), '0');
select t.expect('X01 delivery_svc cannot read profiles',
  t.try('delivery_svc', 'select * from keys.profiles'), '42501');
select t.expect('X02 auth_svc cannot read profiles',
  t.try('auth_svc', $q$select * from keys.get_profile('00000000-0000-0000-0000-000000000100', decode(repeat('03', 32), 'hex'))$q$), '42501');

\echo ALL PROFILE TESTS PASSED
