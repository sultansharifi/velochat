-- Tests for migration 0007 (device numbers). Reuses helpers in schema t.
\set ON_ERROR_STOP 1
set client_min_messages = notice;

insert into identity.accounts (id, username) values
  ('00000000-0000-0000-0000-000000000400', 'nina_one'),
  ('00000000-0000-0000-0000-000000000500', 'omar_one');

create or replace function t.newdev(acct text) returns text language plpgsql as $f$
declare n smallint;
begin
  insert into devices.devices (account_id, identity_key, registration_id)
    values (acct::uuid, decode(repeat('a1', 33), 'hex'), 7) returning device_number into n;
  return n::text;
end $f$;

select t.expect('N01 devices of one account are numbered 1, 2, 3',
  (select string_agg(device_number::text, ',' order by linked_at, id) from devices.devices
   where account_id = '00000000-0000-0000-0000-0000000000f0'), '1,2,3');
select t.expect('N02 new devices count up from 1 per account',
  t.newdev('00000000-0000-0000-0000-000000000400') || t.newdev('00000000-0000-0000-0000-000000000400')
  || t.newdev('00000000-0000-0000-0000-000000000500'), '121');
update devices.devices set revoked_at = now()
  where account_id = '00000000-0000-0000-0000-000000000400' and device_number = 2;
select t.expect('N03 an unlinked device''s number is not reused while numbers remain',
  t.newdev('00000000-0000-0000-0000-000000000400'), '3');
select t.expect('N04 a second active device cannot take a used number',
  t.try('postgres', $q$insert into devices.devices (account_id, identity_key, registration_id, device_number)
    values ('00000000-0000-0000-0000-000000000400', decode(repeat('a1', 33), 'hex'), 7, 1)$q$), '23505');
select t.expect('N05 numbers outside 1..127 are refused',
  t.try('postgres', $q$insert into devices.devices (account_id, identity_key, registration_id, device_number)
    values ('00000000-0000-0000-0000-000000000500', decode(repeat('a1', 33), 'hex'), 7, 128)$q$), '23514');
-- Fill the history up to 127, then free numbers are reused.
insert into devices.devices (account_id, identity_key, registration_id, device_number, revoked_at)
  select '00000000-0000-0000-0000-000000000400', decode(repeat('a1', 33), 'hex'), 7, g, now()
  from generate_series(4, 127) g;
select t.expect('N06 after 127 numbers, the lowest free number is reused',
  t.newdev('00000000-0000-0000-0000-000000000400'), '2');
update devices.devices set revoked_at = null
  where account_id = '00000000-0000-0000-0000-000000000400' and device_number between 4 and 127;
select t.expect('N07 an account with 127 active devices cannot add another',
  t.try('postgres', $q$select t.newdev('00000000-0000-0000-0000-000000000400')$q$), '54000');
select t.expect('N08 keys_svc can read device numbers',
  t.val('keys_svc', $q$select device_number::text from devices.devices
    where account_id = '00000000-0000-0000-0000-000000000500'$q$), '1');
select t.expect('N09 delivery_svc cannot read device numbers',
  t.try('delivery_svc', 'select device_number from devices.devices'), '42501');
\echo ALL DEVICE NUMBER TESTS PASSED
