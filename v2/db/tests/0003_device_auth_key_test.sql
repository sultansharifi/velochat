-- Tests for migration 0003 (device auth key). Runs after 0001/0002 tests,
-- reusing their helpers in schema t.
\set ON_ERROR_STOP 1
set client_min_messages = notice;

insert into identity.accounts (id, username) values ('00000000-0000-0000-0000-0000000000d0', 'dave_1');
insert into devices.devices (id, account_id, identity_key, registration_id, auth_key) values
  ('00000000-0000-0000-0000-0000000000d1', '00000000-0000-0000-0000-0000000000d0',
   decode(repeat('55', 33), 'hex'), 5, decode(repeat('66', 32), 'hex'));
select auth.start_session('00000000-0000-0000-0000-0000000000d0', '00000000-0000-0000-0000-0000000000d1', t.h('k-r0'), t.h('k-a0'));

select t.expect('P01 auth key must be exactly 32 bytes',
  t.try(current_user, $q$update devices.devices set auth_key = '\x00' where id = '00000000-0000-0000-0000-0000000000d1'$q$), '23514');
select t.expect('P02 auth_svc gets the key of the token''s device',
  t.val('auth_svc', $q$select encode(auth.refresh_auth_key(t.h('k-r0')), 'hex')$q$), repeat('66', 32));
select t.expect('P03 unknown token yields no key',
  t.val('auth_svc', $q$select coalesce(encode(auth.refresh_auth_key(t.h('nope')), 'hex'), 'none')$q$), 'none');
select t.expect('P04 delivery_svc cannot look up device keys',
  t.try('delivery_svc', $q$select auth.refresh_auth_key('\x00')$q$), '42501');
select t.expect('P05 delivery_svc cannot read auth_key column',
  t.try('delivery_svc', 'select auth_key from devices.devices'), '42501');

\echo ALL DEVICE KEY TESTS PASSED
