-- Tests for migration 0001. Run with db/tests/run.sh against a throwaway
-- PostgreSQL database (never production). Every check raises on failure.
\set ON_ERROR_STOP 1
set client_min_messages = notice;

create schema if not exists t;

-- Run q as role r; return the SQLSTATE it fails with, or 'ok'.
create or replace function t.try(r text, q text) returns text language plpgsql as $$
begin
  execute format('set local role %I', r);
  execute q;
  reset role;
  return 'ok';
exception when others then
  return sqlstate;
end $$;

create or replace function t.expect(name text, got text, want text) returns void language plpgsql as $$
begin
  if got is distinct from want then
    raise exception 'FAIL %: got %, want %', name, got, want;
  end if;
  raise notice 'PASS %', name;
end $$;

-- Fixtures (as migration owner).
insert into identity.accounts (id, username) values
  ('00000000-0000-0000-0000-00000000000a', 'alice_1'),
  ('00000000-0000-0000-0000-00000000000b', 'bobby_1');
insert into devices.devices (id, account_id, identity_key, registration_id) values
  ('00000000-0000-0000-0000-0000000000a1', '00000000-0000-0000-0000-00000000000a', decode(repeat('11', 33), 'hex'), 1),
  ('00000000-0000-0000-0000-0000000000b1', '00000000-0000-0000-0000-00000000000b', decode(repeat('22', 33), 'hex'), 2);
grant usage on schema t to public;
grant execute on all functions in schema t to public;

-- 42501 = insufficient_privilege, 23514 = check_violation,
-- 23505 = unique_violation, P0001 = raise_exception.

-- Trust-zone isolation ------------------------------------------------------
select t.expect('Z01 delivery_svc cannot read accounts',
  t.try('delivery_svc', 'select * from identity.accounts'), '42501');
select t.expect('Z02 keys_svc cannot read envelopes',
  t.try('keys_svc', 'select * from delivery.envelopes'), '42501');
select t.expect('Z03 media_svc cannot read passkeys',
  t.try('media_svc', 'select * from identity.passkeys'), '42501');
select t.expect('Z04 devices_svc reads only id/deleted_at of accounts',
  t.try('devices_svc', 'select reglock_hash from identity.accounts'), '42501');
select t.expect('Z05 devices_svc may read account id',
  t.try('devices_svc', 'select id, deleted_at from identity.accounts'), 'ok');
select t.expect('Z06 identity_svc cannot read device keys',
  t.try('identity_svc', 'select identity_key from devices.devices'), '42501');
select t.expect('Z07 service roles cannot create tables',
  t.try('delivery_svc', 'create table delivery.x (i int)'), '42501');
select t.expect('Z08 public schema is not writable',
  t.try('identity_svc', 'create table public.x (i int)'), '42501');
select t.expect('Z09 service role cannot drop tables',
  t.try('delivery_svc', 'drop table delivery.envelopes'), '42501');

-- Delivery ------------------------------------------------------------------
select t.expect('D01 delivery_svc stores an envelope',
  t.try('delivery_svc', $q$insert into delivery.envelopes (recipient_dev, payload, idempotency)
    values ('00000000-0000-0000-0000-0000000000b1', '\x0102', decode(repeat('ab', 16), 'hex'))$q$), 'ok');
select t.expect('D02 duplicate idempotency key rejected',
  t.try('delivery_svc', $q$insert into delivery.envelopes (recipient_dev, payload, idempotency)
    values ('00000000-0000-0000-0000-0000000000b1', '\x03', decode(repeat('ab', 16), 'hex'))$q$), '23505');
select t.expect('D03 TTL longer than 30 days rejected',
  t.try('delivery_svc', $q$insert into delivery.envelopes (recipient_dev, payload, idempotency, expires_at)
    values ('00000000-0000-0000-0000-0000000000b1', '\x03', decode(repeat('cd', 16), 'hex'), now() + interval '31 days')$q$), '23514');
select t.expect('D04 oversized payload rejected',
  t.try('delivery_svc', $q$insert into delivery.envelopes (recipient_dev, payload, idempotency)
    values ('00000000-0000-0000-0000-0000000000b1', decode(repeat('00', 262145), 'hex'), decode(repeat('ef', 16), 'hex'))$q$), '23514');
select t.expect('D05 envelopes cannot be modified in place',
  t.try('delivery_svc', $q$update delivery.envelopes set payload = '\x00'$q$), '42501');
select t.expect('D06 ops_readonly cannot read ciphertext',
  t.try('ops_readonly', 'select payload from delivery.envelopes'), '42501');
select t.expect('D07 ops_readonly reads queue totals only, no per-envelope metadata (0018)',
  t.try('ops_readonly', 'select id, recipient_dev, expires_at from delivery.envelopes')
  || t.try('ops_readonly', 'select queued, devices_waiting, oldest_age_secs, expired_not_swept from delivery.queue_stats'),
  '42501ok');
select t.expect('D08 table has no sender or preview column',
  (select string_agg(column_name::text, ',' order by column_name) from information_schema.columns
   where table_schema = 'delivery' and table_name = 'envelopes'),
  'created_at,expires_at,id,idempotency,payload,recipient_dev');
insert into delivery.envelopes (recipient_dev, payload, idempotency, created_at, expires_at)
  values ('00000000-0000-0000-0000-0000000000b1', '\x09', decode(repeat('99', 16), 'hex'),
          now() - interval '31 days', now() - interval '1 day');
select t.expect('D09 purge_expired deletes only expired envelopes',
  (select delivery.purge_expired()::text), '1');
select t.expect('D10 unexpired envelope survives purge',
  (select count(*)::text from delivery.envelopes), '1');

-- Keys ----------------------------------------------------------------------
insert into keys.one_time_prekeys (device_id, key_id, public_key) values
  ('00000000-0000-0000-0000-0000000000b1', 1, decode(repeat('01', 32), 'hex')),
  ('00000000-0000-0000-0000-0000000000b1', 2, decode(repeat('02', 32), 'hex'));
select t.expect('K01 first claim returns key 1',
  (select key_id::text from keys.claim_one_time_prekey('00000000-0000-0000-0000-0000000000b1')), '1');
select t.expect('K02 second claim returns key 2 (never reused)',
  (select key_id::text from keys.claim_one_time_prekey('00000000-0000-0000-0000-0000000000b1')), '2');
select t.expect('K03 exhausted pool returns nothing',
  (select count(*)::text from keys.claim_one_time_prekey('00000000-0000-0000-0000-0000000000b1')), '0');
select t.expect('K04 delivery_svc cannot claim prekeys',
  t.try('delivery_svc', $q$select * from keys.claim_one_time_prekey('00000000-0000-0000-0000-0000000000b1')$q$), '42501');
select t.expect('K05 malformed signature length rejected',
  t.try('keys_svc', $q$insert into keys.signed_prekeys (device_id, key_id, public_key, signature)
    values ('00000000-0000-0000-0000-0000000000b1', 1, decode(repeat('01', 32), 'hex'), '\x00')$q$), '23514');

-- Identity ------------------------------------------------------------------
select t.expect('I01 invalid username rejected',
  t.try('identity_svc', $q$insert into identity.accounts (username) values ('Bad Name!')$q$), '23514');
select t.expect('I02 accounts table holds no email/phone column',
  (select count(*)::text from information_schema.columns
   where table_schema = 'identity' and column_name in ('email', 'phone', 'phone_number')), '0');

-- Audit ---------------------------------------------------------------------
select t.expect('A01 service may append an audit event',
  t.try('identity_svc', $q$insert into audit.events (event_type, account_id)
    values ('account.created', '00000000-0000-0000-0000-00000000000a')$q$), 'ok');
select t.expect('A02 service cannot forge hash fields',
  t.try('identity_svc', $q$insert into audit.events (event_type, hash, prev_hash) values ('x.y.z', '\x00', '\x00')$q$), '42501');
select t.expect('A03 service cannot read audit log',
  t.try('identity_svc', 'select * from audit.events'), '42501');
select t.expect('A04 auditor can read audit log',
  t.try('auditor', 'select * from audit.events'), 'ok');
insert into audit.events (event_type, device_id) values ('device.linked', '00000000-0000-0000-0000-0000000000a1');
insert into audit.events (event_type) values ('login.failed');
select t.expect('A05 chain verifies', (select coalesce(audit.verify_chain()::text, 'intact')), 'intact');
select t.expect('A06 owner cannot update audit rows',
  t.try(current_user, $q$update audit.events set event_type = 'nothing.here' where id = 2$q$), 'P0001');
select t.expect('A07 owner cannot delete audit rows',
  t.try(current_user, 'delete from audit.events where id = 2'), 'P0001');
select t.expect('A08 owner cannot truncate audit log',
  t.try(current_user, 'truncate audit.events'), 'P0001');
-- Simulate an attacker with superuser who disables the guard and edits a row.
alter table audit.events disable trigger events_no_update;
update audit.events set event_type = 'login.succeeded' where id = 3;
alter table audit.events enable trigger events_no_update;
select t.expect('A09 tampering is detected at the edited row',
  (select audit.verify_chain()::text), '3');

\echo ALL TESTS PASSED
