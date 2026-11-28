-- Tests for migration 0002 (session tokens). Runs after 0001's tests.
\set ON_ERROR_STOP 1
set client_min_messages = warning;
create schema if not exists t;
set client_min_messages = notice;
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
-- Run q as r and return its single text result (or the SQLSTATE).
create or replace function t.val(r text, q text) returns text language plpgsql as $$
declare v text;
begin
  execute format('set local role %I', r);
  execute q into v;
  reset role;
  return v;
exception when others then
  return 'ERR ' || sqlstate;
end $$;
grant usage on schema t to public;
grant execute on all functions in schema t to public;

create or replace function t.h(s text) returns bytea language sql immutable as $$ select sha256(convert_to(s, 'UTF8')) $$;
grant execute on function t.h(text) to public;

insert into identity.accounts (id, username) values ('00000000-0000-0000-0000-0000000000c0', 'carol_1');
insert into devices.devices (id, account_id, identity_key, registration_id) values
  ('00000000-0000-0000-0000-0000000000c1', '00000000-0000-0000-0000-0000000000c0', decode(repeat('33', 33), 'hex'), 3),
  ('00000000-0000-0000-0000-0000000000c2', '00000000-0000-0000-0000-0000000000c0', decode(repeat('44', 33), 'hex'), 4);

-- Issue --------------------------------------------------------------------
select t.expect('S01 start_session for an active device',
  t.try('auth_svc', $q$select auth.start_session('00000000-0000-0000-0000-0000000000c0',
    '00000000-0000-0000-0000-0000000000c1', t.h('r0'), t.h('a0'))$q$), 'ok');
select t.expect('S02 start_session refuses a device of another account',
  t.try('auth_svc', $q$select auth.start_session('00000000-0000-0000-0000-00000000000a',
    '00000000-0000-0000-0000-0000000000c1', t.h('rx'), t.h('ax'))$q$), '28000');
select t.expect('S03 access token resolves to its device',
  t.val('auth_svc', $q$select device_id::text from auth.authenticate(t.h('a0'))$q$),
  '00000000-0000-0000-0000-0000000000c1');
select t.expect('S04 unknown access token resolves to nothing',
  t.val('auth_svc', $q$select count(*)::text from auth.authenticate(t.h('nope'))$q$), '0');
select t.expect('S05 raw tokens are never stored (only 32-byte hashes)',
  (select count(*)::text from auth.access_tokens where token_hash = convert_to('a0', 'UTF8')), '0');
select t.expect('S06 access token TTL above 15 minutes rejected',
  t.try('auth_svc', $q$insert into auth.access_tokens (token_hash, family_id, expires_at)
    select t.h('long'), id, now() + interval '16 minutes' from auth.session_families limit 1$q$), '23514');

-- Rotate -------------------------------------------------------------------
select t.expect('S07 refresh rotates',
  t.val('auth_svc', $q$select auth.rotate_refresh(t.h('r0'), t.h('r1'), t.h('a1'))$q$), 'ok');
select t.expect('S08 old access token stops working after rotation',
  t.val('auth_svc', $q$select count(*)::text from auth.authenticate(t.h('a0'))$q$), '0');
select t.expect('S09 new access token works',
  t.val('auth_svc', $q$select count(*)::text from auth.authenticate(t.h('a1'))$q$), '1');
select t.expect('S10 unknown refresh token is invalid',
  t.val('auth_svc', $q$select auth.rotate_refresh(t.h('zz'), t.h('r9'), t.h('a9'))$q$), 'invalid');
select t.expect('S11 replaying a used refresh token is detected',
  t.val('auth_svc', $q$select auth.rotate_refresh(t.h('r0'), t.h('r2x'), t.h('a2x'))$q$), 'reused');
select t.expect('S12 reuse revokes the live access token of the family',
  t.val('auth_svc', $q$select count(*)::text from auth.authenticate(t.h('a1'))$q$), '0');
select t.expect('S13 legitimate next refresh is refused after reuse',
  t.val('auth_svc', $q$select auth.rotate_refresh(t.h('r1'), t.h('r2'), t.h('a2'))$q$), 'revoked');
select t.expect('S14 family records why it was revoked',
  (select revoke_reason from auth.session_families where device_id = '00000000-0000-0000-0000-0000000000c1'), 'refresh_reuse');

-- Expiry -------------------------------------------------------------------
select auth.start_session('00000000-0000-0000-0000-0000000000c0', '00000000-0000-0000-0000-0000000000c2', t.h('e-r0'), t.h('e-a0'));
update auth.access_tokens set issued_at = now() - interval '20 minutes', expires_at = now() - interval '5 minutes' where token_hash = t.h('e-a0');
select t.expect('S15 expired access token is rejected',
  t.val('auth_svc', $q$select count(*)::text from auth.authenticate(t.h('e-a0'))$q$), '0');
update auth.refresh_tokens set issued_at = now() - interval '31 days', expires_at = now() - interval '1 day' where token_hash = t.h('e-r0');
select t.expect('S16 expired refresh token is rejected',
  t.val('auth_svc', $q$select auth.rotate_refresh(t.h('e-r0'), t.h('e-r1'), t.h('e-a1'))$q$), 'expired');

-- Device / account revocation ---------------------------------------------
select auth.start_session('00000000-0000-0000-0000-0000000000c0', '00000000-0000-0000-0000-0000000000c2', t.h('d-r0'), t.h('d-a0'));
update devices.devices set revoked_at = now() where id = '00000000-0000-0000-0000-0000000000c2';
select t.expect('S17 revoked device cannot use its access token',
  t.val('auth_svc', $q$select count(*)::text from auth.authenticate(t.h('d-a0'))$q$), '0');
select t.expect('S18 revoked device cannot refresh',
  t.val('auth_svc', $q$select auth.rotate_refresh(t.h('d-r0'), t.h('d-r1'), t.h('d-a1'))$q$), 'revoked');
select t.expect('S19 revoked device cannot start a session',
  t.try('auth_svc', $q$select auth.start_session('00000000-0000-0000-0000-0000000000c0',
    '00000000-0000-0000-0000-0000000000c2', t.h('d-r9'), t.h('d-a9'))$q$), '28000');
update devices.devices set revoked_at = null where id = '00000000-0000-0000-0000-0000000000c2';
select auth.start_session('00000000-0000-0000-0000-0000000000c0', '00000000-0000-0000-0000-0000000000c2', t.h('l-r0'), t.h('l-a0'));
select t.expect('S20 log out all devices revokes every live family',
  t.val('auth_svc', $q$select auth.revoke_account('00000000-0000-0000-0000-0000000000c0')::text$q$), '2');
select t.expect('S21 nothing authenticates after log out all',
  t.val('auth_svc', $q$select count(*)::text from auth.authenticate(t.h('l-a0'))$q$), '0');

-- Privileges -----------------------------------------------------------------
select t.expect('S22 delivery_svc cannot read tokens',
  t.try('delivery_svc', 'select * from auth.access_tokens'), '42501');
select t.expect('S23 delivery_svc cannot call authenticate',
  t.try('delivery_svc', $q$select * from auth.authenticate('\x00')$q$), '42501');
select t.expect('S24 auth_svc cannot read passkeys or reglock hashes',
  t.try('auth_svc', 'select reglock_hash from identity.accounts'), '42501');
select t.expect('S25 auth_svc cannot read envelopes',
  t.try('auth_svc', 'select * from delivery.envelopes'), '42501');

\echo ALL SESSION TESTS PASSED
