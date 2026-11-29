-- Tests for migration 0004 (passkey registration and login). Runs after the
-- earlier test files, reusing their helpers in schema t.
\set ON_ERROR_STOP 1
set client_min_messages = notice;

-- Register a new account as auth_svc, the only role the API uses.
select t.expect('W01 auth_svc can register an account with passkey, device and session',
  t.try('auth_svc', $q$select auth.register_account(
    '00000000-0000-0000-0000-0000000000e0', 'erin_1', decode(repeat('a1', 16), 'hex'), '{"cred":1}',
    decode(repeat('77', 33), 'hex'), 7, decode(repeat('88', 32), 'hex'), t.h('w-r0'), t.h('w-a0'))$q$), 'ok');
select t.expect('W02 registration started a working session',
  (select count(*)::text from auth.authenticate(t.h('w-a0'))), '1');
select t.expect('W03 registration is audited',
  (select count(*)::text from audit.events where event_type = 'account.registered'
     and account_id = '00000000-0000-0000-0000-0000000000e0'), '1');
select t.expect('W04 duplicate username is refused',
  t.try('auth_svc', $q$select auth.register_account(
    '00000000-0000-0000-0000-0000000000e9', 'erin_1', decode(repeat('a2', 16), 'hex'), '{"cred":2}',
    decode(repeat('77', 33), 'hex'), 7, decode(repeat('88', 32), 'hex'), t.h('w-r9'), t.h('w-a9'))$q$), '23505');
select t.expect('W05 failed registration leaves no passkey behind',
  (select count(*)::text from identity.passkeys where credential_id = decode(repeat('a2', 16), 'hex')), '0');
select t.expect('W06 invalid username is refused',
  t.try('auth_svc', $q$select auth.register_account(
    gen_random_uuid(), 'Bad Name', decode(repeat('a3', 16), 'hex'), '{}',
    decode(repeat('77', 33), 'hex'), 7, decode(repeat('88', 32), 'hex'), t.h('w-r8'), t.h('w-a8'))$q$), '23514');
select t.expect('W07 a passkey needs key material',
  t.try(current_user, $q$insert into identity.passkeys (credential_id, account_id)
    values (decode(repeat('a4', 16), 'hex'), '00000000-0000-0000-0000-0000000000e0')$q$), '23514');
select t.expect('W08 oversized credential is refused',
  t.try(current_user, $q$insert into identity.passkeys (credential_id, account_id, credential)
    values (decode(repeat('a5', 16), 'hex'), '00000000-0000-0000-0000-0000000000e0',
            jsonb_build_object('x', repeat('z', 9000)))$q$), '23514');

-- Login lookup.
select t.expect('W09 login_passkeys returns the account credential',
  t.val('auth_svc', $q$select count(*)::text from auth.login_passkeys('erin_1')$q$), '1');
select t.expect('W10 unknown user has no passkeys',
  t.val('auth_svc', $q$select count(*)::text from auth.login_passkeys('nobody_1')$q$), '0');

-- Login on a new device.
select t.expect('W11 login with the account''s passkey adds a device',
  t.try('auth_svc', $q$select auth.login_new_device(
    '00000000-0000-0000-0000-0000000000e0', decode(repeat('a1', 16), 'hex'), '{"cred":1,"n":2}',
    decode(repeat('79', 33), 'hex'), 8, decode(repeat('89', 32), 'hex'), t.h('w-r1'), t.h('w-a1'))$q$), 'ok');
select t.expect('W12 login updated the stored credential',
  (select credential->>'n' from identity.passkeys where credential_id = decode(repeat('a1', 16), 'hex')), '2');
select t.expect('W13 account now has two devices',
  (select count(*)::text from devices.devices where account_id = '00000000-0000-0000-0000-0000000000e0'), '2');
select t.expect('W14 passkey of another account is refused',
  t.try('auth_svc', $q$select auth.login_new_device(
    '00000000-0000-0000-0000-0000000000d0', decode(repeat('a1', 16), 'hex'), '{}',
    decode(repeat('79', 33), 'hex'), 8, decode(repeat('89', 32), 'hex'), t.h('w-r2'), t.h('w-a2'))$q$), '28000');
select t.expect('W15 sign-in is audited',
  (select count(*)::text from audit.events where event_type = 'device.signed_in'), '1');

-- Ceremonies.
create temp table cer (id uuid);
grant all on cer to public;
select t.expect('W16 auth_svc can create a ceremony',
  t.try('auth_svc', $q$insert into cer select auth.create_ceremony('login', '{"s":1}', '00000000-0000-0000-0000-0000000000e0', 'erin_1')$q$), 'ok');
select t.expect('W17 wrong kind returns nothing and burns the ceremony',
  t.val('auth_svc', $q$select count(*)::text from auth.take_ceremony((select id from cer), 'register')$q$), '0');
select t.expect('W18 a burnt ceremony cannot be taken again',
  t.val('auth_svc', $q$select count(*)::text from auth.take_ceremony((select id from cer), 'login')$q$), '0');
delete from cer;
insert into cer select auth.create_ceremony('register', '{"s":2}', gen_random_uuid(), 'fred_1');
select t.expect('W19 a ceremony is taken once',
  t.val('auth_svc', $q$select state->>'s' from auth.take_ceremony((select id from cer), 'register')$q$), '2');
select t.expect('W20 and never twice',
  t.val('auth_svc', $q$select count(*)::text from auth.take_ceremony((select id from cer), 'register')$q$), '0');
delete from cer;
insert into auth.webauthn_ceremonies (id, kind, state, account_id, created_at, expires_at)
  values ('00000000-0000-0000-0000-0000000000f0', 'login', '{}', gen_random_uuid(), now() - interval '6 minutes', now() - interval '1 minute');
select t.expect('W21 expired ceremony is refused',
  t.val('auth_svc', $q$select count(*)::text from auth.take_ceremony('00000000-0000-0000-0000-0000000000f0', 'login')$q$), '0');
select t.expect('W22 ceremony lifetime is capped at 10 minutes',
  t.try(current_user, $q$insert into auth.webauthn_ceremonies (kind, state, account_id, expires_at)
    values ('login', '{}', gen_random_uuid(), now() + interval '1 hour')$q$), '23514');
insert into auth.webauthn_ceremonies (kind, state, account_id, created_at, expires_at)
  values ('login', '{}', gen_random_uuid(), now() - interval '6 minutes', now() - interval '1 minute');
select t.expect('W23 purge removes expired ceremonies',
  t.val('auth_svc', 'select auth.purge_ceremonies()::text'), '1');

-- Isolation.
select t.expect('W24 delivery_svc cannot read ceremonies',
  t.try('delivery_svc', 'select * from auth.webauthn_ceremonies'), '42501');
select t.expect('W25 delivery_svc cannot look up passkeys',
  t.try('delivery_svc', $q$select auth.login_passkeys('erin_1')$q$), '42501');
select t.expect('W26 auth_svc still cannot read reglock hashes',
  t.try('auth_svc', 'select reglock_hash from identity.accounts'), '42501');
select t.expect('W27 auth_svc cannot delete passkeys',
  t.try('auth_svc', 'delete from identity.passkeys'), '42501');
select t.expect('W28 auth_svc cannot revoke-bypass by updating devices',
  t.try('auth_svc', 'update devices.devices set revoked_at = null'), '42501');

\echo ALL PASSKEY TESTS PASSED
