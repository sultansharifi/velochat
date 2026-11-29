-- Tests for migration 0005 (prekey directory). Reuses helpers in schema t.
\set ON_ERROR_STOP 1
set client_min_messages = notice;

insert into identity.accounts (id, username) values ('00000000-0000-0000-0000-0000000000f0', 'frank_1'),
  ('00000000-0000-0000-0000-0000000000f9', 'gone_user_1');
insert into devices.devices (id, account_id, identity_key, registration_id) values
  ('00000000-0000-0000-0000-0000000000f1', '00000000-0000-0000-0000-0000000000f0', decode(repeat('a1', 33), 'hex'), 11),
  ('00000000-0000-0000-0000-0000000000f2', '00000000-0000-0000-0000-0000000000f0', decode(repeat('a2', 33), 'hex'), 12),
  ('00000000-0000-0000-0000-0000000000f3', '00000000-0000-0000-0000-0000000000f0', decode(repeat('a3', 33), 'hex'), 13),
  ('00000000-0000-0000-0000-0000000000f8', '00000000-0000-0000-0000-0000000000f9', decode(repeat('a8', 33), 'hex'), 18);
update devices.devices set revoked_at = now() where id = '00000000-0000-0000-0000-0000000000f3';
update identity.accounts set deleted_at = now() where id = '00000000-0000-0000-0000-0000000000f9';

create or replace function t.up(dev text, n int, kn int) returns text language sql as $f$
  select format($q$select keys.upload(%L, 1, decode(repeat('b1', 33), 'hex'), decode(repeat('c1', 64), 'hex'),
    100, decode(repeat('d1', 1569), 'hex'), decode(repeat('e1', 64), 'hex'),
    (select coalesce(array_agg(i), '{}') from generate_series(1, %s) i),
    (select coalesce(array_agg(decode(repeat('f1', 33), 'hex')), '{}') from generate_series(1, %s)),
    (select coalesce(array_agg(1000 + i), '{}') from generate_series(1, %s) i),
    (select coalesce(array_agg(decode(repeat('d2', 1569), 'hex')), '{}') from generate_series(1, %s)),
    (select coalesce(array_agg(decode(repeat('e2', 64), 'hex')), '{}') from generate_series(1, %s)))$q$,
    dev, n, n, kn, kn, kn)
$f$;
grant execute on function t.up(text, int, int) to public;

select t.expect('U01 keys_svc uploads prekeys for an active device',
  t.try('keys_svc', t.up('00000000-0000-0000-0000-0000000000f1', 3, 2)), 'ok');
select t.expect('U02 counts report remaining one-time keys',
  t.val('keys_svc', $q$select ec || '/' || kem from keys.counts('00000000-0000-0000-0000-0000000000f1')$q$), '3/2');
select t.expect('U03 upload for a revoked device is refused',
  t.try('keys_svc', t.up('00000000-0000-0000-0000-0000000000f3', 1, 0)), '28000');
select t.expect('U04 mismatched arrays are refused',
  t.try('keys_svc', $q$select keys.upload('00000000-0000-0000-0000-0000000000f1', null, null, null, null, null, null,
    array[1], '{}', '{}', '{}', '{}')$q$), '22023');
select t.expect('U05 more than 200 one-time keys are refused',
  t.try('keys_svc', t.up('00000000-0000-0000-0000-0000000000f2', 201, 0)), '54000');
select t.expect('U06 oversized Kyber key is refused',
  t.try('keys_svc', $q$select keys.upload('00000000-0000-0000-0000-0000000000f2', null, null, null,
    7, decode(repeat('d1', 3000), 'hex'), decode(repeat('e1', 64), 'hex'), '{}', '{}', '{}', '{}', '{}')$q$), '23514');
select t.expect('U07 device f2 uploads without one-time keys',
  t.try('keys_svc', t.up('00000000-0000-0000-0000-0000000000f2', 0, 0)), 'ok');
select t.expect('U08 re-upload replaces the signed prekey (one per device)',
  t.val('keys_svc', $q$select count(*)::text from (select keys.upload('00000000-0000-0000-0000-0000000000f2', 2,
    decode(repeat('b2', 33), 'hex'), decode(repeat('c2', 64), 'hex'), null, null, null, '{}', '{}', '{}', '{}', '{}')) x,
    keys.signed_prekeys s where s.device_id = '00000000-0000-0000-0000-0000000000f2'$q$), '1');

-- Fetching bundles.
create temp table b1 as select * from keys.fetch_bundles('00000000-0000-0000-0000-0000000000f0');
grant select on b1 to public;
select t.expect('F01 one bundle per active device with keys (revoked device skipped)',
  (select count(*)::text from b1), '2');
select t.expect('F02 bundle claims an EC one-time key',
  (select otp_id::text from b1 where device_id = '00000000-0000-0000-0000-0000000000f1'), '1');
select t.expect('F03 bundle claims a Kyber one-time key before the last-resort key',
  (select kem_id::text from b1 where device_id = '00000000-0000-0000-0000-0000000000f1'), '1001');
select t.expect('F04 claimed keys are gone',
  t.val('keys_svc', $q$select ec || '/' || kem from keys.counts('00000000-0000-0000-0000-0000000000f1')$q$), '2/1');
select t.expect('F05 device without one-time keys gets last-resort Kyber and no EC one-time key',
  (select kem_id || '/' || coalesce(otp_id::text, 'none') from b1 where device_id = '00000000-0000-0000-0000-0000000000f2'), '100/none');
select t.expect('F06 bundle carries the device identity key and registration id',
  (select registration_id::text || ':' || octet_length(identity_key) from b1 where device_id = '00000000-0000-0000-0000-0000000000f1'), '11:33');
select t.expect('F07 latest signed prekey is served',
  (select spk_id::text from b1 where device_id = '00000000-0000-0000-0000-0000000000f2'), '2');
select t.expect('F08 deleted account yields no bundles',
  t.val('keys_svc', $q$select count(*)::text from keys.fetch_bundles('00000000-0000-0000-0000-0000000000f9')$q$), '0');
select t.expect('F09 keys_svc can fetch bundles',
  t.val('keys_svc', $q$select count(*)::text from keys.fetch_bundles('00000000-0000-0000-0000-0000000000f0')$q$), '2');
select t.expect('F10 after the last EC one-time key is used, bundles keep coming (6 bundles, 1 with an EC one-time key)',
  t.val('keys_svc', $q$select count(*)::text || ':' || count(otp_id)::text from (
    select * from keys.fetch_bundles('00000000-0000-0000-0000-0000000000f0') union all
    select * from keys.fetch_bundles('00000000-0000-0000-0000-0000000000f0') union all
    select * from keys.fetch_bundles('00000000-0000-0000-0000-0000000000f0')) x$q$), '6:1');

select t.expect('F11 keys_svc can claim a one-time prekey directly (regression: 0001 lacked the lock privilege)',
  t.try('keys_svc', $q$select * from keys.claim_one_time_prekey('00000000-0000-0000-0000-0000000000f1')$q$), 'ok');

-- Isolation.
select t.expect('X01 delivery_svc cannot fetch bundles',
  t.try('delivery_svc', $q$select * from keys.fetch_bundles('00000000-0000-0000-0000-0000000000f0')$q$), '42501');
select t.expect('X02 auth_svc cannot upload prekeys',
  t.try('auth_svc', t.up('00000000-0000-0000-0000-0000000000f1', 1, 0)), '42501');
select t.expect('X03 keys_svc still cannot read device auth keys',
  t.try('keys_svc', 'select auth_key from devices.devices'), '42501');
select t.expect('X04 keys_svc cannot read sessions',
  t.try('keys_svc', 'select * from auth.access_tokens'), '42501');
select t.expect('X05 keys_svc cannot read envelopes',
  t.try('keys_svc', 'select * from delivery.envelopes'), '42501');

\echo ALL PREKEY DIRECTORY TESTS PASSED
