-- Tests for migration 0009 (MLS KeyPackage directory). Reuses fixtures
-- from earlier tests: account ...100 (devices 101, 102, revoked 103) and
-- deleted account ...300 (device 301).
\set ON_ERROR_STOP 1
set client_min_messages = notice;

create or replace function t.mls(dev text, withsig boolean, lr text, n int) returns text language sql as $f$
  select format($q$select keys.upload_mls(%L, %s, %s, %s,
    (select coalesce(array_agg(decode(lpad(to_hex(i), 4, '0') || repeat('ab', 200), 'hex')), '{}') from generate_series(1, %s) i))$q$,
    dev,
    case when withsig then $s$decode(repeat('e1', 32), 'hex')$s$ else 'null' end,
    case when withsig then $s$decode(repeat('e2', 64), 'hex')$s$ else 'null' end,
    case when lr is null then 'null' else format('decode(%L, ''hex'')', lr) end, n)
$f$;
grant execute on function t.mls(text, boolean, text, int) to public;

select t.expect('M01 key packages need a vouched MLS signature key first',
  t.try('keys_svc', t.mls('00000000-0000-0000-0000-000000000101', false, null, 2)), '22023');
select t.expect('M02 upload signature key, last-resort and 3 one-time key packages',
  t.try('keys_svc', t.mls('00000000-0000-0000-0000-000000000101', true, 'ffff', 3)), 'ok');
select t.expect('M03 count reports one-time key packages only',
  t.val('keys_svc', $q$select keys.key_package_count('00000000-0000-0000-0000-000000000101')::text$q$), '3');
select t.expect('M04 revoked device cannot upload',
  t.try('keys_svc', t.mls('00000000-0000-0000-0000-000000000103', true, 'ffff', 1)), '28000');
select t.expect('M05 more than 100 one-time key packages are refused',
  t.try('keys_svc', t.mls('00000000-0000-0000-0000-000000000101', false, null, 98)), '54000');
select t.expect('M06 oversized key package is refused',
  t.try('keys_svc', $q$select keys.upload_mls('00000000-0000-0000-0000-000000000101', null, null, null,
    array[decode(repeat('ab', 16385), 'hex')])$q$), '23514');
select t.expect('M07 signature key without its signature is refused',
  t.try('keys_svc', $q$select keys.upload_mls('00000000-0000-0000-0000-000000000101',
    decode(repeat('e1', 32), 'hex'), null, null, '{}')$q$), '22023');
select t.expect('M08 device 102 uploads only a last-resort key package',
  t.try('keys_svc', t.mls('00000000-0000-0000-0000-000000000102', true, 'eeee', 0)), 'ok');

create temp table c1 as select * from keys.claim_key_packages('00000000-0000-0000-0000-000000000100');
grant select on c1 to public;
select t.expect('C01 one key package per active device, in device-number order',
  (select string_agg(device_number::text, ',' order by device_number) from c1), '1,2');
select t.expect('C02 a one-time key package (not the last-resort one) is claimed first',
  (select (left(encode(key_package, 'hex'), 4) in ('0001', '0002', '0003'))::text from c1
   where device_id = '00000000-0000-0000-0000-000000000101'), 'true');
select t.expect('C03 claimed key package is gone',
  t.val('keys_svc', $q$select keys.key_package_count('00000000-0000-0000-0000-000000000101')::text$q$), '2');
select t.expect('C04 last-resort key package when no one-time one is left, and it stays',
  (select encode(key_package, 'hex') from c1 where device_id = '00000000-0000-0000-0000-000000000102')
  || (select count(*)::text from keys.mls_key_packages where device_id = '00000000-0000-0000-0000-000000000102'), 'eeee1');
select t.expect('C05 the vouching data is returned with the key package',
  (select octet_length(signature_key) || '/' || octet_length(signature) || '/' || octet_length(identity_key)
   from c1 where device_id = '00000000-0000-0000-0000-000000000101'), '32/64/33');
create temp table c2 as select * from keys.claim_key_packages('00000000-0000-0000-0000-000000000100');
grant select on c2 to public;
select t.expect('C06 claiming twice never returns the same one-time key package',
  (select (c2.key_package <> c1.key_package and left(encode(c2.key_package, 'hex'), 4) <> 'ffff')::text
   from c1 join c2 using (device_id) where c1.device_number = 1)
  || t.val('keys_svc', $q$select keys.key_package_count('00000000-0000-0000-0000-000000000101')::text$q$), 'true1');
select t.expect('C07 a new signature key drops key packages signed with the old one',
  t.try('keys_svc', t.mls('00000000-0000-0000-0000-000000000101', true, null, 0))
  || t.val('keys_svc', $q$select keys.key_package_count('00000000-0000-0000-0000-000000000101')::text$q$), 'ok0');
select t.expect('C08 deleted account returns nothing',
  t.val('keys_svc', $q$select count(*)::text from keys.claim_key_packages('00000000-0000-0000-0000-000000000300')$q$), '0');
select t.expect('C09 claim runs as keys_svc (row lock privilege granted)',
  t.try('keys_svc', $q$select * from keys.claim_key_packages('00000000-0000-0000-0000-000000000100')$q$), 'ok');
select t.expect('X01 delivery_svc cannot read MLS identities',
  t.try('delivery_svc', 'select * from keys.mls_identities'), '42501');
select t.expect('X02 auth_svc cannot claim key packages',
  t.try('auth_svc', $q$select * from keys.claim_key_packages('00000000-0000-0000-0000-000000000100')$q$), '42501');

\echo ALL MLS DIRECTORY TESTS PASSED
