-- Tests for migration 0008 (unidentified delivery). Reuses fixtures from
-- the 0006 test (accounts ...100 rita, ...200 sami, ...300 deleted).
\set ON_ERROR_STOP 1
set client_min_messages = notice;

create or replace function t.usend(acct text, keyhex text, devs text, idem text) returns text language sql as $f$
  select format($q$select array_to_string(missing, ',') || '/' || array_to_string(extra, ',')
    from delivery.send_unidentified(%L, %s, %L::uuid[],
      array(select decode('cc', 'hex') from unnest(%L::uuid[])), decode(%L, 'hex'))$q$,
    acct, case when keyhex is null then 'null' else format('sha256(decode(%L, ''hex''))', keyhex) end,
    devs, devs, idem)
$f$;
grant execute on function t.usend(text, text, text, text) to public;

delete from delivery.envelopes;

select t.expect('K01 a device sets its account''s access key hash',
  t.try('delivery_svc', $q$select delivery.set_access_key('00000000-0000-0000-0000-000000000101',
    sha256(decode(repeat('5a', 16), 'hex')))$q$), 'ok');
select t.expect('K02 only the hash is stored',
  (select encode(key_hash, 'hex') from delivery.access_keys where account_id = '00000000-0000-0000-0000-000000000100'),
  encode(sha256(decode(repeat('5a', 16), 'hex')), 'hex'));
select t.expect('K03 a revoked device cannot set the key',
  t.try('delivery_svc', $q$select delivery.set_access_key('00000000-0000-0000-0000-000000000103',
    sha256(decode(repeat('5b', 16), 'hex')))$q$), '28000');
select t.expect('U01 send with the right key stores one envelope per device',
  t.val('delivery_svc', t.usend('00000000-0000-0000-0000-000000000100', repeat('5a', 16),
    '{00000000-0000-0000-0000-000000000101,00000000-0000-0000-0000-000000000102}', repeat('41', 16))), '/');
select t.expect('U02 envelopes stored, still with no sender column',
  (select count(*)::text from delivery.envelopes where payload = decode('cc', 'hex')), '2');
select t.expect('U03 wrong key is refused',
  t.val('delivery_svc', t.usend('00000000-0000-0000-0000-000000000100', repeat('5b', 16),
    '{00000000-0000-0000-0000-000000000101,00000000-0000-0000-0000-000000000102}', repeat('42', 16))), 'ERR 28000');
select t.expect('U04 missing key is refused',
  t.val('delivery_svc', t.usend('00000000-0000-0000-0000-000000000100', null,
    '{00000000-0000-0000-0000-000000000101,00000000-0000-0000-0000-000000000102}', repeat('43', 16))), 'ERR 28000');
select t.expect('U05 account without a key refuses unidentified sends (same error as a wrong key)',
  t.val('delivery_svc', t.usend('00000000-0000-0000-0000-000000000200', repeat('5a', 16),
    '{00000000-0000-0000-0000-000000000201,00000000-0000-0000-0000-000000000202}', repeat('44', 16))), 'ERR 28000');
select t.expect('U06 unknown account gives the same error',
  t.val('delivery_svc', t.usend('00000000-0000-0000-0000-000000000999', repeat('5a', 16),
    '{00000000-0000-0000-0000-000000000101}', repeat('45', 16))), 'ERR 28000');
insert into delivery.access_keys (account_id, key_hash) values
  ('00000000-0000-0000-0000-000000000300', sha256(decode(repeat('5c', 16), 'hex')));
select t.expect('U07 deleted account gives the same error',
  t.val('delivery_svc', t.usend('00000000-0000-0000-0000-000000000300', repeat('5c', 16),
    '{00000000-0000-0000-0000-000000000301}', repeat('46', 16))), 'ERR 28000');
select t.expect('U08 device set is still enforced (revoked device is extra)',
  t.val('delivery_svc', t.usend('00000000-0000-0000-0000-000000000100', repeat('5a', 16),
    '{00000000-0000-0000-0000-000000000101,00000000-0000-0000-0000-000000000102,00000000-0000-0000-0000-000000000103}', repeat('47', 16))),
  '/00000000-0000-0000-0000-000000000103');
select t.expect('U09 retry is idempotent',
  t.val('delivery_svc', t.usend('00000000-0000-0000-0000-000000000100', repeat('5a', 16),
    '{00000000-0000-0000-0000-000000000101,00000000-0000-0000-0000-000000000102}', repeat('41', 16)))
  || (select count(*)::text from delivery.envelopes where payload = decode('cc', 'hex')), '/2');
select t.expect('U10 rotating the key invalidates the old one',
  t.try('delivery_svc', $q$select delivery.set_access_key('00000000-0000-0000-0000-000000000102',
    sha256(decode(repeat('5d', 16), 'hex')))$q$)
  || ' ' || t.val('delivery_svc', t.usend('00000000-0000-0000-0000-000000000100', repeat('5a', 16),
    '{00000000-0000-0000-0000-000000000101,00000000-0000-0000-0000-000000000102}', repeat('48', 16))), 'ok ERR 28000');
select t.expect('U11 authenticated send keeps its 0006 behaviour',
  t.val('delivery_svc', t.send('00000000-0000-0000-0000-000000000201', '00000000-0000-0000-0000-000000000200',
    '{00000000-0000-0000-0000-000000000202}', 1, repeat('49', 16))), '/');
select t.expect('X01 keys_svc cannot read access keys',
  t.try('keys_svc', 'select * from delivery.access_keys'), '42501');
select t.expect('X02 auth_svc cannot send unidentified',
  t.try('auth_svc', t.usend('00000000-0000-0000-0000-000000000100', repeat('5d', 16),
    '{00000000-0000-0000-0000-000000000101,00000000-0000-0000-0000-000000000102}', repeat('4a', 16))), '42501');

\echo ALL UNIDENTIFIED DELIVERY TESTS PASSED
