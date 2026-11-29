-- Tests for migration 0006 (message delivery). Reuses helpers in schema t.
\set ON_ERROR_STOP 1
set client_min_messages = notice;

insert into identity.accounts (id, username) values
  ('00000000-0000-0000-0000-000000000100', 'rita_one'),
  ('00000000-0000-0000-0000-000000000200', 'sami_one'),
  ('00000000-0000-0000-0000-000000000300', 'zed_gone');
insert into devices.devices (id, account_id, identity_key, registration_id) values
  ('00000000-0000-0000-0000-000000000101', '00000000-0000-0000-0000-000000000100', decode(repeat('a1', 33), 'hex'), 21),
  ('00000000-0000-0000-0000-000000000102', '00000000-0000-0000-0000-000000000100', decode(repeat('a2', 33), 'hex'), 22),
  ('00000000-0000-0000-0000-000000000103', '00000000-0000-0000-0000-000000000100', decode(repeat('a3', 33), 'hex'), 23),
  ('00000000-0000-0000-0000-000000000201', '00000000-0000-0000-0000-000000000200', decode(repeat('b1', 33), 'hex'), 31),
  ('00000000-0000-0000-0000-000000000202', '00000000-0000-0000-0000-000000000200', decode(repeat('b2', 33), 'hex'), 32),
  ('00000000-0000-0000-0000-000000000203', '00000000-0000-0000-0000-000000000200', decode(repeat('b3', 33), 'hex'), 33),
  ('00000000-0000-0000-0000-000000000301', '00000000-0000-0000-0000-000000000300', decode(repeat('c1', 33), 'hex'), 41);
update devices.devices set revoked_at = now()
  where id in ('00000000-0000-0000-0000-000000000103', '00000000-0000-0000-0000-000000000203');
update identity.accounts set deleted_at = now() where id = '00000000-0000-0000-0000-000000000300';

-- send(sender, account, devices, payloads, idem) as delivery_svc; returns 'missing/extra'.
create or replace function t.send(sender text, acct text, devs text, n int, idem text) returns text language sql as $f$
  select format($q$select array_to_string(missing, ',') || '/' || array_to_string(extra, ',')
    from delivery.send(%L, %L, %L::uuid[],
      (select coalesce(array_agg(decode('aa' || lpad(to_hex(i), 2, '0'), 'hex')), '{}') from generate_series(1, %s) i),
      decode(%L, 'hex'))$q$, sender, acct, devs, n, idem)
$f$;
grant execute on function t.send(text, text, text, int, text) to public;

create or replace function t.pending(dev text) returns text language sql as $f$
  select count(*)::text from delivery.envelopes where recipient_dev = dev::uuid
$f$;

-- Sending.
select t.expect('D01 send to every active device of the recipient stores one envelope each',
  t.val('delivery_svc', t.send('00000000-0000-0000-0000-000000000201', '00000000-0000-0000-0000-000000000100',
    '{00000000-0000-0000-0000-000000000101,00000000-0000-0000-0000-000000000102}', 2, repeat('11', 16))), '/');
select t.expect('D02 envelopes stored for both devices',
  t.pending('00000000-0000-0000-0000-000000000101') || t.pending('00000000-0000-0000-0000-000000000102'), '11');
select t.expect('D03 retry with the same idempotency key stores nothing twice',
  t.val('delivery_svc', t.send('00000000-0000-0000-0000-000000000201', '00000000-0000-0000-0000-000000000100',
    '{00000000-0000-0000-0000-000000000101,00000000-0000-0000-0000-000000000102}', 2, repeat('11', 16)))
  || t.pending('00000000-0000-0000-0000-000000000101'), '/1');
select t.expect('D04 a missing device is reported and nothing is stored',
  t.val('delivery_svc', t.send('00000000-0000-0000-0000-000000000201', '00000000-0000-0000-0000-000000000100',
    '{00000000-0000-0000-0000-000000000101}', 1, repeat('12', 16)))
  || ' ' || t.pending('00000000-0000-0000-0000-000000000101'),
  '00000000-0000-0000-0000-000000000102/ 1');
select t.expect('D05 a revoked device is reported as extra and nothing is stored',
  t.val('delivery_svc', t.send('00000000-0000-0000-0000-000000000201', '00000000-0000-0000-0000-000000000100',
    '{00000000-0000-0000-0000-000000000101,00000000-0000-0000-0000-000000000102,00000000-0000-0000-0000-000000000103}', 3, repeat('13', 16)))
  || ' ' || t.pending('00000000-0000-0000-0000-000000000103'),
  '/00000000-0000-0000-0000-000000000103 0');
select t.expect('D06 unknown recipient account is refused',
  t.val('delivery_svc', t.send('00000000-0000-0000-0000-000000000201', '00000000-0000-0000-0000-000000000999',
    '{00000000-0000-0000-0000-000000000101}', 1, repeat('14', 16))), 'ERR P0002');
select t.expect('D07 deleted recipient account is refused',
  t.val('delivery_svc', t.send('00000000-0000-0000-0000-000000000201', '00000000-0000-0000-0000-000000000300',
    '{00000000-0000-0000-0000-000000000301}', 1, repeat('15', 16))), 'ERR P0002');
select t.expect('D08 a revoked sender device cannot send',
  t.val('delivery_svc', t.send('00000000-0000-0000-0000-000000000203', '00000000-0000-0000-0000-000000000100',
    '{00000000-0000-0000-0000-000000000101,00000000-0000-0000-0000-000000000102}', 2, repeat('16', 16))), 'ERR 28000');
select t.expect('D09 duplicate devices are refused',
  t.val('delivery_svc', t.send('00000000-0000-0000-0000-000000000201', '00000000-0000-0000-0000-000000000100',
    '{00000000-0000-0000-0000-000000000101,00000000-0000-0000-0000-000000000101}', 2, repeat('17', 16))), 'ERR 22023');
select t.expect('D10 more devices than payloads is refused',
  t.val('delivery_svc', t.send('00000000-0000-0000-0000-000000000201', '00000000-0000-0000-0000-000000000100',
    '{00000000-0000-0000-0000-000000000101,00000000-0000-0000-0000-000000000102}', 1, repeat('18', 16))), 'ERR 22023');
select t.expect('D11 an empty device list is refused',
  t.val('delivery_svc', t.send('00000000-0000-0000-0000-000000000201', '00000000-0000-0000-0000-000000000100',
    '{}', 0, repeat('19', 16))), 'ERR 22023');
select t.expect('D12 a short idempotency key is refused',
  t.val('delivery_svc', t.send('00000000-0000-0000-0000-000000000201', '00000000-0000-0000-0000-000000000100',
    '{00000000-0000-0000-0000-000000000101,00000000-0000-0000-0000-000000000102}', 2, repeat('1a', 8))), 'ERR 23514');
select t.expect('D13 an oversized payload is refused',
  t.val('delivery_svc', $q$select count(*)::text from delivery.send('00000000-0000-0000-0000-000000000201',
    '00000000-0000-0000-0000-000000000100',
    '{00000000-0000-0000-0000-000000000101,00000000-0000-0000-0000-000000000102}',
    array[decode(repeat('aa', 262145), 'hex'), decode('aa', 'hex')], decode(repeat('1b', 16), 'hex'))$q$), 'ERR 23514');
select t.expect('D14 own other devices: sending device is excluded from the expected set',
  t.val('delivery_svc', t.send('00000000-0000-0000-0000-000000000201', '00000000-0000-0000-0000-000000000200',
    '{00000000-0000-0000-0000-000000000202}', 1, repeat('1c', 16))), '/');
select t.expect('D15 own sending device listed as a recipient is extra',
  t.val('delivery_svc', t.send('00000000-0000-0000-0000-000000000201', '00000000-0000-0000-0000-000000000200',
    '{00000000-0000-0000-0000-000000000201,00000000-0000-0000-0000-000000000202}', 2, repeat('1d', 16))),
  '/00000000-0000-0000-0000-000000000201');
select t.expect('D16 a lone device sending to its own account has no recipient',
  t.val('delivery_svc', t.send('00000000-0000-0000-0000-000000000101', '00000000-0000-0000-0000-000000000100',
    '{00000000-0000-0000-0000-000000000102}', 1, repeat('1e', 16))), '/');

-- Queue bound.
insert into delivery.envelopes (recipient_dev, payload, idempotency)
  select '00000000-0000-0000-0000-000000000202', decode('ab', 'hex'), decode(lpad(to_hex(i), 32, '0'), 'hex')
  from generate_series(1, 5000) i;
select t.expect('D17 a full recipient queue refuses new envelopes (all-or-nothing)',
  t.val('delivery_svc', t.send('00000000-0000-0000-0000-000000000101', '00000000-0000-0000-0000-000000000200',
    '{00000000-0000-0000-0000-000000000201,00000000-0000-0000-0000-000000000202}', 2, repeat('1f', 16)))
  || ' ' || t.pending('00000000-0000-0000-0000-000000000201'), 'ERR 54000 0');
delete from delivery.envelopes where recipient_dev = '00000000-0000-0000-0000-000000000202' and payload = decode('ab', 'hex');

-- Fetching.
insert into delivery.envelopes (recipient_dev, payload, idempotency, created_at, expires_at) values
  ('00000000-0000-0000-0000-000000000101', decode('ee', 'hex'), decode(repeat('21', 16), 'hex'), now() - interval '31 days', now() - interval '1 day'),
  ('00000000-0000-0000-0000-000000000103', decode('ef', 'hex'), decode(repeat('22', 16), 'hex'), now(), now() + interval '1 day');
select t.expect('R01 device fetches its own envelopes, expired ones excluded',
  t.val('delivery_svc', $q$select string_agg(encode(payload, 'hex'), ',') from delivery.fetch('00000000-0000-0000-0000-000000000101', 10)$q$), 'aa01');
select t.expect('R02 one device does not see another device''s envelopes',
  t.val('delivery_svc', $q$select string_agg(encode(payload, 'hex'), ',') from delivery.fetch('00000000-0000-0000-0000-000000000102', 10)$q$), 'aa02,aa01');
select t.expect('R03 a revoked device gets nothing',
  t.val('delivery_svc', $q$select count(*)::text from delivery.fetch('00000000-0000-0000-0000-000000000103', 10)$q$), '0');
insert into delivery.envelopes (recipient_dev, payload, idempotency)
  select '00000000-0000-0000-0000-000000000202', decode('ac', 'hex'), decode(lpad(to_hex(i), 32, '0'), 'hex')
  from generate_series(1, 150) i;
select t.expect('R04 fetch returns at most 100 envelopes',
  t.val('delivery_svc', $q$select count(*)::text from delivery.fetch('00000000-0000-0000-0000-000000000202', 1000)$q$), '100');
select t.expect('R05 purge removes expired envelopes',
  t.val('delivery_svc', 'select delivery.purge_expired()::text'), '1');

-- Acknowledging.
select t.expect('A01 ack of another device''s envelope removes nothing',
  t.val('delivery_svc', $q$select delivery.ack('00000000-0000-0000-0000-000000000102',
    array(select id from delivery.envelopes where recipient_dev = '00000000-0000-0000-0000-000000000101'))::text$q$)
  || t.pending('00000000-0000-0000-0000-000000000101'), '01');
select t.expect('A02 ack removes the device''s own envelopes',
  t.val('delivery_svc', $q$select delivery.ack('00000000-0000-0000-0000-000000000101',
    array(select id from delivery.envelopes where recipient_dev = '00000000-0000-0000-0000-000000000101'))::text$q$)
  || t.pending('00000000-0000-0000-0000-000000000101'), '10');

-- Isolation.
select t.expect('X01 delivery_svc cannot read device identity keys',
  t.try('delivery_svc', 'select identity_key from devices.devices'), '42501');
select t.expect('X02 delivery_svc cannot read usernames',
  t.try('delivery_svc', 'select username from identity.accounts'), '42501');
select t.expect('X03 delivery_svc cannot read prekeys',
  t.try('delivery_svc', 'select * from keys.signed_prekeys'), '42501');
select t.expect('X04 delivery_svc cannot alter stored envelopes',
  t.try('delivery_svc', $q$update delivery.envelopes set payload = decode('00', 'hex')$q$), '42501');
select t.expect('X05 keys_svc cannot send envelopes',
  t.try('keys_svc', t.send('00000000-0000-0000-0000-000000000201', '00000000-0000-0000-0000-000000000100',
    '{00000000-0000-0000-0000-000000000101,00000000-0000-0000-0000-000000000102}', 2, repeat('31', 16))), '42501');
select t.expect('X06 auth_svc cannot fetch envelopes',
  t.try('auth_svc', $q$select * from delivery.fetch('00000000-0000-0000-0000-000000000101', 10)$q$), '42501');

\echo ALL MESSAGE DELIVERY TESTS PASSED
