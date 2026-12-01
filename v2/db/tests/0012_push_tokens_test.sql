-- Tests for migration 0012 (push tokens). Reuses fixtures from 0006:
-- account ...100 (devices 101, 102; 103 revoked), ...200 (201-203),
-- deleted account ...300 (device 301).
\set ON_ERROR_STOP 1
set client_min_messages = notice;

create or replace function t.setp(dev text, plat text, tok text) returns text language sql as $f$
  select format($q$select delivery.set_push_token(%L, %L, %L)$q$, dev, plat, tok)
$f$;
create or replace function t.targets(devs text) returns text language sql as $f$
  select format($q$select coalesce(string_agg(platform || ':' || left(token, 6), ',' order by token), '-')
    from delivery.push_targets(%L::uuid[])$q$, devs)
$f$;
grant execute on function t.setp(text, text, text), t.targets(text) to public;

select t.expect('PT01 active device registers an FCM token',
  t.try('delivery_svc', t.setp('00000000-0000-0000-0000-000000000101', 'fcm', 'tokAAA' || repeat('a', 40))), 'ok');
select t.expect('PT02 another device registers an APNs token',
  t.try('delivery_svc', t.setp('00000000-0000-0000-0000-000000000201', 'apns', 'tokBBB' || repeat('b', 58))), 'ok');
select t.expect('PT03 targets are returned only for the listed devices',
  t.val('delivery_svc', t.targets('{00000000-0000-0000-0000-000000000101,00000000-0000-0000-0000-000000000102}')), 'fcm:tokAAA');
select t.expect('PT04 re-registering replaces the device''s token (one per device)',
  t.try('delivery_svc', t.setp('00000000-0000-0000-0000-000000000101', 'fcm', 'tokCCC' || repeat('c', 40)))
  || t.val('delivery_svc', t.targets('{00000000-0000-0000-0000-000000000101}'))
  || (select count(*)::text from delivery.push_tokens where device_id = '00000000-0000-0000-0000-000000000101'),
  'okfcm:tokCCC1');
select t.expect('PT05 a token moved to another device is taken off the old one',
  t.try('delivery_svc', t.setp('00000000-0000-0000-0000-000000000102', 'fcm', 'tokCCC' || repeat('c', 40)))
  || t.val('delivery_svc', t.targets('{00000000-0000-0000-0000-000000000101}'))
  || t.val('delivery_svc', t.targets('{00000000-0000-0000-0000-000000000102}')),
  'ok-fcm:tokCCC');
select t.expect('PT06 revoked device cannot register',
  t.try('delivery_svc', t.setp('00000000-0000-0000-0000-000000000103', 'fcm', repeat('d', 40))), '28000');
select t.expect('PT07 deleted account cannot register',
  t.try('delivery_svc', t.setp('00000000-0000-0000-0000-000000000301', 'fcm', repeat('e', 40))), '28000');
select t.expect('PT08 unknown platform is refused',
  t.try('delivery_svc', t.setp('00000000-0000-0000-0000-000000000101', 'sms', repeat('f', 40))), '23514');
select t.expect('PT09 short or malformed tokens are refused',
  t.try('delivery_svc', t.setp('00000000-0000-0000-0000-000000000101', 'fcm', 'short'))
  || t.try('delivery_svc', t.setp('00000000-0000-0000-0000-000000000101', 'fcm', repeat('g', 40) || ' ; drop')),
  '2351423514');
insert into delivery.push_tokens (device_id, platform, token)
  values ('00000000-0000-0000-0000-000000000103', 'fcm', 'tokREV' || repeat('h', 40)),
         ('00000000-0000-0000-0000-000000000301', 'fcm', 'tokDEL' || repeat('i', 40));
select t.expect('PT10 tokens of revoked devices and deleted accounts are never targets',
  t.val('delivery_svc', t.targets('{00000000-0000-0000-0000-000000000103,00000000-0000-0000-0000-000000000301}')), '-');
select t.expect('PT11 drop by token (provider said unregistered)',
  t.try('delivery_svc', $q$select delivery.drop_push_token('apns', 'tokBBB' || repeat('b', 58))$q$)
  || t.val('delivery_svc', t.targets('{00000000-0000-0000-0000-000000000201}')), 'ok-');
select t.expect('PT12 clear by device (push turned off)',
  t.try('delivery_svc', $q$select delivery.clear_push_token('00000000-0000-0000-0000-000000000102')$q$)
  || t.val('delivery_svc', t.targets('{00000000-0000-0000-0000-000000000102}')), 'ok-');
select t.expect('PT13 other services cannot read tokens',
  t.try('keys_svc', 'select * from delivery.push_tokens') || t.try('auth_svc', 'select * from delivery.push_tokens'),
  '4250142501');
insert into identity.accounts (id, username) values ('00000000-0000-0000-0000-000000000900', 'wanda_push');
insert into devices.devices (id, account_id, identity_key, registration_id) values
  ('00000000-0000-0000-0000-000000000901', '00000000-0000-0000-0000-000000000900', decode(repeat('d1', 33), 'hex'), 41);
select t.expect('PT14 a new device registers a token',
  t.try('delivery_svc', t.setp('00000000-0000-0000-0000-000000000901', 'fcm', 'tokWWW' || repeat('w', 40))), 'ok');
delete from devices.devices where id = '00000000-0000-0000-0000-000000000901';
select t.expect('PT15 deleting the device removes its token',
  (select count(*)::text from delivery.push_tokens where token like 'tokWWW%'), '0');
