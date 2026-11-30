-- Tests for migration 0010 (group ordering).
\set ON_ERROR_STOP 1
set client_min_messages = notice;

create or replace function t.auth(tok text, ep text, nxt text) returns text language sql as $f$
  select format($q$select accepted || '/' || epoch from delivery.group_authorize(decode(repeat('9a', 16), 'hex'),
    %s, %s, %s)$q$,
    case when tok is null then 'null' else format('sha256(decode(%L, ''hex''))', tok) end,
    coalesce(ep, 'null'),
    case when nxt is null then 'null' else format('sha256(decode(%L, ''hex''))', nxt) end)
$f$;
grant execute on function t.auth(text, text, text) to public;

select t.expect('G01 create a group with the epoch-0 token hash',
  t.try('delivery_svc', $q$select delivery.create_group(decode(repeat('9a', 16), 'hex'), sha256(decode('00', 'hex')))$q$), 'ok');
select t.expect('G02 the same group id cannot be created twice',
  t.try('delivery_svc', $q$select delivery.create_group(decode(repeat('9a', 16), 'hex'), sha256(decode('ff', 'hex')))$q$), '23505');
select t.expect('G03 short group ids are refused',
  t.try('delivery_svc', $q$select delivery.create_group(decode('01', 'hex'), sha256(decode('00', 'hex')))$q$), '23514');
select t.expect('G04 application message with the current token is allowed',
  t.val('delivery_svc', t.auth('00', null, null)), 'true/0');
select t.expect('G05 wrong token is denied', t.val('delivery_svc', t.auth('01', null, null)), 'ERR 28000');
select t.expect('G06 missing token is denied', t.val('delivery_svc', t.auth(null, null, null)), 'ERR 28000');
select t.expect('G07 unknown group is denied like a wrong token',
  t.val('delivery_svc', $q$select accepted::text from delivery.group_authorize(decode(repeat('9b', 16), 'hex'),
    sha256(decode('00', 'hex')), null, null)$q$), 'ERR 28000');
select t.expect('G08 a commit for the current epoch advances it',
  t.val('delivery_svc', t.auth('00', '0', '11')), 'true/1');
select t.expect('G09 a racing commit with the previous token is told stale, epoch unchanged',
  t.val('delivery_svc', t.auth('00', '0', '12')) || ' ' || (select epoch::text from delivery.groups), 'false/1 1');
select t.expect('G09b an application message with the previous token is told stale, not stored',
  t.val('delivery_svc', t.auth('00', null, null)), 'false/1');
select t.expect('G10 a concurrent commit with the new token but the old epoch is stale',
  t.val('delivery_svc', t.auth('11', '0', '12')) || ' ' || (select epoch::text from delivery.groups), 'false/1 1');
select t.expect('G11 commit needs the next token hash',
  t.val('delivery_svc', t.auth('11', '1', null)), 'ERR 22023');
select t.expect('G12 the next token only comes with a commit',
  t.val('delivery_svc', t.auth('11', null, '12')), 'ERR 22023');
select t.expect('G13 retry for the current epoch is accepted',
  t.val('delivery_svc', t.auth('11', '1', '12')), 'true/2');
select t.expect('G14 only token hashes are stored',
  (select encode(token_hash, 'hex') from delivery.groups), encode(sha256(decode('12', 'hex')), 'hex'));
select t.expect('G15 a token two epochs old is denied',
  t.val('delivery_svc', t.auth('00', null, null)), 'ERR 28000');
select t.expect('X01 keys_svc cannot read groups', t.try('keys_svc', 'select * from delivery.groups'), '42501');
select t.expect('X02 auth_svc cannot authorise group writes',
  t.try('auth_svc', t.auth('12', null, null)), '42501');

\echo ALL GROUP DELIVERY TESTS PASSED
