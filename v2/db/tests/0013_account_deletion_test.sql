-- Tests for migration 0013 (account deletion). New fixtures: account
-- ...a00 (devices a01, a02) to delete, account ...b00 (device b01) that
-- must stay untouched.
\set ON_ERROR_STOP 1
set client_min_messages = notice;

-- Rows naming an account or any of its devices, in every table except the
-- audit log. Found from the catalog, so a table added later is covered.
create or replace function t.leftovers(acct uuid) returns text language plpgsql as $f$
declare
  devs uuid[];
  c record;
  n bigint;
  total bigint := 0;
  found text := '';
begin
  select coalesce(array_agg(id), '{}') into devs from devices.devices where account_id = acct;
  for c in
    select table_schema, table_name, column_name from information_schema.columns
    where data_type = 'uuid'
      and column_name in ('id', 'account_id', 'device_id', 'recipient_dev', 'owner_device')
      and table_schema not in ('audit', 't', 'pg_catalog', 'information_schema')
      and (table_schema, table_name) in (select table_schema, table_name from information_schema.tables
                                         where table_type = 'BASE TABLE')
  loop
    execute format('select count(*) from %I.%I where %I = $1 or %I = any($2)',
                   c.table_schema, c.table_name, c.column_name, c.column_name)
      into n using acct, devs;
    if n > 0 then
      found := found || c.table_schema || '.' || c.table_name || '.' || c.column_name || '=' || n || ' ';
      total := total + n;
    end if;
  end loop;
  return case when total = 0 then 'none' else trim(found) end;
end $f$;

-- An account with something in every table that can name it.
select auth.register_account(
  '00000000-0000-0000-0000-000000000a00', 'delia_gone', decode(repeat('da', 16), 'hex'), '{"cred":"d"}',
  decode(repeat('71', 33), 'hex'), 51, decode(repeat('72', 32), 'hex'), t.h('dl-r0'), t.h('dl-a0'));
select auth.login_new_device(
  '00000000-0000-0000-0000-000000000a00', decode(repeat('da', 16), 'hex'), '{"cred":"d2"}',
  decode(repeat('73', 33), 'hex'), 52, decode(repeat('74', 32), 'hex'), t.h('dl-r1'), t.h('dl-a1'));
insert into identity.accounts (id, username) values ('00000000-0000-0000-0000-000000000b00', 'barry_stays');
insert into identity.passkeys (credential_id, account_id, credential)
  values (decode(repeat('db', 16), 'hex'), '00000000-0000-0000-0000-000000000b00', '{"cred":"b"}');
insert into devices.devices (id, account_id, identity_key, registration_id) values
  ('00000000-0000-0000-0000-000000000b01', '00000000-0000-0000-0000-000000000b00', decode(repeat('75', 33), 'hex'), 53);
do $$
declare
  d uuid;
begin
  for d in select id from devices.devices
           where account_id in ('00000000-0000-0000-0000-000000000a00', '00000000-0000-0000-0000-000000000b00')
  loop
    insert into keys.signed_prekeys (device_id, key_id, public_key, signature)
      values (d, 1, decode(repeat('01', 33), 'hex'), decode(repeat('02', 64), 'hex'));
    insert into keys.kem_prekeys (device_id, key_id, public_key, signature)
      values (d, 1, decode(repeat('03', 1569), 'hex'), decode(repeat('04', 64), 'hex'));
    insert into keys.one_time_prekeys (device_id, key_id, public_key) values (d, 1, decode(repeat('05', 33), 'hex'));
    insert into keys.mls_key_packages (device_id, key_package) values (d, '\x0607');
    insert into keys.mls_identities (device_id, signature_key, signature)
      values (d, decode(repeat('08', 32), 'hex'), decode(repeat('09', 64), 'hex'));
    insert into delivery.envelopes (recipient_dev, payload, idempotency)
      values (d, '\x0a0b', decode(repeat('0c', 16), 'hex'));
    insert into delivery.push_tokens (device_id, platform, token) values (d, 'fcm', 'tok' || replace(d::text, '-', ''));
    insert into media.blobs (owner_device, size_bytes) values (d, 10);
  end loop;
end $$;
insert into delivery.access_keys (account_id, key_hash) values
  ('00000000-0000-0000-0000-000000000a00', decode(repeat('0d', 32), 'hex')),
  ('00000000-0000-0000-0000-000000000b00', decode(repeat('0e', 32), 'hex'));
insert into keys.profiles (account_id, version, commitment, name) values
  ('00000000-0000-0000-0000-000000000a00', decode(repeat('0f', 32), 'hex'), '\x10', decode(repeat('11', 81), 'hex')),
  ('00000000-0000-0000-0000-000000000b00', decode(repeat('12', 32), 'hex'), '\x13', decode(repeat('14', 81), 'hex'));
insert into auth.webauthn_ceremonies (kind, state, account_id)
  values ('delete', '{}', '00000000-0000-0000-0000-000000000a00');

select t.expect('AD01 the fixture account is present in every table that can name it',
  (select count(*)::text from regexp_split_to_table(t.leftovers('00000000-0000-0000-0000-000000000a00'), ' ')), '17');
select t.expect('AD02 auth_svc reads only the account''s own passkeys',
  t.val('auth_svc', $q$select string_agg(credential->>'cred', ',') from auth.account_passkeys('00000000-0000-0000-0000-000000000a00')$q$), 'd2');
select t.expect('AD03 a passkey of another account deletes nothing',
  t.val('auth_svc', $q$select auth.delete_account('00000000-0000-0000-0000-000000000a00', decode(repeat('db', 16), 'hex'))::text$q$)
  || (select count(*)::text from identity.accounts where id = '00000000-0000-0000-0000-000000000a00'), 'false1');
select t.expect('AD04 an unknown credential deletes nothing',
  t.val('auth_svc', $q$select auth.delete_account('00000000-0000-0000-0000-000000000a00', decode(repeat('ee', 16), 'hex'))::text$q$), 'false');
select t.expect('AD05 other services cannot delete accounts',
  t.try('keys_svc', $q$select auth.delete_account('00000000-0000-0000-0000-000000000a00', decode(repeat('da', 16), 'hex'))$q$)
  || t.try('delivery_svc', $q$select auth.delete_account('00000000-0000-0000-0000-000000000a00', decode(repeat('da', 16), 'hex'))$q$)
  || t.try('auth_svc', $q$delete from identity.accounts where id = '00000000-0000-0000-0000-000000000a00'$q$),
  '425014250142501');
select t.expect('AD06 the session works before deletion',
  (select count(*)::text from auth.authenticate(t.h('dl-a1'))), '1');
select t.expect('AD07 auth_svc deletes the account with its own passkey',
  t.val('auth_svc', $q$select auth.delete_account('00000000-0000-0000-0000-000000000a00', decode(repeat('da', 16), 'hex'))::text$q$), 'true');
select t.expect('AD08 nothing in any table names the account or its devices',
  t.leftovers('00000000-0000-0000-0000-000000000a00'), 'none');
select t.expect('AD09 its sessions no longer authenticate',
  (select count(*)::text from auth.authenticate(t.h('dl-a0')))
  || (select count(*)::text from auth.authenticate(t.h('dl-a1'))), '00');
select t.expect('AD10 the other account is untouched',
  (select count(*)::text from regexp_split_to_table(t.leftovers('00000000-0000-0000-0000-000000000b00'), ' ')), '14');
select t.expect('AD11 the deletion is audited by account id only, chained to the previous event',
  (select count(*)::text from audit.events where event_type = 'account.deleted'
     and account_id = '00000000-0000-0000-0000-000000000a00' and device_id is null)
  || (select (e.hash = audit.row_digest(e.prev_hash, e)
               and e.prev_hash = (select p.hash from audit.events p where p.id < e.id order by p.id desc limit 1))::text
      from audit.events e where e.event_type = 'account.deleted'), '1true');
select t.expect('AD12 deleting again is a no-op',
  t.val('auth_svc', $q$select auth.delete_account('00000000-0000-0000-0000-000000000a00', decode(repeat('da', 16), 'hex'))::text$q$), 'false');
select t.expect('AD13 the username is free again',
  t.try('auth_svc', $q$select auth.register_account(
    '00000000-0000-0000-0000-000000000a09', 'delia_gone', decode(repeat('dc', 16), 'hex'), '{}',
    decode(repeat('76', 33), 'hex'), 54, decode(repeat('77', 32), 'hex'), t.h('dl-r9'), t.h('dl-a9'))$q$), 'ok');
select t.expect('AD14 delete ceremonies are a valid kind, others are not',
  t.try(current_user, $q$insert into auth.webauthn_ceremonies (kind, state, account_id) values ('delete', '{}', gen_random_uuid())$q$)
  || t.try(current_user, $q$insert into auth.webauthn_ceremonies (kind, state, account_id) values ('wipe', '{}', gen_random_uuid())$q$),
  'ok23514');
