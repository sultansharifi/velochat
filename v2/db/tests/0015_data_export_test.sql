-- Tests for migration 0015 (account data export). New fixtures: account
-- ...e00 with two devices, account ...e50 whose data must not appear.
\set ON_ERROR_STOP 1
set client_min_messages = notice;

select auth.register_account(
  '00000000-0000-0000-0000-000000000e00', 'exa_export', decode(repeat('e1', 16), 'hex'), '{"cred":"e"}',
  decode(repeat('21', 33), 'hex'), 61, decode(repeat('22', 32), 'hex'), t.h('ex-r0'), t.h('ex-a0'));
select auth.login_new_device(
  '00000000-0000-0000-0000-000000000e00', decode(repeat('e1', 16), 'hex'), '{"cred":"e2"}',
  decode(repeat('23', 33), 'hex'), 62, decode(repeat('24', 32), 'hex'), t.h('ex-r1'), t.h('ex-a1'));
select auth.register_account(
  '00000000-0000-0000-0000-000000000e50', 'oscar_other', decode(repeat('e5', 16), 'hex'), '{"cred":"o"}',
  decode(repeat('25', 33), 'hex'), 63, decode(repeat('26', 32), 'hex'), t.h('ex-r5'), t.h('ex-a5'));
do $$
declare d uuid;
begin
  for d in select id from devices.devices where account_id = '00000000-0000-0000-0000-000000000e00' loop
    insert into keys.one_time_prekeys (device_id, key_id, public_key)
      select d, g, decode(repeat('31', 33), 'hex') from generate_series(1, 3) g;
    insert into delivery.envelopes (recipient_dev, payload, idempotency)
      values (d, '\x5345435245545f454e56454c4f5045', decode(repeat('32', 16), 'hex'));
    insert into delivery.push_tokens (device_id, platform, token)
      values (d, 'fcm', 'PUSHSECRET' || replace(d::text, '-', ''));
  end loop;
end $$;
insert into delivery.access_keys (account_id, key_hash)
  values ('00000000-0000-0000-0000-000000000e00', decode(repeat('ac', 32), 'hex'));
insert into keys.profiles (account_id, version, commitment, name)
  values ('00000000-0000-0000-0000-000000000e00', decode(repeat('ab', 32), 'hex'), '\x01', decode(repeat('cd', 285), 'hex'));
select identity.lookup_username('00000000-0000-0000-0000-000000000e00', 'oscar_other');

create temp table ex (doc jsonb);
grant all on ex to public;
select t.expect('EX01 auth_svc can export an account',
  t.try('auth_svc', $q$insert into ex select auth.export_account('00000000-0000-0000-0000-000000000e00')$q$), 'ok');
select t.expect('EX02 account, passkey, both devices and both sessions are listed',
  (select doc->'account'->>'username' || '/' || jsonb_array_length(doc->'passkeys') || '/'
          || jsonb_array_length(doc->'devices') || '/' || jsonb_array_length(doc->'sessions') from ex),
  'exa_export/1/2/2');
select t.expect('EX03 public keys are exported byte for byte',
  (select decode(doc->'devices'->0->>'identity_key', 'base64') = decode(repeat('21', 33), 'hex')
      and decode(doc->'passkeys'->0->>'credential_id', 'base64') = decode(repeat('e1', 16), 'hex')
      and decode(doc->'profile'->>'name_ciphertext', 'base64') = decode(repeat('cd', 285), 'hex')
   from ex)::text, 'true');
select t.expect('EX04 counts, push platform, access key, lookups and security events',
  (select (doc->'devices'->0->>'one_time_prekeys') || '/' || (doc->'devices'->0->>'queued_envelopes') || '/'
          || (doc->'devices'->0->'push'->>'platform') || '/' || (doc->>'unidentified_access_key') || '/'
          || (doc->'username_lookups'->>'day_count') || '/' || jsonb_array_length(doc->'security_events') from ex),
  '3/1/fcm/true/1/2');
select t.expect('EX05 no token hash, push token, access key hash or envelope content is exported',
  (select (doc::text like '%PUSHSECRET%')::text
          || (strpos(doc::text, translate(encode(t.h('ex-a0'), 'base64'), E'\n', '')) > 0)::text
          || (strpos(doc::text, 'SECRET_ENVELOPE') > 0)::text
          || (strpos(doc::text, translate(encode(decode(repeat('ac', 32), 'hex'), 'base64'), E'\n', '')) > 0)::text
   from ex), 'falsefalsefalsefalse');
select t.expect('EX06 nothing of another account appears',
  (select (strpos(doc::text, '00000000-0000-0000-0000-000000000e50') > 0)::text
          || (strpos(doc::text, 'oscar_other') > 0)::text
          || (strpos(doc::text, translate(encode(decode(repeat('25', 33), 'hex'), 'base64'), E'\n', '')) > 0)::text
   from ex), 'falsefalsefalse');
select t.expect('EX07 a deleted or unknown account exports nothing',
  t.val('auth_svc', $q$select coalesce(auth.export_account(gen_random_uuid())::text, 'none')$q$), 'none');
select t.expect('EX08 other services cannot export',
  t.try('keys_svc', $q$select auth.export_account('00000000-0000-0000-0000-000000000e00')$q$)
  || t.try('delivery_svc', $q$select auth.export_account('00000000-0000-0000-0000-000000000e00')$q$), '4250142501');
