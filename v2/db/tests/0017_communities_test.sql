-- Tests for migration 0017 (communities). Runs after 0016's tests.
-- Fixtures: community owner ...f00, another channel owner ...f10, a reader
-- ...f20, a moderator ...f30.
\set ON_ERROR_STOP 1
set client_min_messages = notice;

insert into identity.accounts (id, username) values
  ('00000000-0000-0000-0000-000000000f00', 'cora_owner'),
  ('00000000-0000-0000-0000-000000000f10', 'dan_owner'),
  ('00000000-0000-0000-0000-000000000f20', 'rae_reader'),
  ('00000000-0000-0000-0000-000000000f30', 'max_mod');
insert into channels.moderators (account_id) values ('00000000-0000-0000-0000-000000000f30');
select channels.create_channel('00000000-0000-0000-0000-000000000f00', 'cora_news', 'Cora News', '');
select channels.create_channel('00000000-0000-0000-0000-000000000f00', 'cora_jobs', 'Cora Jobs', '');
select channels.create_channel('00000000-0000-0000-0000-000000000f00', 'cora_misc', 'Cora Misc', '');
select channels.create_channel('00000000-0000-0000-0000-000000000f10', 'dan_daily', 'Dan Daily', '');
-- Dan is an admin (not owner) of cora_misc.
insert into channels.admins (channel_id, account_id, role)
  select id, '00000000-0000-0000-0000-000000000f10', 'admin' from channels.channels where handle = 'cora_misc';

create or replace function t.ch(h text) returns uuid language sql stable as
  $f$ select id from channels.channels where handle = h $f$;
create or replace function t.cm(h text) returns uuid language sql stable as
  $f$ select id from channels.communities where handle = h $f$;
grant execute on function t.ch(text), t.cm(text) to public;

-- Create ---------------------------------------------------------------------
select t.expect('CM01 an account creates a community and owns it',
  t.try('channels_svc', $q$select channels.create_community('00000000-0000-0000-0000-000000000f00', 'cora_town', 'Cora Town', 'all of Cora')$q$)
  || t.q($q$select owner_id::text from channels.communities where handle = 'cora_town'$q$),
  'ok00000000-0000-0000-0000-000000000f00');
select t.expect('CM02 community handles are unique, lower-case, 5-32 chars; titles not empty',
  t.try('channels_svc', $q$select channels.create_community('00000000-0000-0000-0000-000000000f10', 'cora_town', 'x', '')$q$)
  || t.try('channels_svc', $q$select channels.create_community('00000000-0000-0000-0000-000000000f10', 'Dan_Town', 'x', '')$q$)
  || t.try('channels_svc', $q$select channels.create_community('00000000-0000-0000-0000-000000000f10', 'dan', 'x', '')$q$)
  || t.try('channels_svc', $q$select channels.create_community('00000000-0000-0000-0000-000000000f10', 'dan_town', '', '')$q$),
  '23505235142351423514');
select t.expect('CM03 at most 5 communities per account',
  (select string_agg(t.try('channels_svc', format($q$select channels.create_community('00000000-0000-0000-0000-000000000f10', 'dan_town%s', 'Dan', '')$q$, i)), ',' order by i)
   from generate_series(1, 6) i),
  'ok,ok,ok,ok,ok,VL429');

-- Listing channels -------------------------------------------------------------
select t.expect('CM04 the owner lists only channels it owns too',
  t.cs($q$select channels.community_add_channel('00000000-0000-0000-0000-000000000f00', t.cm('cora_town'), t.ch('cora_news'))::text$q$)
  || t.cs($q$select channels.community_add_channel('00000000-0000-0000-0000-000000000f00', t.cm('cora_town'), t.ch('dan_daily'))::text$q$)
  || t.cs($q$select channels.community_add_channel('00000000-0000-0000-0000-000000000f10', t.cm('cora_town'), t.ch('dan_daily'))::text$q$)
  || t.cs($q$select channels.community_add_channel('00000000-0000-0000-0000-000000000f10', t.cm('dan_town1'), t.ch('cora_misc'))::text$q$),
  'truefalsefalsefalse');
select t.expect('CM05 a channel is in at most one community',
  t.cs($q$select channels.community_add_channel('00000000-0000-0000-0000-000000000f00', t.cm('cora_town'), t.ch('cora_news'))::text$q$)
  || t.try('channels_svc', $q$select channels.create_community('00000000-0000-0000-0000-000000000f00', 'cora_city', 'Cora City', '')$q$)
  || t.cs($q$select channels.community_add_channel('00000000-0000-0000-0000-000000000f00', t.cm('cora_city'), t.ch('cora_news'))::text$q$),
  'falseokfalse');
select channels.community_add_channel('00000000-0000-0000-0000-000000000f00', t.cm('cora_town'), t.ch('cora_jobs'));
update channels.community_channels set added_at = added_at - interval '1 minute' where channel_id = t.ch('cora_news');
select t.expect('CM06 readers see the listed channels in order, suspended ones hidden',
  t.cs($q$select string_agg(handle, ',') from channels.community_list(t.cm('cora_town'))$q$)
  || '/' || (select t.q($q$update channels.channels set suspended_at = now(), suspend_reason = 'spam' where handle = 'cora_jobs' returning 'x'$q$))
  || '/' || t.cs($q$select string_agg(handle, ',') from channels.community_list(t.cm('cora_town'))$q$),
  'cora_news,cora_jobs/x/cora_news');
update channels.channels set suspended_at = null, suspend_reason = null where handle = 'cora_jobs';
select t.expect('CM07 a reader cannot take a channel out; the channel''s own owner can',
  t.cs($q$select channels.community_remove_channel('00000000-0000-0000-0000-000000000f20', t.cm('cora_town'), t.ch('cora_jobs'))::text$q$)
  || t.cs($q$select channels.community_remove_channel('00000000-0000-0000-0000-000000000f10', t.cm('cora_town'), t.ch('cora_jobs'))::text$q$)
  || t.cs($q$select channels.community_remove_channel('00000000-0000-0000-0000-000000000f00', t.cm('cora_town'), t.ch('cora_jobs'))::text$q$)
  || t.cs($q$select count(*)::text from channels.community_list(t.cm('cora_town'))$q$),
  'falsefalsetrue1');

-- A full community (50 channels; made directly, past the 10-channel limit).
insert into channels.channels (handle, title) select 'bulk_' || i, 'Bulk' from generate_series(1, 51) i;
insert into channels.admins (channel_id, account_id, role)
  select id, '00000000-0000-0000-0000-000000000f00', 'owner' from channels.channels where handle like 'bulk\_%';
insert into channels.community_channels (community_id, channel_id)
  select t.cm('cora_city'), id from channels.channels where handle ~ '^bulk_([1-9]|[1-4][0-9]|50)$';
select t.expect('CM08 at most 50 channels per community',
  t.cs($q$select channels.community_add_channel('00000000-0000-0000-0000-000000000f00', t.cm('cora_city'), t.ch('bulk_51'))::text$q$),
  'false');

-- Moderation -------------------------------------------------------------------
select t.expect('CM09 only moderators suspend, with a reason category',
  t.try('channels_svc', $q$select channels.suspend_community('00000000-0000-0000-0000-000000000f20', t.cm('cora_city'), 'spam')$q$)
  || t.try('channels_svc', $q$select channels.suspend_community('00000000-0000-0000-0000-000000000f30', t.cm('cora_city'), 'looks bad')$q$)
  || t.try('channels_svc', $q$select channels.suspend_community('00000000-0000-0000-0000-000000000f30', t.cm('cora_city'), null)$q$),
  '425012202322023');
select t.expect('CM10 a suspended community is hidden and frozen; the suspension is audited once',
  t.cs($q$select channels.suspend_community('00000000-0000-0000-0000-000000000f30', t.cm('cora_city'), 'spam')::text$q$)
  || t.cs($q$select channels.suspend_community('00000000-0000-0000-0000-000000000f30', t.cm('cora_city'), 'spam')::text$q$)
  || t.cs($q$select count(*)::text from channels.community_by_handle('cora_city')$q$)
  || t.cs($q$select count(*)::text from channels.community_list(t.cm('cora_city'))$q$)
  || t.cs($q$select channels.community_add_channel('00000000-0000-0000-0000-000000000f00', t.cm('cora_city'), t.ch('cora_jobs'))::text$q$)
  || t.q($q$select count(*)::text from audit.events where event_type = 'channel.moderation.suspend_community'
            and account_id = '00000000-0000-0000-0000-000000000f30'$q$)
  || t.q($q$select count(*)::text from channels.channels where handle like 'bulk\_%' and suspended_at is null$q$),
  'truefalse00false151');
select t.expect('CM11 channels_svc cannot lift or set a suspension itself, nor move channels between communities',
  t.try('channels_svc', $q$update channels.communities set suspended_at = null$q$)
  || t.try('channels_svc', $q$update channels.community_channels set community_id = community_id$q$),
  '4250142501');
select t.expect('CM12 other services cannot touch communities',
  t.try('delivery_svc', $q$select count(*) from channels.communities$q$)
  || t.try('keys_svc', $q$select count(*) from channels.community_channels$q$)
  || t.try('auth_svc', $q$select channels.create_community('00000000-0000-0000-0000-000000000f20', 'rae_town', 'x', '')$q$),
  '425014250142501');

-- Export and deletion ----------------------------------------------------------
select t.expect('CM13 the export lists owned communities with their channel counts',
  t.val('auth_svc', $q$select string_agg((c->>'handle') || ':' || (c->>'channels'), ',' order by c->>'handle')
     from jsonb_array_elements(channels.export_for('00000000-0000-0000-0000-000000000f00')->'communities_owned') c$q$),
  'cora_city:50,cora_town:1');
delete from identity.accounts where id = '00000000-0000-0000-0000-000000000f10';
select t.expect('CM14 deleting an owner deletes its communities, not channels listed elsewhere',
  t.q($q$select count(*)::text from channels.communities where handle like 'dan_town%'$q$)
  || t.q($q$select count(*)::text from channels.channels where handle = 'cora_misc'$q$)
  || t.q($q$select count(*)::text from channels.community_list(t.cm('cora_town'))$q$),
  '011');
