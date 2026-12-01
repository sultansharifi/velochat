-- Tests for migration 0016 (public channels and moderation). Fixtures:
-- owner ...d00, second admin ...d10, readers ...d20 and ...d21, moderator
-- ...d30, owner of a second channel ...d40.
\set ON_ERROR_STOP 1
set client_min_messages = notice;

insert into identity.accounts (id, username) values
  ('00000000-0000-0000-0000-000000000d00', 'olga_owner'),
  ('00000000-0000-0000-0000-000000000d10', 'adam_admin'),
  ('00000000-0000-0000-0000-000000000d20', 'rita_reader'),
  ('00000000-0000-0000-0000-000000000d21', 'rolf_reader'),
  ('00000000-0000-0000-0000-000000000d30', 'mona_mod'),
  ('00000000-0000-0000-0000-000000000d40', 'otto_owner');
insert into channels.moderators (account_id) values ('00000000-0000-0000-0000-000000000d30');

create or replace function t.cs(q text) returns text language plpgsql as $f$
begin
  return t.val('channels_svc', q);
end $f$;
grant execute on function t.cs(text) to public;
-- As the test owner, with a fresh snapshot (sees writes made earlier in the
-- same statement through t.cs / t.try).
create or replace function t.q(q text) returns text language plpgsql volatile as $f$
declare v text;
begin
  execute q into v;
  return v;
end $f$;

-- Create ---------------------------------------------------------------------
select t.expect('CH01 an account creates a channel and owns it',
  t.try('channels_svc', $q$select channels.create_channel('00000000-0000-0000-0000-000000000d00', 'olga_news', 'Olga News', 'daily')$q$)
  || t.q($q$select role from channels.admins a join channels.channels c on c.id = a.channel_id
      where c.handle = 'olga_news' and a.account_id = '00000000-0000-0000-0000-000000000d00'$q$),
  'okowner');
select t.expect('CH02 handles are unique and must be lower-case, 5-32 chars',
  t.try('channels_svc', $q$select channels.create_channel('00000000-0000-0000-0000-000000000d40', 'olga_news', 'x', '')$q$)
  || t.try('channels_svc', $q$select channels.create_channel('00000000-0000-0000-0000-000000000d40', 'Olga_News', 'x', '')$q$)
  || t.try('channels_svc', $q$select channels.create_channel('00000000-0000-0000-0000-000000000d40', 'abc', 'x', '')$q$)
  || t.try('channels_svc', $q$select channels.create_channel('00000000-0000-0000-0000-000000000d40', 'otto_feed', '', '')$q$),
  '23505235142351423514');
select t.expect('CH03 at most 10 owned channels per account',
  (select string_agg(t.try('channels_svc', format($q$select channels.create_channel('00000000-0000-0000-0000-000000000d40', 'otto_%s', 'Otto', '')$q$, 'feed' || i)), ',' order by i)
   from generate_series(1, 11) i),
  'ok,ok,ok,ok,ok,ok,ok,ok,ok,ok,VL429');

-- Admins and publishing --------------------------------------------------------
select t.expect('CH04 only the owner adds admins, and not itself',
  t.cs($q$select channels.set_admin('00000000-0000-0000-0000-000000000d20', (select id from channels.channels where handle = 'olga_news'), '00000000-0000-0000-0000-000000000d20', true)::text$q$)
  || t.cs($q$select channels.set_admin('00000000-0000-0000-0000-000000000d00', (select id from channels.channels where handle = 'olga_news'), '00000000-0000-0000-0000-000000000d00', true)::text$q$)
  || t.cs($q$select channels.set_admin('00000000-0000-0000-0000-000000000d00', (select id from channels.channels where handle = 'olga_news'), '00000000-0000-0000-0000-000000000d10', true)::text$q$),
  'falsefalsetrue');
select t.expect('CH05 owner and admin publish, a reader cannot',
  (t.cs($q$select channels.publish('00000000-0000-0000-0000-000000000d00', (select id from channels.channels where handle = 'olga_news'), 'first post') is not null$q$))
  || (t.cs($q$select channels.publish('00000000-0000-0000-0000-000000000d10', (select id from channels.channels where handle = 'olga_news'), 'second post') is not null$q$))
  || coalesce(t.cs($q$select channels.publish('00000000-0000-0000-0000-000000000d20', (select id from channels.channels where handle = 'olga_news'), 'reader post')::text$q$), 'null'),
  'truetruenull');
-- Both posts were made in one transaction; give them distinct times.
update channels.posts set created_at = created_at - interval '1 minute' where body = 'first post';
select t.expect('CH06 posts store no author',
  (select count(*)::text from information_schema.columns
   where table_schema = 'channels' and table_name = 'posts'
     and column_name in ('account_id', 'author_id', 'device_id')), '0');
select t.expect('CH07 readers see posts newest first, with limit and keyset paging',
  t.cs($q$select string_agg(body, '|') from channels.read_posts((select id from channels.channels where handle = 'olga_news'), null, 10)$q$)
  || '/' || t.cs($q$select string_agg(body, '|') from channels.read_posts((select id from channels.channels where handle = 'olga_news'), null, 1)$q$)
  || '/' || t.cs($q$select string_agg(body, '|') from channels.read_posts((select id from channels.channels where handle = 'olga_news'),
        (select max(created_at) from channels.posts where body = 'second post'), 10)$q$),
  'second post|first post/second post/first post');
select t.expect('CH08 a removed admin can no longer publish',
  t.cs($q$select channels.set_admin('00000000-0000-0000-0000-000000000d00', (select id from channels.channels where handle = 'olga_news'), '00000000-0000-0000-0000-000000000d10', false)::text$q$)
  || coalesce(t.cs($q$select channels.publish('00000000-0000-0000-0000-000000000d10', (select id from channels.channels where handle = 'olga_news'), 'late')::text$q$), 'null'),
  'truenull');
select t.expect('CH09 only the channel''s admins delete its posts',
  t.cs($q$select channels.delete_post('00000000-0000-0000-0000-000000000d40', (select id from channels.posts where body = 'first post'))::text$q$)
  || t.cs($q$select channels.delete_post('00000000-0000-0000-0000-000000000d20', (select id from channels.posts where body = 'first post'))::text$q$),
  'falsefalse');
update channels.posts set created_at = now() - interval '2 days';
select t.expect('CH10 at most 200 posts per channel per day',
  (select count(*)::text from (
     select t.try('channels_svc', format($q$select channels.publish('00000000-0000-0000-0000-000000000d00', (select id from channels.channels where handle = 'olga_news'), 'bulk %s')$q$, i)) r
     from generate_series(1, 201) i) x where r = 'VL429'), '1');
delete from channels.posts where body like 'bulk %';

-- Reports and moderation -----------------------------------------------------
select t.expect('CH11 a reader reports a post once; unknown posts and bad reasons refused',
  t.cs($q$select channels.report('00000000-0000-0000-0000-000000000d20', (select id from channels.posts where body = 'second post'), 'spam')::text$q$)
  || t.cs($q$select channels.report('00000000-0000-0000-0000-000000000d20', (select id from channels.posts where body = 'second post'), 'spam')::text$q$)
  || t.cs($q$select channels.report('00000000-0000-0000-0000-000000000d20', gen_random_uuid(), 'spam')::text$q$)
  || t.try('channels_svc', $q$select channels.report('00000000-0000-0000-0000-000000000d21', (select id from channels.posts where body = 'second post'), 'meh')$q$),
  'truefalsefalse23514');
select t.cs($q$select channels.report('00000000-0000-0000-0000-000000000d21', (select id from channels.posts where body = 'second post'), 'harassment')::text$q$);
select t.expect('CH12 non-moderators cannot see the queue or moderate',
  t.try('channels_svc', $q$select * from channels.mod_queue('00000000-0000-0000-0000-000000000d20', 10)$q$)
  || t.try('channels_svc', $q$select channels.moderate('00000000-0000-0000-0000-000000000d00', (select id from channels.posts where body = 'second post'), 'remove', 'spam')$q$)
  || t.try('channels_svc', $q$insert into channels.moderators values ('00000000-0000-0000-0000-000000000d20')$q$),
  '425014250142501');
select t.expect('CH13 the moderator queue groups reports per post and hides reporters',
  t.cs($q$select reports || ':' || array_to_string(reasons, ',') || ':' || handle from channels.mod_queue('00000000-0000-0000-0000-000000000d30', 10)$q$)
  || '/' || (select count(*)::text from information_schema.routines r
             join information_schema.parameters p on p.specific_name = r.specific_name
             where r.routine_schema = 'channels' and r.routine_name = 'mod_queue'
               and p.parameter_mode = 'OUT' and p.parameter_name like '%reporter%'),
  '2:harassment,spam:olga_news/0');
select t.expect('CH14 a moderator removes a post: hidden from readers, reports resolved, audited',
  t.cs($q$select channels.moderate('00000000-0000-0000-0000-000000000d30', (select id from channels.posts where body = 'second post'), 'remove', 'spam')::text$q$)
  || coalesce(t.cs($q$select string_agg(body, '|') from channels.read_posts((select id from channels.channels where handle = 'olga_news'), null, 10)$q$), 'none')
  || t.q($q$select count(*)::text from channels.reports where resolved_at is null$q$)
  || t.q($q$select count(*)::text from audit.events where event_type = 'channel.moderation.remove'
        and account_id = '00000000-0000-0000-0000-000000000d30'$q$),
  'truefirst post01');
select t.expect('CH15 a removed post cannot be reported again',
  t.cs($q$select channels.report('00000000-0000-0000-0000-000000000d21', (select id from channels.posts where body = 'second post'), 'other')::text$q$), 'false');
select t.cs($q$select channels.report('00000000-0000-0000-0000-000000000d20', (select id from channels.posts where body = 'first post'), 'illegal')::text$q$);
select t.expect('CH16 suspending hides the channel and all its posts and stops publishing',
  t.cs($q$select channels.moderate('00000000-0000-0000-0000-000000000d30', (select id from channels.posts where body = 'first post'), 'suspend', 'illegal')::text$q$)
  || coalesce(t.cs($q$select handle from channels.channel_by_handle('olga_news')$q$), 'gone')
  || coalesce(t.cs($q$select string_agg(body, '|') from channels.read_posts((select id from channels.channels where handle = 'olga_news'), null, 10)$q$), 'none')
  || coalesce(t.cs($q$select channels.publish('00000000-0000-0000-0000-000000000d00', (select id from channels.channels where handle = 'olga_news'), 'after')::text$q$), 'null'),
  'truegonenonenull');
select t.expect('CH17 bad moderation actions are refused',
  t.try('channels_svc', $q$select channels.moderate('00000000-0000-0000-0000-000000000d30', (select id from channels.posts where body = 'first post'), 'erase', 'spam')$q$)
  || t.try('channels_svc', $q$select channels.moderate('00000000-0000-0000-0000-000000000d30', (select id from channels.posts where body = 'first post'), 'remove', 'because')$q$)
  || t.try('channels_svc', $q$select channels.moderate('00000000-0000-0000-0000-000000000d30', (select id from channels.posts where body = 'first post'), 'remove', null)$q$),
  '220232202322023');
select t.expect('CH18 at most 50 reports per reporter per day',
  (with ch as (select channels.create_channel('00000000-0000-0000-0000-000000000d20', 'rita_spam', 'R', '') id),
        ps as (select channels.publish('00000000-0000-0000-0000-000000000d20', (select id from ch), 'p' || i) pid
               from generate_series(1, 51) i)
   select count(*)::text from ps), '51');
select t.expect('CH18b reports beyond 50 in a day are refused (one was made earlier)',
  (select count(*)::text from (
     select t.try('channels_svc', format($q$select channels.report('00000000-0000-0000-0000-000000000d21', %L, 'spam')$q$, p.id)) r
     from channels.posts p join channels.channels c on c.id = p.channel_id
     where c.handle = 'rita_spam') x where r = 'VL429'), '2');

-- Privileges, export, deletion ------------------------------------------------
select t.expect('CH19 other services cannot touch channels; channels_svc cannot read other zones',
  t.try('delivery_svc', 'select * from channels.posts')
  || t.try('keys_svc', $q$select channels.publish('00000000-0000-0000-0000-000000000d00', gen_random_uuid(), 'x')$q$)
  || t.try('auth_svc', 'select * from channels.reports')
  || t.try('channels_svc', 'select username from identity.accounts')
  || t.try('channels_svc', 'select * from audit.events')
  || t.try('channels_svc', $q$insert into audit.events (event_type) values ('forged')$q$),
  '425014250142501425014250142501');
select t.expect('CH20 the export lists administered channels, report count and moderator flag',
  t.val('auth_svc', $q$select (channels.export_for('00000000-0000-0000-0000-000000000d40')->'administered'->0->>'role')
      || jsonb_array_length(channels.export_for('00000000-0000-0000-0000-000000000d40')->'administered')
      || (channels.export_for('00000000-0000-0000-0000-000000000d21')->>'reports_made')
      || (channels.export_for('00000000-0000-0000-0000-000000000d30')->>'moderator')$q$),
  'owner1050true');
select t.expect('CH21a before deletion the reader owns one channel',
  (select count(*)::text from channels.admins where account_id = '00000000-0000-0000-0000-000000000d20'), '1');
delete from identity.accounts where id = '00000000-0000-0000-0000-000000000d20';
select t.expect('CH21 deleting an owner account deletes its channels, their posts and reports on them',
  (select count(*)::text from channels.channels where handle = 'rita_spam')
  || (select count(*)::text from channels.posts where body ~ '^p[0-9]+$')
  || (select count(*)::text from channels.reports where reporter_id = '00000000-0000-0000-0000-000000000d21'
        and resolved_at is null),
  '000');
