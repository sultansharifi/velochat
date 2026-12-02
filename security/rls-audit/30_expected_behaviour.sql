-- Legitimate actions the app performs must still work after hardening.
\set QUIET on
\set ON_ERROR_STOP off
\pset tuples_only on
\pset format unaligned

\echo '--- P01 member sends a text message'
begin;
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000b","email":"bob@example.test"}';
insert into public.messages (conversation_id, sender_email, sender_name, content, e2ee, read_by)
  values ('11111111-1111-1111-1111-111111111111', 'bob@example.test', 'Bob', '', '{"v":1,"p01":1}', array['bob@example.test']);
select 'OK P01 inserted=' || count(*) from public.messages where e2ee like '%p01%';
rollback;

\echo '--- P02 member sends media stored in their own folder'
begin;
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000b","email":"bob@example.test"}';
insert into public.messages (conversation_id, sender_email, content, message_type, e2ee, file_url)
  values ('11111111-1111-1111-1111-111111111111', 'bob@example.test', '', 'text', '{"v":1}',
          '00000000-0000-0000-0000-00000000000b/7b0d6c2e-1d1a-4a39-9d8c-1b0c4f1f9a01.bin');
select 'OK P02 inserted=' || count(*) from public.messages where file_url like '%.bin';
rollback;

\echo '--- P03 member updates last message preview as themselves'
begin;
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000b","email":"bob@example.test"}';
update public.conversations set last_message = 'Encrypted message', last_message_time = now(), last_sender_email = 'bob@example.test'
  where id = '11111111-1111-1111-1111-111111111111';
reset role;
select 'OK P03 last_sender=' || last_sender_email from public.conversations where id = '11111111-1111-1111-1111-111111111111';
rollback;

\echo '--- P04 start a 1:1 chat and a group as admin'
begin;
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000c","email":"carol@example.test"}';
insert into public.conversations (participant_emails, participant_names)
  values (array['carol@example.test','alice@example.test'], array['Carol','Alice']);
insert into public.conversations (participant_emails, participant_names, is_group, group_name, group_admin_email)
  values (array['carol@example.test','alice@example.test','bob@example.test'], array['C','A','B'], true, 'Book club', 'carol@example.test');
reset role;
select 'OK P04 created=' || count(*) from public.conversations where 'carol@example.test' = any(participant_emails);
rollback;

\echo '--- P05 see own and contacts'' profiles; exact-email lookup works'
begin;
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000b","email":"bob@example.test"}';
select 'OK P05 visible_profiles=' || string_agg(email, ',' order by email) from public.profiles;
select 'OK P05 lookup=' || coalesce(full_name, '?') from public.find_profile_by_email('Carol@example.test ');
rollback;

\echo '--- P06 contact reads and marks a story viewed'
begin;
reset role;
insert into public.stories (user_email, file_url, media_type, created_by)
  values ('alice@example.test', '00000000-0000-0000-0000-00000000000a/s.jpg', 'image', '00000000-0000-0000-0000-00000000000a');
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000b","email":"bob@example.test"}';
select public.mark_story_viewed(id) from public.stories;
select 'OK P06 viewed_by=' || array_to_string(viewed_by, ',') from public.stories;
rollback;

\echo '--- P07 call: caller rings, callee answers, caller hangs up, history written'
begin;
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000a","email":"alice@example.test"}';
insert into public.call_signals (id, caller_email, callee_email, call_type, offer_sdp)
  values ('55555555-5555-5555-5555-555555555555', 'alice@example.test', 'bob@example.test', 'voice', '{}');
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000b","email":"bob@example.test"}';
update public.call_signals set answer_sdp = '{}', status = 'active' where id = '55555555-5555-5555-5555-555555555555';
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000a","email":"alice@example.test"}';
update public.call_signals set status = 'ended' where id = '55555555-5555-5555-5555-555555555555';
select 'OK P07 call_history=' || status from public.calls where signal_id = '55555555-5555-5555-5555-555555555555';
rollback;

\echo '--- P07b call works when the partner''s address was stored with capitals; never to a stranger or to oneself'
begin;
insert into public.conversations (id, participant_emails, participant_names, is_group)
  values ('66666666-6666-6666-6666-666666666666', array['Alice@Example.test','Carol@Example.TEST'], array['Alice','Carol'], false);
select 'OK P07b stored=' || array_to_string(participant_emails, ',') from public.conversations where id = '66666666-6666-6666-6666-666666666666';
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000a","email":"alice@example.test"}';
insert into public.call_signals (caller_email, callee_email, call_type, offer_sdp)
  values ('alice@example.test', 'carol@example.test', 'voice', '{}');
select 'OK P07b call to carol accepted';
savepoint s1;
do $$ begin
  begin
    insert into public.call_signals (caller_email, callee_email, call_type, offer_sdp)
      values ('alice@example.test', 'stranger@example.test', 'voice', '{}');
    raise notice 'FAIL P07b call to a stranger accepted';
  exception when insufficient_privilege then raise notice 'OK P07b call to a stranger refused';
  end;
  begin
    insert into public.call_signals (caller_email, callee_email, call_type, offer_sdp)
      values ('alice@example.test', 'alice@example.test', 'voice', '{}');
    raise notice 'FAIL P07b call to oneself accepted';
  exception when insufficient_privilege then raise notice 'OK P07b call to oneself refused';
  end;
  begin
    insert into public.call_signals (caller_email, callee_email, call_type, offer_sdp)
      values ('bob@example.test', 'carol@example.test', 'voice', '{}');
    raise notice 'FAIL P07b call as someone else accepted';
  exception when insufficient_privilege then raise notice 'OK P07b call as someone else refused';
  end;
end $$;
rollback;

\echo '--- P10 group admin adds a member; others cannot; the new member reads the group'
begin;
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000b","email":"bob@example.test"}';
do $$ begin
  begin
    perform public.add_group_member('11111111-1111-1111-1111-111111111111', 'carol@example.test');
    raise notice 'FAIL P10 non-admin added a member';
  exception when insufficient_privilege then raise notice 'OK P10 non-admin refused';
  end;
end $$;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000a","email":"alice@example.test"}';
do $$ begin
  begin
    perform public.add_group_member('22222222-2222-2222-2222-222222222222', 'carol@example.test');
    raise notice 'FAIL P10 member added to a 1:1 chat';
  exception when insufficient_privilege then raise notice 'OK P10 1:1 chat refused';
  end;
  begin
    perform public.add_group_member('11111111-1111-1111-1111-111111111111', 'nobody@example.test');
    raise notice 'FAIL P10 unknown address added';
  exception when no_data_found then raise notice 'OK P10 unknown address refused';
  end;
  begin
    perform public.add_group_member('11111111-1111-1111-1111-111111111111', 'Bob@Example.test');
    raise notice 'FAIL P10 existing member added twice';
  exception when unique_violation then raise notice 'OK P10 existing member refused';
  end;
end $$;
select public.add_group_member('11111111-1111-1111-1111-111111111111', ' Carol@Example.test ');
select 'OK P10 members=' || array_to_string(participant_emails, ',') || ' names=' || array_to_string(participant_names, ',')
  from public.conversations where id = '11111111-1111-1111-1111-111111111111';
select 'OK P10 notice=' || content from public.messages
  where conversation_id = '11111111-1111-1111-1111-111111111111' and content like '%added%';
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000c","email":"carol@example.test"}';
select 'OK P10 carol sees group=' || count(*) from public.conversations where id = '11111111-1111-1111-1111-111111111111';
rollback;

\echo '--- P11 admin removes a member; others cannot; anyone can leave; admin role passes on'
begin;
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000b","email":"bob@example.test"}';
do $$ begin
  begin
    perform public.remove_group_member('11111111-1111-1111-1111-111111111111', 'mallory@example.test');
    raise notice 'FAIL P11 non-admin removed a member';
  exception when insufficient_privilege then raise notice 'OK P11 non-admin refused';
  end;
  begin
    perform public.leave_group('22222222-2222-2222-2222-222222222222');
    raise notice 'FAIL P11 left a 1:1 chat';
  exception when insufficient_privilege then raise notice 'OK P11 cannot leave a 1:1 chat';
  end;
end $$;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000c","email":"carol@example.test"}';
do $$ begin
  begin
    perform public.leave_group('11111111-1111-1111-1111-111111111111');
    raise notice 'FAIL P11 non-member left';
  exception when insufficient_privilege then raise notice 'OK P11 non-member refused';
  end;
end $$;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000a","email":"alice@example.test"}';
do $$ begin
  begin
    perform public.remove_group_member('11111111-1111-1111-1111-111111111111', 'carol@example.test');
    raise notice 'FAIL P11 removed a non-member';
  exception when no_data_found then raise notice 'OK P11 non-member removal refused';
  end;
  begin
    perform public.remove_group_member('11111111-1111-1111-1111-111111111111', 'alice@example.test');
    raise notice 'FAIL P11 admin removed self';
  exception when invalid_parameter_value then raise notice 'OK P11 admin self-removal refused';
  end;
end $$;
select public.remove_group_member('11111111-1111-1111-1111-111111111111', ' Mallory@Example.test ');
select 'OK P11 after remove members=' || array_to_string(participant_emails, ',') || ' names=' || array_to_string(participant_names, ',')
  from public.conversations where id = '11111111-1111-1111-1111-111111111111';
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-0000000000ee","email":"mallory@example.test"}';
select 'OK P11 removed member sees group=' || count(*) from public.conversations where id = '11111111-1111-1111-1111-111111111111';
select 'OK P11 removed member sees messages=' || count(*) from public.messages where conversation_id = '11111111-1111-1111-1111-111111111111';
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000a","email":"alice@example.test"}';
select public.leave_group('11111111-1111-1111-1111-111111111111');
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000b","email":"bob@example.test"}';
select 'OK P11 after admin left members=' || array_to_string(participant_emails, ',') || ' admin=' || group_admin_email
  from public.conversations where id = '11111111-1111-1111-1111-111111111111';
select 'OK P11 notices=' || string_agg(content, ' | ' order by created_date) from public.messages
  where conversation_id = '11111111-1111-1111-1111-111111111111' and (content like '%removed%' or content like '%left');
select public.leave_group('11111111-1111-1111-1111-111111111111');
reset role;
select 'OK P11 empty group deleted=' || (count(*) = 0) from public.conversations where id = '11111111-1111-1111-1111-111111111111';
rollback;

\echo '--- P08 contact can read a chat partner''s upload; owner reads own'
begin;
reset role;
insert into storage.objects (bucket_id, name, owner_id) values
  ('uploads', '00000000-0000-0000-0000-00000000000a/x.jpg', '00000000-0000-0000-0000-00000000000a');
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000b","email":"bob@example.test"}';
select 'OK P08 bob_sees=' || count(*) from storage.objects;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000a","email":"alice@example.test"}';
select 'OK P08 alice_sees=' || count(*) from storage.objects;
rollback;

\echo '--- P09 correct app password accepted, wrong rejected'
begin;
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000a","email":"alice@example.test"}';
select public.set_app_password('correct-horse');
select 'OK P09 correct=' || public.verify_app_password('correct-horse') || ' wrong=' || public.verify_app_password('nope');
rollback;

\echo '--- P10 message ticks: sent -> delivered -> read, only by recipients'
begin;
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000a","email":"alice@example.test"}';
insert into public.messages (id, conversation_id, sender_email, sender_name, content, e2ee, read_by, delivered_to)
  values ('55555555-5555-5555-5555-555555555555', '22222222-2222-2222-2222-222222222222',
          'alice@example.test', 'Alice', '', '{"v":1}', array['alice@example.test','bob@example.test'], array['bob@example.test']);
select 'OK P10 sent read_by=' || array_to_string(read_by, ',') || ' delivered=' || cardinality(delivered_to)
  from public.messages where id = '55555555-5555-5555-5555-555555555555';
select public.mark_messages_delivered() >= 0;
select 'OK P10 sender_marks_nothing delivered=' || cardinality(delivered_to)
  from public.messages where id = '55555555-5555-5555-5555-555555555555';
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000b","email":"bob@example.test"}';
select public.mark_messages_delivered() >= 1;
select 'OK P10 delivered=' || array_to_string(delivered_to, ',') || ' read_by=' || array_to_string(read_by, ',')
  from public.messages where id = '55555555-5555-5555-5555-555555555555';
select public.mark_conversation_read('22222222-2222-2222-2222-222222222222') >= 1;
select 'OK P10 read_by=' || array_to_string(read_by, ',')
  from public.messages where id = '55555555-5555-5555-5555-555555555555';
rollback;

\echo '--- P11 reply to a message in the same chat'
begin;
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000b","email":"bob@example.test"}';
insert into public.messages (conversation_id, sender_email, sender_name, content, reply_to_id)
  values ('22222222-2222-2222-2222-222222222222', 'bob@example.test', 'Bob', 'reply!',
          '44444444-4444-4444-4444-444444444444');
select 'OK P11 reply_to=' || reply_to_id from public.messages where content = 'reply!';
rollback;

\echo '--- P12 member pins and unpins; 4th pin drops the oldest'
begin;
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000b","email":"bob@example.test"}';
insert into public.messages (id, conversation_id, sender_email, content) values
  ('66666666-0000-0000-0000-000000000001', '22222222-2222-2222-2222-222222222222', 'bob@example.test', 'p1'),
  ('66666666-0000-0000-0000-000000000002', '22222222-2222-2222-2222-222222222222', 'bob@example.test', 'p2'),
  ('66666666-0000-0000-0000-000000000003', '22222222-2222-2222-2222-222222222222', 'bob@example.test', 'p3');
select cardinality(public.set_message_pinned('22222222-2222-2222-2222-222222222222', '44444444-4444-4444-4444-444444444444', true));
select cardinality(public.set_message_pinned('22222222-2222-2222-2222-222222222222', '66666666-0000-0000-0000-000000000001', true));
select cardinality(public.set_message_pinned('22222222-2222-2222-2222-222222222222', '66666666-0000-0000-0000-000000000002', true));
select cardinality(public.set_message_pinned('22222222-2222-2222-2222-222222222222', '66666666-0000-0000-0000-000000000003', true));
select 'OK P12 pins=' || cardinality(pinned_message_ids) || ' oldest_dropped=' || not ('44444444-4444-4444-4444-444444444444' = any(pinned_message_ids))
  from public.conversations where id = '22222222-2222-2222-2222-222222222222';
select 'OK P12 after_unpin=' || cardinality(public.set_message_pinned('22222222-2222-2222-2222-222222222222', '66666666-0000-0000-0000-000000000003', false));
rollback;

\echo '--- P13 E2EE: register a device key, see own and contacts'' keys, revoke'
begin;
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000a","email":"Alice@example.test"}';
select public.register_e2ee_device(encode(decode(repeat('aa', 32), 'hex'), 'base64')) is not null;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000b","email":"bob@example.test"}';
select public.register_e2ee_device(encode(decode(repeat('bb', 32), 'hex'), 'base64')) is not null;
select 'OK P13 bob_sees=' || string_agg(email, ',' order by email) from public.e2ee_devices;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000c","email":"carol@example.test"}';
select 'OK P13 stranger_sees=' || count(*) from public.e2ee_devices;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000b","email":"bob@example.test"}';
select public.revoke_e2ee_device(id) from public.e2ee_devices where email = 'bob@example.test';
select 'OK P13 bob_active=' || count(*) from public.e2ee_devices where email = 'bob@example.test' and revoked_at is null;
rollback;

\echo '--- P14 chat media ("t-" files) readable by contacts for 24 hours, then only by the uploader'
begin;
reset role;
insert into storage.objects (bucket_id, name, owner_id, created_at) values
  ('uploads', '00000000-0000-0000-0000-00000000000a/t-fresh.bin', '00000000-0000-0000-0000-00000000000a', now() - interval '23 hours'),
  ('uploads', '00000000-0000-0000-0000-00000000000a/t-old.bin', '00000000-0000-0000-0000-00000000000a', now() - interval '25 hours'),
  ('uploads', '00000000-0000-0000-0000-00000000000a/avatar.jpg', '00000000-0000-0000-0000-00000000000a', now() - interval '30 days');
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000b","email":"bob@example.test"}';
select 'OK P14 contact_sees=' || string_agg(split_part(name, '/', 2), ',' order by name) from storage.objects;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-00000000000a","email":"alice@example.test"}';
select 'OK P14 uploader_sees=' || string_agg(split_part(name, '/', 2), ',' order by name) from storage.objects;
delete from storage.objects where name like '%/t-old.bin';
select 'OK P14 uploader_deleted_old=' || (count(*) = 0) from storage.objects where name like '%/t-old.bin';
rollback;
