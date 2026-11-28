-- Synthetic users only (no real data). Alice, Bob, Carol, Mallory.
insert into auth.users (id, email, raw_user_meta_data) values
 ('00000000-0000-0000-0000-00000000000a','alice@example.test','{"full_name":"Alice"}'),
 ('00000000-0000-0000-0000-00000000000b','bob@example.test','{"full_name":"Bob"}'),
 ('00000000-0000-0000-0000-00000000000c','carol@example.test','{"full_name":"Carol"}'),
 ('00000000-0000-0000-0000-0000000000ee','mallory@example.test','{"full_name":"Mallory"}');
insert into public.conversations (id, participant_emails, participant_names, is_group, group_name, group_admin_email)
values ('11111111-1111-1111-1111-111111111111', array['alice@example.test','bob@example.test','mallory@example.test'],
        array['Alice','Bob','Mallory'], true, 'Team', 'alice@example.test'),
       ('22222222-2222-2222-2222-222222222222', array['alice@example.test','bob@example.test'],
        array['Alice','Bob'], false, null, null);
insert into public.messages (id, conversation_id, sender_email, sender_name, content) values
 ('33333333-3333-3333-3333-333333333333','11111111-1111-1111-1111-111111111111','alice@example.test','Alice','Meet at 10'),
 ('44444444-4444-4444-4444-444444444444','22222222-2222-2222-2222-222222222222','alice@example.test','Alice','private A->B');
