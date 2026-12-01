-- Group members: the admin can remove a member, and anyone can leave.
--
-- Membership stays read-only for clients (phase 0.5 hardening); these
-- security-definer functions are the only way out of a group. Each one
-- checks on the server who is calling, and posts a visible message
-- ("X removed Y", "X left") so every member sees the change.
--
-- When the admin leaves, the role passes to the next member in the list.
-- When the last member leaves, the group and its messages are deleted,
-- because nobody can read them any more.

begin;

-- The member list without one person. Names stay aligned with emails.
create or replace function public._group_without(conv uuid, who text,
  out emails text[], out names text[])
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(array_agg(t.e order by t.i), '{}'),
         coalesce(array_agg(coalesce(t.n, t.e) order by t.i), '{}')
  from public.conversations c,
       unnest(c.participant_emails, c.participant_names) with ordinality as t(e, n, i)
  where c.id = conv and t.e is not null and lower(t.e) <> who;
$$;

revoke all on function public._group_without(uuid, text) from public, anon, authenticated;

create or replace function public.remove_group_member(conv uuid, target text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  me text := public.current_email();
  who text := lower(trim(coalesce(target, '')));
  c public.conversations%rowtype;
  w record;
  my_name text;
  their_name text;
begin
  if auth.uid() is null or me = '' then
    raise exception 'Not authenticated' using errcode = '28000';
  end if;
  select * into c from public.conversations where id = conv for update;
  if not found or not c.is_group or lower(coalesce(c.group_admin_email, '')) <> me then
    raise exception 'Only the group admin can remove members' using errcode = '42501';
  end if;
  if who = me then
    raise exception 'Use Leave group to leave' using errcode = '22023';
  end if;
  if who = '' or who not in (select lower(e) from unnest(c.participant_emails) e) then
    raise exception 'Not a member of this group' using errcode = 'P0002';
  end if;

  select n into their_name
    from unnest(c.participant_emails, c.participant_names) as t(e, n)
    where lower(t.e) = who limit 1;
  their_name := coalesce(nullif(their_name, ''), who);
  select coalesce(nullif(display_name, ''), nullif(full_name, ''), me) into my_name
    from public.profiles where id = auth.uid();

  select * into w from public._group_without(conv, who);
  update public.conversations
  set participant_emails = w.emails, participant_names = w.names
  where id = conv;

  insert into public.messages (conversation_id, sender_email, sender_name, content, created_by)
  values (conv, me, my_name, my_name || ' removed ' || their_name, auth.uid());
end;
$$;

create or replace function public.leave_group(conv uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  me text := public.current_email();
  c public.conversations%rowtype;
  w record;
  my_name text;
  next_admin text;
begin
  if auth.uid() is null or me = '' then
    raise exception 'Not authenticated' using errcode = '28000';
  end if;
  select * into c from public.conversations where id = conv for update;
  if not found or not c.is_group
     or me not in (select lower(e) from unnest(c.participant_emails) e) then
    raise exception 'Not a member of this group' using errcode = '42501';
  end if;

  select * into w from public._group_without(conv, me);
  if cardinality(w.emails) = 0 then
    delete from public.conversations where id = conv;
    return;
  end if;

  select coalesce(nullif(display_name, ''), nullif(full_name, ''), me) into my_name
    from public.profiles where id = auth.uid();
  next_admin := case
    when lower(coalesce(c.group_admin_email, '')) = me then w.emails[1]
    else c.group_admin_email
  end;

  insert into public.messages (conversation_id, sender_email, sender_name, content, created_by)
  values (conv, me, my_name, my_name || ' left', auth.uid());

  update public.conversations
  set participant_emails = w.emails, participant_names = w.names,
      group_admin_email = next_admin
  where id = conv;
end;
$$;

revoke all on function public.remove_group_member(uuid, text) from public, anon;
revoke all on function public.leave_group(uuid) from public, anon;
grant execute on function public.remove_group_member(uuid, text) to authenticated;
grant execute on function public.leave_group(uuid) to authenticated;

commit;
