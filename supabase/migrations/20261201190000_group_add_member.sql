-- Group admins can add a member to an existing group.
--
-- Membership stays read-only for clients (phase 0.5 hardening); this one
-- security-definer function is the only way in. It checks, on the server:
--   * the caller is signed in and is the group's admin;
--   * the person has a Velochat account (same rate limit as the email
--     lookup, so it cannot be used to probe addresses faster);
--   * they are not already a member and the group has room (256);
-- then adds them and posts a visible "X added Y" message, so every member
-- sees who joined.

begin;

create or replace function public.add_group_member(conv uuid, target text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  me text := public.current_email();
  who text := lower(trim(coalesce(target, '')));
  c public.conversations%rowtype;
  p public.profiles%rowtype;
  my_name text;
  their_name text;
begin
  if auth.uid() is null or me = '' then
    raise exception 'Not authenticated' using errcode = '28000';
  end if;
  select * into c from public.conversations where id = conv for update;
  if not found or not c.is_group or lower(coalesce(c.group_admin_email, '')) <> me then
    raise exception 'Only the group admin can add members' using errcode = '42501';
  end if;
  if (select count(*) from public.profile_lookups
      where user_id = auth.uid() and created_at > now() - interval '1 hour') >= 30 then
    raise exception 'Too many lookups, try again later';
  end if;
  insert into public.profile_lookups (user_id) values (auth.uid());
  select * into p from public.profiles where email = who and deleted = false limit 1;
  if not found then
    raise exception 'No Velochat account uses that email' using errcode = 'P0002';
  end if;
  if who in (select lower(e) from unnest(c.participant_emails) e) then
    raise exception 'Already a member of this group' using errcode = '23505';
  end if;
  if cardinality(c.participant_emails) >= 256 then
    raise exception 'This group is full' using errcode = '54000';
  end if;

  their_name := coalesce(nullif(p.display_name, ''), nullif(p.full_name, ''), who);
  select coalesce(nullif(display_name, ''), nullif(full_name, ''), me) into my_name
    from public.profiles where id = auth.uid();

  update public.conversations
  set participant_emails = participant_emails || who,
      participant_names = participant_names || their_name
  where id = conv;

  insert into public.messages (conversation_id, sender_email, sender_name, content, created_by)
  values (conv, me, my_name, my_name || ' added ' || their_name, auth.uid());
end;
$$;

revoke all on function public.add_group_member(uuid, text) from public, anon;
grant execute on function public.add_group_member(uuid, text) to authenticated;

commit;
