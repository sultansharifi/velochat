-- Calls failed with "new row violates row-level security policy for table
-- call_signals" when a chat partner's address was stored with capital
-- letters (older conversations): the call check compares lower-case
-- addresses, so the partner was "not in a shared conversation".
--
-- Fix without loosening anything: store every address lower-case (existing
-- rows now, new rows by trigger) and compare case-insensitively. Who may
-- call whom is unchanged: only people who share a conversation.

begin;

-- 1. Existing data, lower-cased.
update public.conversations
set participant_emails = (select array_agg(lower(e) order by i)
                          from unnest(participant_emails) with ordinality as t(e, i))
where exists (select 1 from unnest(participant_emails) e where e <> lower(e));

update public.conversations
set group_admin_email = lower(group_admin_email)
where group_admin_email <> lower(group_admin_email);

update public.call_signals
set caller_email = lower(caller_email), callee_email = lower(callee_email)
where caller_email <> lower(caller_email) or callee_email <> lower(callee_email);

-- 2. New and changed conversations stay lower-case.
create or replace function public.lowercase_conversation_emails()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.participant_emails := (select coalesce(array_agg(lower(e) order by i), '{}')
                             from unnest(new.participant_emails) with ordinality as t(e, i));
  new.group_admin_email := lower(new.group_admin_email);
  return new;
end;
$$;

drop trigger if exists conversations_lowercase_emails on public.conversations;
create trigger conversations_lowercase_emails
before insert or update of participant_emails, group_admin_email on public.conversations
for each row execute function public.lowercase_conversation_emails();

-- 3. Case-insensitive checks.
create or replace function public.shares_conversation_with_email(other_email text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.conversations c
    where public.current_email() in (select lower(e) from unnest(c.participant_emails) e)
      and lower(other_email) in (select lower(e) from unnest(c.participant_emails) e)
  );
$$;

drop policy if exists "callers can create call signals" on public.call_signals;
create policy "callers can create call signals"
on public.call_signals for insert to authenticated
with check (
  lower(caller_email) = public.current_email()
  and created_by = auth.uid()
  and status = 'pending'
  and answer_sdp is null
  and callee_ice is null
  and lower(callee_email) <> public.current_email()
  and public.shares_conversation_with_email(callee_email)
);

commit;
