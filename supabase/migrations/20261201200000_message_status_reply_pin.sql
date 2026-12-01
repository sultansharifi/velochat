-- WhatsApp-style message status, replies and pinned messages.
--
--   * Ticks: one grey tick = stored on the server, two grey ticks = reached
--     every recipient's device, two blue ticks = every recipient opened it.
--     Recipients record this only through two functions below; nobody can
--     write status for someone else, and messages stay read-only otherwise.
--   * Reply: a message may quote an earlier message of the same chat.
--   * Pin: chat members can pin up to 3 messages (newest first).
--
-- Who can see what is unchanged: only members of a chat see its messages,
-- their status and its pins.

begin;

-- ---------------------------------------------------------------------------
-- Columns
-- ---------------------------------------------------------------------------
alter table public.messages
  add column if not exists delivered_to text[] not null default '{}',
  add column if not exists reply_to_id uuid references public.messages(id) on delete set null;

alter table public.conversations
  add column if not exists pinned_message_ids uuid[] not null default '{}';

-- Until now nothing recorded delivery or reading, and the app showed every
-- message as read. Treat the existing history as delivered and read by the
-- chat's members so old chats do not suddenly look unread.
update public.messages m
set delivered_to = c.participant_emails,
    read_by = c.participant_emails
from public.conversations c
where c.id = m.conversation_id;

-- ---------------------------------------------------------------------------
-- New messages: status always starts as "only the sender has it", and a
-- reply may only quote a message from the same chat.
-- ---------------------------------------------------------------------------
create or replace function public.prepare_new_message()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  new.read_by := array[lower(new.sender_email)];
  new.delivered_to := '{}';
  if new.reply_to_id is not null and not exists (
    select 1 from public.messages q
    where q.id = new.reply_to_id and q.conversation_id = new.conversation_id
  ) then
    raise exception 'A reply must quote a message from the same chat' using errcode = '42501';
  end if;
  return new;
end;
$$;

drop trigger if exists messages_prepare_new on public.messages;
create trigger messages_prepare_new
before insert on public.messages
for each row execute function public.prepare_new_message();

revoke all on function public.prepare_new_message() from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- "Delivered": the recipient's app calls this whenever it is open and online.
-- Marks every message in the caller's chats, sent by someone else, as having
-- reached the caller's device.
-- ---------------------------------------------------------------------------
create or replace function public.mark_messages_delivered()
returns integer
language plpgsql
security definer
set search_path = ''
as $$
declare
  me text := public.current_email();
  n integer;
begin
  if auth.uid() is null or me = '' then
    raise exception 'Not authenticated' using errcode = '28000';
  end if;
  update public.messages m
  set delivered_to = m.delivered_to || me
  from public.conversations c
  where c.id = m.conversation_id
    and me = any(c.participant_emails)
    and lower(m.sender_email) <> me
    and not (me = any(m.delivered_to));
  get diagnostics n = row_count;
  return n;
end;
$$;

-- ---------------------------------------------------------------------------
-- "Read": the recipient's app calls this while the chat is open on screen.
-- ---------------------------------------------------------------------------
create or replace function public.mark_conversation_read(conv uuid)
returns integer
language plpgsql
security definer
set search_path = ''
as $$
declare
  me text := public.current_email();
  n integer;
begin
  if auth.uid() is null or me = '' then
    raise exception 'Not authenticated' using errcode = '28000';
  end if;
  if not exists (select 1 from public.conversations c
                 where c.id = conv and me = any(c.participant_emails)) then
    raise exception 'Not a member of this chat' using errcode = '42501';
  end if;
  update public.messages m
  set read_by = case when me = any(m.read_by) then m.read_by else m.read_by || me end,
      delivered_to = case when me = any(m.delivered_to) then m.delivered_to else m.delivered_to || me end
  where m.conversation_id = conv
    and lower(m.sender_email) <> me
    and not (me = any(m.read_by) and me = any(m.delivered_to));
  get diagnostics n = row_count;
  return n;
end;
$$;

-- ---------------------------------------------------------------------------
-- Pin / unpin. Any member may pin (WhatsApp's default); at most 3 pins, the
-- oldest drops off when a 4th is added.
-- ---------------------------------------------------------------------------
create or replace function public.set_message_pinned(conv uuid, msg uuid, pinned boolean)
returns uuid[]
language plpgsql
security definer
set search_path = ''
as $$
declare
  me text := public.current_email();
  pins uuid[];
begin
  if auth.uid() is null or me = '' then
    raise exception 'Not authenticated' using errcode = '28000';
  end if;
  select c.pinned_message_ids into pins from public.conversations c
  where c.id = conv and me = any(c.participant_emails)
  for update;
  if not found then
    raise exception 'Not a member of this chat' using errcode = '42501';
  end if;
  if pinned then
    if not exists (select 1 from public.messages m where m.id = msg and m.conversation_id = conv) then
      raise exception 'Message is not in this chat' using errcode = '42501';
    end if;
    pins := (array[msg] || array_remove(pins, msg))[1:3];
  else
    pins := array_remove(pins, msg);
  end if;
  update public.conversations set pinned_message_ids = pins where id = conv;
  return pins;
end;
$$;

revoke all on function public.mark_messages_delivered() from public, anon;
revoke all on function public.mark_conversation_read(uuid) from public, anon;
revoke all on function public.set_message_pinned(uuid, uuid, boolean) from public, anon;
grant execute on function public.mark_messages_delivered() to authenticated;
grant execute on function public.mark_conversation_read(uuid) to authenticated;
grant execute on function public.set_message_pinned(uuid, uuid, boolean) to authenticated;

create index if not exists messages_reply_to_idx on public.messages (reply_to_id) where reply_to_id is not null;

commit;
