-- Photos, videos and voice messages sent in chats live for one day.
--
-- The app uploads them as "<user-id>/t-<uuid>.bin" (encrypted). From 24 hours
-- after upload the server no longer lets anyone but the uploader read such a
-- file, so it cannot be opened after a day even if it still exists. The
-- uploader's app then deletes it from storage (src/lib/mediaExpiry.js);
-- Supabase does not allow deleting storage files from SQL.
-- Text messages are not affected. Profile photos, group photos and stories
-- do not use the "t-" name and are not affected.

begin;

drop policy if exists "owners and contacts can read media" on storage.objects;
create policy "owners and contacts can read media"
on storage.objects for select to authenticated
using (
  bucket_id = 'uploads'
  and (
    owner_id = auth.uid()::text
    or (
      public.shares_conversation_with_user(nullif(owner_id, '')::uuid)
      and not (
        split_part(name, '/', 2) like 't-%'
        and created_at < now() - interval '24 hours'
      )
    )
  )
);

commit;
