-- Velochat v2 — migration 0013: account deletion (Phase 3).
--
-- Deleting an account is a hard delete of its identity.accounts row. Every
-- other table that names the account or one of its devices references it
-- with ON DELETE CASCADE, so one statement removes, in the same
-- transaction: passkeys, devices, sessions and tokens, prekeys and MLS key
-- packages, queued envelopes, the unidentified-delivery access key, the
-- profile and push tokens. Pending WebAuthn ceremonies (no foreign key)
-- are deleted explicitly. The username becomes free again; the account
-- id is random and never reused.
--
-- Kept: audit.events rows (append-only, hash-chained) hold the random
-- account id, event type and time, never a username or content. The
-- encrypted backup file is removed by the server right after the commit.
--
-- The API asks for a fresh passkey assertion before calling this
-- (ceremony kind 'delete'), so a stolen access token alone cannot delete
-- an account. The function checks again that the credential belongs to
-- the account.

begin;

alter table auth.webauthn_ceremonies drop constraint webauthn_ceremonies_kind_check;
alter table auth.webauthn_ceremonies add constraint webauthn_ceremonies_kind_check
  check (kind in ('register', 'login', 'delete'));

-- The account's passkeys, to ask for an assertion before deletion.
create function auth.account_passkeys(acct uuid)
returns table (credential jsonb)
language sql
stable
set search_path = ''
as $$
  select p.credential
  from identity.accounts a
  join identity.passkeys p on p.account_id = a.id
  where a.id = acct and a.deleted_at is null and p.credential is not null;
$$;

-- Delete `acct` after the API verified an assertion with `cred_id`.
-- Returns false (and deletes nothing) if the account does not exist or
-- the credential is not one of its passkeys.
create function auth.delete_account(acct uuid, cred_id bytea)
returns boolean
language plpgsql
volatile
security definer
set search_path = ''
as $$
begin
  if not exists (
    select 1 from identity.passkeys p
    join identity.accounts a on a.id = p.account_id
    where p.account_id = acct and p.credential_id = cred_id and a.deleted_at is null
  ) then
    return false;
  end if;
  insert into audit.events (event_type, account_id) values ('account.deleted', acct);
  delete from auth.webauthn_ceremonies where account_id = acct;
  delete from identity.accounts where id = acct;
  return true;
end;
$$;

revoke all on function auth.account_passkeys(uuid), auth.delete_account(uuid, bytea) from public;
grant execute on function auth.account_passkeys(uuid), auth.delete_account(uuid, bytea) to auth_svc;
grant select (credential_id, account_id, credential) on identity.passkeys to auth_svc;

commit;
