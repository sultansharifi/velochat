-- Velochat v2 — migration 0015: account data export (Phase 3, SR-V06,
-- GDPR Art. 15 and 20).
--
-- auth.export_account returns, as one JSON document, everything the
-- server stores that names the account or one of its devices. Public keys
-- and ciphertexts are included as base64 so the user sees exactly what
-- the server holds; message contents were never readable by the server
-- and stay end-to-end encrypted. Secrets the server keeps only as hashes
-- (session tokens, the access key) are reported as present, not copied.
-- Queued envelopes are counted, not exported: they are ciphertext for the
-- device, which fetches them through the normal API.
--
-- The encrypted backup lives in a file, not the database; the API adds
-- its size and time.

begin;

create function auth.export_account(acct uuid)
returns jsonb
language sql
stable
security definer
set search_path = ''
as $$
  select jsonb_build_object(
    'format', 'velochat-account-export-v1',
    'generated_at', now(),
    'account', jsonb_build_object(
      'id', a.id, 'username', a.username, 'created_day', a.created_day,
      'registration_lock', a.reglock_hash is not null),
    'passkeys', coalesce((
      select jsonb_agg(jsonb_build_object(
        'credential_id', translate(encode(p.credential_id, 'base64'), E'\n', ''),
        'created_at', p.created_at, 'last_used_day', p.last_used_day) order by p.created_at)
      from identity.passkeys p where p.account_id = a.id), '[]'),
    'devices', coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', d.id, 'device_number', d.device_number,
        'identity_key', translate(encode(d.identity_key, 'base64'), E'\n', ''),
        'registration_id', d.registration_id,
        'auth_key', translate(encode(d.auth_key, 'base64'), E'\n', ''),
        'linked_at', d.linked_at, 'revoked_at', d.revoked_at,
        'signed_prekeys', (select count(*) from keys.signed_prekeys k where k.device_id = d.id),
        'kem_prekeys', (select count(*) from keys.kem_prekeys k where k.device_id = d.id),
        'one_time_prekeys', (select count(*) from keys.one_time_prekeys k where k.device_id = d.id),
        'mls_key_packages', (select count(*) from keys.mls_key_packages k where k.device_id = d.id),
        'mls_signature_key', (select translate(encode(m.signature_key, 'base64'), E'\n', '') from keys.mls_identities m where m.device_id = d.id),
        'queued_envelopes', (select count(*) from delivery.envelopes e where e.recipient_dev = d.id),
        'push', (select jsonb_build_object('platform', t.platform, 'updated_at', t.updated_at)
                 from delivery.push_tokens t where t.device_id = d.id)
      ) order by d.device_number, d.linked_at)
      from devices.devices d where d.account_id = a.id), '[]'),
    'sessions', coalesce((
      select jsonb_agg(jsonb_build_object(
        'device_id', s.device_id, 'created_at', s.created_at,
        'revoked_at', s.revoked_at, 'revoke_reason', s.revoke_reason) order by s.created_at)
      from auth.session_families s where s.account_id = a.id), '[]'),
    'profile', (select jsonb_build_object(
        'version', encode(pr.version, 'hex'), 'commitment', translate(encode(pr.commitment, 'base64'), E'\n', ''),
        'name_ciphertext', translate(encode(pr.name, 'base64'), E'\n', ''),
        'about_ciphertext', translate(encode(pr.about, 'base64'), E'\n', ''),
        'about_emoji_ciphertext', translate(encode(pr.about_emoji, 'base64'), E'\n', ''),
        'updated_at', pr.updated_at)
      from keys.profiles pr where pr.account_id = a.id),
    'unidentified_access_key', exists (select 1 from delivery.access_keys k where k.account_id = a.id),
    'username_lookups', (select jsonb_build_object(
        'hour_start', q.hour_start, 'hour_count', q.hour_count,
        'day_start', q.day_start, 'day_count', q.day_count)
      from identity.lookup_quota q where q.account_id = a.id),
    'security_events', coalesce((
      select jsonb_agg(jsonb_build_object(
        'type', e.event_type, 'at', e.occurred_at, 'device_id', e.device_id) order by e.id)
      from audit.events e where e.account_id = a.id), '[]')
  )
  from identity.accounts a
  where a.id = acct and a.deleted_at is null;
$$;

revoke all on function auth.export_account(uuid) from public;
grant execute on function auth.export_account(uuid) to auth_svc;

commit;
