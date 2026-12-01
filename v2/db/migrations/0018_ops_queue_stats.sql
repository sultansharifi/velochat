-- Velochat v2 — migration 0018: operators see queue totals, not per-device
-- delivery metadata (internal review finding R-02, Phase 5).
--
-- 0001 let ops_readonly read id, recipient_dev, created_at and expires_at of
-- every queued envelope. That is enough to tell when each device receives
-- messages and how many. Monitoring only needs totals, so the role now
-- reads one aggregate row and nothing per envelope or per device.

begin;

revoke select (id, recipient_dev, created_at, expires_at) on delivery.envelopes from ops_readonly;

-- Runs with its owner's rights; ops_readonly gets the view, not the table.
create view delivery.queue_stats as
  select count(*)::bigint                                    as queued,
         count(distinct e.recipient_dev)::bigint             as devices_waiting,
         coalesce(extract(epoch from now() - min(e.created_at)), 0)::bigint as oldest_age_secs,
         count(*) filter (where e.expires_at <= now())::bigint as expired_not_swept
  from delivery.envelopes e;

revoke all on delivery.queue_stats from public;
grant select on delivery.queue_stats to ops_readonly;

commit;
