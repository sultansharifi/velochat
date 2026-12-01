#!/usr/bin/env bash
# Phase 5 restore drill. Builds a live database under load, takes a
# logical backup, restores it into a new database, and checks that the
# restored system works: same rows, intact audit hash chain, the same
# role privileges, and a server on the restored database that accepts the
# users' old sessions and hands out exactly the messages that were queued.
# Usage: PGURL=postgresql://postgres@host:port/postgres load/restore-drill.sh
# Never point this at a production server: it creates and drops databases.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
v2="$here/.."
: "${PGURL:?set PGURL to a disposable PostgreSQL 16 server}"
src="velochat_v2_drill_src_$$"
dst="velochat_v2_drill_dst_$$"
work="$(mktemp -d)"
admin() { psql "$PGURL" -v ON_ERROR_STOP=1 -qAt -c "$1"; }
server_pid=""
stop_server() {
  if [ -n "$server_pid" ]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  server_pid=""
}
cleanup() {
  stop_server || true
  admin "drop database if exists $src with (force)" >/dev/null
  admin "drop database if exists $dst with (force)" >/dev/null
  rm -rf "$work"
}
trap cleanup EXIT
port="${LOAD_PORT:-18081}"
start_server() {
  VELOCHAT_BIND="127.0.0.1:$port" VELOCHAT_DATABASE_URL="$1" \
  VELOCHAT_DB_ROLE=auth_svc VELOCHAT_KEYS_DB_ROLE=keys_svc \
  VELOCHAT_DELIVERY_DB_ROLE=delivery_svc VELOCHAT_CHANNELS_DB_ROLE=channels_svc \
  VELOCHAT_TRUSTED_PROXIES=127.0.0.1 RUST_LOG=warn \
    "$v2/target/release/velochat-server" > /dev/null 2>&1 &
  server_pid=$!
  for _ in $(seq 50); do
    curl -sf "http://127.0.0.1:$port/healthz" >/dev/null && return
    sleep 0.2
  done
  echo "server did not start"; exit 1
}

cargo build --locked --release --manifest-path "$v2/Cargo.toml" -p velochat-server -p velochat-load
admin "create database $src"
for m in "$v2"/db/migrations/*.sql; do psql "${PGURL%/*}/$src" -v ON_ERROR_STOP=1 -q -f "$m"; done

# 1. Live data: users exchanging messages, some still queued.
start_server "${PGURL%/*}/$src"
LOAD_BASE_URL="http://127.0.0.1:$port" LOAD_DATABASE_URL="${PGURL%/*}/$src" \
LOAD_STATE_FILE="$work/state.json" LOAD_USERS="${DRILL_USERS:-500}" LOAD_SECS="${DRILL_SECS:-30}" \
LOAD_SEND_EVERY=5 LOAD_FETCH_EVERY=10 "$v2/target/release/velochat-load"
stop_server
# Some audited activity, so the chain has links to check.
psql "${PGURL%/*}/$src" -v ON_ERROR_STOP=1 -q -c \
  "insert into audit.events (event_type) select 'drill.event' from generate_series(1, 50)"

# 2. Backup (custom format) with a checksum, as the nightly job would.
t0=$(date +%s.%N)
pg_dump -Fc -f "$work/velochat.dump" "${PGURL%/*}/$src"
sha256sum "$work/velochat.dump" > "$work/velochat.dump.sha256"
t1=$(date +%s.%N)

# 3. Restore into a new database, checksum first.
(cd "$work" && sha256sum -c --quiet velochat.dump.sha256)
admin "create database $dst"
pg_restore --exit-on-error -d "${PGURL%/*}/$dst" "$work/velochat.dump"
t2=$(date +%s.%N)

# 4. Same rows in every table.
counts() {
  psql "${PGURL%/*}/$1" -qAt -c "
    select string_agg(format('%s.%s=%s', schemaname, relname,
           (xpath('/row/c/text()', query_to_xml(format('select count(*) as c from %I.%I', schemaname, relname), false, true, '')))[1]::text),
           ',' order by schemaname, relname)
    from pg_stat_user_tables"
}
[ "$(counts "$src")" = "$(counts "$dst")" ] || { echo "FAIL: row counts differ"; exit 1; }
rows=$(counts "$dst" | tr ',' '\n' | awk -F= '{s+=$2} END {print s}')
# 5. The audit chain verifies, and privileges came back with the schema.
# verify_chain() returns the first broken row's id, or null.
chain="select coalesce(audit.verify_chain()::text, 'ok') || ':' || count(*) from audit.events"
[ "$(psql "${PGURL%/*}/$dst" -qAt -c "$chain")" = "$(psql "${PGURL%/*}/$src" -qAt -c "$chain")" ] \
  && psql "${PGURL%/*}/$dst" -qAt -c "$chain" | grep -q '^ok:[1-9]' || { echo "FAIL: audit chain"; exit 1; }
privs="select has_table_privilege('delivery_svc', 'identity.accounts', 'select'),
              has_table_privilege('channels_svc', 'audit.events', 'select'),
              has_function_privilege('auth_svc', 'channels.export_for(uuid)', 'execute')"
[ "$(psql "${PGURL%/*}/$src" -qAt -c "$privs")" = "$(psql "${PGURL%/*}/$dst" -qAt -c "$privs")" ] \
  || { echo "FAIL: privileges differ"; exit 1; }
[ "$(psql "${PGURL%/*}/$dst" -qAt -c "$privs")" = "f|f|t" ] || { echo "FAIL: unexpected privileges"; exit 1; }

# 6. A server on the restored database serves the old sessions and queues.
start_server "${PGURL%/*}/$dst"
LOAD_MODE=verify LOAD_BASE_URL="http://127.0.0.1:$port" LOAD_STATE_FILE="$work/state.json" \
  "$v2/target/release/velochat-load"
stop_server

printf 'backup %s (%.1f s), restore %.1f s, %s rows in %s tables; row counts, audit chain and privileges match\n' \
  "$(du -h "$work/velochat.dump" | cut -f1)" "$(echo "$t1 - $t0" | bc)" "$(echo "$t2 - $t1" | bc)" \
  "$rows" "$(counts "$dst" | tr ',' '\n' | wc -l)"
echo "DRILL PASS"
