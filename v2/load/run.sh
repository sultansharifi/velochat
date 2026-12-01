#!/usr/bin/env bash
# Phase 5 load test (gate G9): a release build of the server against a
# throwaway database, driven by the load generator in this directory.
# Usage: PGURL=postgresql://postgres@host:port/postgres load/run.sh
# Optional: LOAD_USERS (3000), LOAD_SECS (300), see src/main.rs.
# Never point this at a production server: it creates and drops a database.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
v2="$here/.."
: "${PGURL:?set PGURL to a disposable PostgreSQL 16 server}"
db="velochat_v2_load_$$"
admin() { psql "$PGURL" -v ON_ERROR_STOP=1 -qAt -c "$1"; }
admin "create database $db"
server_pid=""
cleanup() {
  [ -n "$server_pid" ] && kill "$server_pid" 2>/dev/null || true
  admin "drop database if exists $db with (force)" >/dev/null
}
trap cleanup EXIT
target="${PGURL%/*}/$db"
for m in "$v2"/db/migrations/*.sql; do
  psql "$target" -v ON_ERROR_STOP=1 -q -f "$m"
done
cargo build --locked --release --manifest-path "$v2/Cargo.toml" -p velochat-server -p velochat-load
port="${LOAD_PORT:-18080}"
# Production settings: default rate limit (120/min per client address),
# least-privilege roles, the proxy at 127.0.0.1 trusted for X-Forwarded-For.
VELOCHAT_BIND="127.0.0.1:$port" \
VELOCHAT_DATABASE_URL="$target" \
VELOCHAT_DB_ROLE=auth_svc VELOCHAT_KEYS_DB_ROLE=keys_svc \
VELOCHAT_DELIVERY_DB_ROLE=delivery_svc VELOCHAT_CHANNELS_DB_ROLE=channels_svc \
VELOCHAT_TRUSTED_PROXIES=127.0.0.1 \
RUST_LOG=warn \
  "$v2/target/release/velochat-server" > "${LOAD_SERVER_LOG:-/dev/null}" 2>&1 &
server_pid=$!
for _ in $(seq 50); do
  curl -sf "http://127.0.0.1:$port/healthz" >/dev/null && break
  sleep 0.2
done
LOAD_BASE_URL="http://127.0.0.1:$port" LOAD_DATABASE_URL="$target" \
  "$v2/target/release/velochat-load"
