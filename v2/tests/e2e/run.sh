#!/usr/bin/env bash
# Real end-to-end passkey test: Chromium with a virtual WebAuthn
# authenticator talks to the real server, which talks to a throwaway
# PostgreSQL database as the least-privilege role auth_svc.
# Usage: PGURL=postgresql://postgres@host:port/postgres tests/e2e/run.sh
# Needs: cargo, node, and the `playwright` npm package with Chromium.
# Never point PGURL at production: it creates and drops a database.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
v2="$here/../.."
: "${PGURL:?set PGURL to a disposable PostgreSQL 16 server}"
db="velochat_e2e_$$"
api_port="${API_PORT:-18080}"
web_port="${WEB_PORT:-18443}"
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

(cd "$v2" && cargo build --locked -q -p velochat-server)
VELOCHAT_BIND="127.0.0.1:$api_port" \
VELOCHAT_DATABASE_URL="$target" \
VELOCHAT_DB_ROLE=auth_svc \
VELOCHAT_TRUSTED_PROXIES=127.0.0.1 \
VELOCHAT_RP_ID=localhost \
VELOCHAT_RP_ORIGIN="http://localhost:$web_port" \
VELOCHAT_ALLOWED_ORIGINS="http://localhost:$web_port" \
RUST_LOG=warn \
  "$v2/target/debug/velochat-server" &
server_pid=$!
for _ in $(seq 1 50); do
  curl -fsS "http://127.0.0.1:$api_port/healthz" >/dev/null 2>&1 && break
  sleep 0.2
done

API="http://127.0.0.1:$api_port" WEB_PORT="$web_port" node "$here/passkeys.cjs"
# Database-side evidence: what the server actually stored.
psql "$target" -qAt -c "select 'stored: accounts=' || (select count(*) from identity.accounts)
  || ' passkeys=' || (select count(*) from identity.passkeys)
  || ' devices=' || (select count(*) from devices.devices)
  || ' open_ceremonies=' || (select count(*) from auth.webauthn_ceremonies)
  || ' audit=' || (select string_agg(event_type, ',' order by id) from audit.events)"
