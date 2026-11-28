#!/usr/bin/env bash
# Apply v2 migrations to a fresh throwaway database and run the SQL tests.
# Usage: PGURL=postgresql://postgres@host:port/postgres db/tests/run.sh
# Never point this at a production server: it creates and drops a database.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
: "${PGURL:?set PGURL to a disposable PostgreSQL 16 server}"
db="velochat_v2_test_$$"
admin() { psql "$PGURL" -v ON_ERROR_STOP=1 -qAt -c "$1"; }
admin "create database $db"
trap 'admin "drop database if exists $db with (force)" >/dev/null' EXIT
target="${PGURL%/*}/$db"
for m in "$here"/../migrations/*.sql; do
  psql "$target" -v ON_ERROR_STOP=1 -q -f "$m"
done
for t in "$here"/*_test.sql; do
  psql "$target" -v ON_ERROR_STOP=1 -q -o /dev/null -f "$t" 2>&1 | sed -E "s/^psql:[^ ]+ NOTICE:  //"
done
