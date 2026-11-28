#!/usr/bin/env bash
# Usage: PGURL=postgres://postgres@localhost:55432/postgres ./run.sh
# Creates a throwaway database, applies the Supabase stub, the real migration,
# synthetic seed data, then runs the attack cases. Never point this at production.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
: "${PGURL:?set PGURL to a disposable PostgreSQL server}"
db="velochat_rls_audit_$$"
psql "$PGURL" -qc "create database $db" >/dev/null
trap 'psql "$PGURL" -qc "drop database if exists $db" >/dev/null' EXIT
target="${PGURL%/*}/$db"
psql "$target" -q -v ON_ERROR_STOP=1 -f "$here/00_supabase_stub.sql" >/dev/null
psql "$target" -q -v ON_ERROR_STOP=1 -f "$repo/supabase/migrations/20260715220000_initial_schema.sql" >/dev/null
psql "$target" -q -v ON_ERROR_STOP=1 -f "$here/10_seed.sql" >/dev/null
psql "$target" -f "$here/20_attack_cases.sql" 2>&1
