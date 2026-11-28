#!/usr/bin/env bash
# Offline RLS audit for the Velochat Supabase schema.
#
#   PGURL=postgres://postgres@localhost:5432/postgres ./run.sh            # all migrations
#   PGURL=... BASELINE_ONLY=1 ./run.sh                                    # initial schema only
#
# Creates a throwaway database, applies a minimal Supabase stub, the repo's
# migrations, synthetic seed data, then runs the attack cases and (unless
# BASELINE_ONLY) the expected-behaviour cases. Never point this at production.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
: "${PGURL:?set PGURL to a disposable PostgreSQL server}"
db="velochat_rls_audit_$$"
psql "$PGURL" -qc "create database $db" >/dev/null
trap 'psql "$PGURL" -qc "drop database if exists $db" >/dev/null' EXIT
target="${PGURL%/*}/$db"
if [[ "$PGURL" == *"?"* ]]; then target="${PGURL%%/postgres*}/$db?${PGURL#*\?}"; fi
psql "$target" -q -v ON_ERROR_STOP=1 -f "$here/00_supabase_stub.sql" >/dev/null 2>&1
for m in "$repo"/supabase/migrations/*.sql; do
  psql "$target" -q -v ON_ERROR_STOP=1 -f "$m" >/dev/null 2>&1 || { echo "migration failed: $m"; psql "$target" -q -v ON_ERROR_STOP=1 -f "$m"; exit 1; }
  echo "applied $(basename "$m")"
  [[ "${BASELINE_ONLY:-}" == "1" ]] && break
done
psql "$target" -q -v ON_ERROR_STOP=1 -f "$here/10_seed.sql" >/dev/null
psql "$target" -f "$here/20_attack_cases.sql" 2>&1
if [[ "${BASELINE_ONLY:-}" != "1" ]]; then
  psql "$target" -f "$here/30_expected_behaviour.sql" 2>&1
fi
