#!/usr/bin/env bash
# Applies database migrations that have not run yet, in order, each in its
# own transaction, and keeps the app's login role in shape. Runs inside the
# postgres image (compose service "migrate"); safe to run again.
set -euo pipefail

export PGPASSWORD
PGPASSWORD="$(cat /run/secrets/postgres_password)"
APP_PW="$(cat /run/secrets/app_db_password)"

# The database itself (first run only).
if ! psql -d postgres -tAc "select 1 from pg_database where datname = 'velochat'" | grep -q 1; then
  psql -d postgres -v ON_ERROR_STOP=1 -c "create database velochat"
fi

psql -v ON_ERROR_STOP=1 -q <<'SQL'
create schema if not exists deploy;
revoke all on schema deploy from public;
create table if not exists deploy.migrations (
  name       text primary key,
  applied_at timestamptz not null default now()
);
SQL

applied=0
for f in $(ls /migrations/*.sql | sort); do
  name="$(basename "$f")"
  if psql -tAc "select 1 from deploy.migrations where name = '$name'" | grep -q 1; then
    continue
  fi
  echo "applying $name"
  # Each migration file has its own begin/commit.
  psql -v ON_ERROR_STOP=1 -q \
    -f "$f" \
    -c "insert into deploy.migrations (name) values ('$name')"
  applied=$((applied + 1))
done
echo "migrations applied: $applied"

# The server logs in as velochat_app, which can do nothing by itself
# (NOINHERIT); each connection pool switches to one service role with SET ROLE.
psql -v ON_ERROR_STOP=1 -q -v pw="$APP_PW" <<'SQL'
select format('create role velochat_app login noinherit password %L', :'pw')
where not exists (select 1 from pg_roles where rolname = 'velochat_app') \gexec
select format('alter role velochat_app login noinherit password %L', :'pw') \gexec
grant auth_svc, keys_svc, delivery_svc, channels_svc to velochat_app;
revoke all on database velochat from public;
grant connect on database velochat to velochat_app;
SQL
echo "app role ready"
