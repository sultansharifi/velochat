#!/usr/bin/env bash
# End-to-end test of the deployment kit on a throwaway machine (CI runner):
# bootstrap, deploy, health through Caddy, automatic rollback of a broken
# release, encrypted backup and restore drill. Destroys /opt/velochat.
#   sudo deploy/test/stack-test.sh IMAGE GOOD_TAG BROKEN_TAG
set -euo pipefail
IMAGE="$1" GOOD="$2" BROKEN="$3"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "FAIL: $*" >&2; exit 1; }
step() { echo; echo "### $*"; }

step "bootstrap"
"$HERE/bootstrap.sh" --no-host-setup --domain localhost --ip 127.0.0.1 \
  --image "$IMAGE" --tag "$GOOD"
cd /opt/velochat
[ -s trust_root_public.txt ] || fail "no trust root printed"
for f in secrets/postgres_password secrets/app_db_password secrets/server.env; do
  [ "$(stat -c %a "$f")" = 600 ] || fail "$f is not mode 600"
done

step "health: direct, through Caddy (TLS), and API behaviour"
curl -fsS http://127.0.0.1:8080/healthz >/dev/null || fail "server not healthy"
ok=0
for _ in $(seq 1 30); do
  curl -fsS --cacert <(docker compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt) \
    https://localhost/healthz >/dev/null 2>&1 && { ok=1; break; }
  sleep 2
done
[ "$ok" = 1 ] || fail "Caddy TLS front door not answering"
code="$(curl -s -o /dev/null -w '%{http_code}' -k https://localhost/v1/session)"
[ "$code" = 401 ] || fail "unauthenticated /v1/session should be 401, got $code"
code="$(curl -s -o /dev/null -w '%{http_code}' -k https://localhost/internal-anything)"
[ "$code" = 404 ] || fail "non-API path should be 404 at the edge, got $code"

step "nothing private listens publicly"
if ss -ltnH | awk '{print $4}' | grep -E ':(5432|8080|7880)$' | grep -vE '^(127\.0\.0\.1|\[::1\]):'; then
  fail "postgres/API/livekit signalling listens beyond loopback"
fi

step "app role cannot act without SET ROLE"
docker compose exec -T -u postgres postgres psql -U postgres -d velochat -tAc \
  "select rolsuper, rolinherit from pg_roles where rolname='velochat_app'" | grep -qx 'f|f' \
  || fail "velochat_app must be non-superuser and noinherit"

step "broken release rolls back automatically"
if ./bin/deploy.sh "$BROKEN"; then fail "broken deploy reported success"; fi
grep -q "rolled back to $GOOD" deploy-history.log || fail "no rollback recorded"
curl -fsS http://127.0.0.1:8080/healthz >/dev/null || fail "not healthy after rollback"
grep -q "^VELOCHAT_SERVER_TAG=$GOOD$" .env || fail ".env not restored to $GOOD"

step "backups refuse to run unencrypted"
mv backup_recipients.txt recipients.bak
if ./bin/backup.sh --local-only 2>/dev/null; then fail "backup ran without recipients"; fi
mv recipients.bak backup_recipients.txt
ls backup-staging/*pre-deploy-"$BROKEN"* >/dev/null || fail "no pre-deploy backup was taken"

step "encrypted backup and restore drill"
key="$(mktemp -d)/key"
age-keygen -o "$key" 2>/dev/null
age-keygen -y "$key" > backup_recipients.txt
docker compose exec -T -u postgres postgres psql -U postgres -d velochat -qc \
  "insert into identity.accounts (id, username) values (gen_random_uuid(), 'restore_probe')"
./bin/backup.sh --local-only --label test
dir="$(ls -1d backup-staging/*-test | tail -n1)"
if grep -qa PGDMP "$dir/db.dump.age"; then fail "database dump is not encrypted"; fi
out="$(./bin/restore.sh --identity "$key" --from "$dir")"
echo "$out"
grep -q '^accounts|1$' <<<"$out" || fail "restored data missing"
grep -q "drill ok" <<<"$out" || fail "drill did not finish"
rm -f "$key"

echo; echo "ALL STACK TESTS PASSED"
