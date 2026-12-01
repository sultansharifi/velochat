#!/usr/bin/env bash
# Deploy (or roll back to) one server image tag:
#   /opt/velochat/bin/deploy.sh sha-abc1234
# Takes a database backup first, applies new migrations from that image,
# starts the server and checks /healthz. If the new server does not become
# healthy, the previous tag is started again and the script fails.
#
# Migrations only move forward. Rolling back the server to an older tag is
# safe because migrations are additive (new columns/tables, no drops in the
# same release); a migration that is not must say so in its PR.
set -euo pipefail
cd /opt/velochat

TAG="${1:-}"
[[ "$TAG" =~ ^[A-Za-z0-9._-]{1,128}$ ]] || { echo "usage: deploy.sh <image tag>" >&2; exit 2; }
set -a; . ./.env; set +a
PREV="${VELOCHAT_SERVER_TAG:-}"
IMG="$VELOCHAT_SERVER_IMAGE:$TAG"
log() { echo "$(date -u +%FT%TZ) $*" | tee -a deploy-history.log; }

log "deploy $TAG (previous: ${PREV:-none})"
# Tags are immutable (sha-<commit>), so a local copy is the same image.
docker image inspect "$IMG" >/dev/null 2>&1 || docker pull -q "$IMG"

# Database backup before touching the schema (kept locally, encrypted).
if docker compose ps --status running postgres | grep -q postgres; then
  ./bin/backup.sh --local-only --label "pre-deploy-$TAG"
fi

# Migrations ship inside the image they belong to.
tmp="$(docker create "$IMG")"
rm -rf migrations.new && docker cp "$tmp:/usr/share/velochat/migrations" migrations.new
docker rm -f "$tmp" >/dev/null
rm -rf migrations && mv migrations.new migrations

docker compose up -d --wait postgres
docker compose up -d caddy livekit coturn
docker compose run --rm migrate

# Exported too: compose prefers the shell environment over .env.
set_tag() { sed -i "s/^VELOCHAT_SERVER_TAG=.*/VELOCHAT_SERVER_TAG=$1/" .env; export VELOCHAT_SERVER_TAG="$1"; }
healthy() {
  for _ in $(seq 1 30); do
    curl -fsS --max-time 2 http://127.0.0.1:8080/healthz >/dev/null 2>&1 && return 0
    sleep 2
  done
  return 1
}

set_tag "$TAG"
docker compose up -d server
if healthy; then
  log "deploy $TAG ok"
  docker image prune -f >/dev/null
  exit 0
fi

log "deploy $TAG FAILED health check"
docker compose logs --tail 50 server || true
if [ -n "$PREV" ] && [ "$PREV" != "$TAG" ]; then
  set_tag "$PREV"
  docker compose up -d server
  healthy && log "rolled back to $PREV" || log "ROLLBACK TO $PREV ALSO UNHEALTHY"
fi
exit 1
