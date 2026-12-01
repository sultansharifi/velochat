#!/usr/bin/env bash
# Restore a backup made by backup.sh.
#   restore.sh --identity KEYFILE --from DIR [--live]
#
# DIR is a local backup directory (backup-staging/<ts>-<label>), or
# "remote:<ts>-<label>" to fetch it from the off-site copy first.
# KEYFILE is the age private key (kept offline; bring it only for the
# restore and delete it afterwards).
#
# Without --live this is a drill: the database is restored into a scratch
# database "velochat_restore_check", checked, and dropped; the running
# service is untouched. With --live the server is stopped, the database and
# blobs are replaced, migrations run and the server starts again.
set -euo pipefail
cd /opt/velochat
ID="" FROM="" LIVE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --identity) ID="$2"; shift 2 ;;
    --from) FROM="$2"; shift 2 ;;
    --live) LIVE=1; shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
[ -s "$ID" ] && [ -n "$FROM" ] || { echo "usage: restore.sh --identity KEY --from DIR [--live]" >&2; exit 2; }

if [[ "$FROM" == remote:* ]]; then
  name="${FROM#remote:}"
  [[ "$name" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "bad name" >&2; exit 2; }
  FROM="backup-staging/restore-$name"
  rclone --config secrets/rclone.conf copy "velochat-backup:$name" "$FROM"
fi
( cd "$FROM" && sha256sum -c --quiet SHA256SUMS )
echo "checksums ok"

psql_() { docker compose exec -T -u postgres postgres psql -U postgres -v ON_ERROR_STOP=1 -q "$@"; }

if [ "$LIVE" = 0 ]; then
  psql_ -c "drop database if exists velochat_restore_check" -c "create database velochat_restore_check"
  age -d -i "$ID" "$FROM/db.dump.age" \
    | docker compose exec -T -u postgres postgres pg_restore -U postgres --no-owner -d velochat_restore_check
  echo "restored into velochat_restore_check:"
  psql_ -d velochat_restore_check -tA -c "
    select 'accounts', count(*) from identity.accounts
    union all select 'devices', count(*) from devices.devices
    union all select 'migrations', count(*) from deploy.migrations"
  age -d -i "$ID" "$FROM/files.tar.age" | tar -tf - | wc -l | sed 's/^/files in archive: /'
  psql_ -c "drop database velochat_restore_check"
  echo "drill ok (live service untouched)"
  exit 0
fi

read -r -p "Replace the LIVE database and files from $FROM? Type RESTORE: " ok
[ "$ok" = RESTORE ] || { echo "cancelled"; exit 1; }
docker compose stop server
psql_ -c "drop database if exists velochat" -c "create database velochat"
age -d -i "$ID" "$FROM/db.dump.age" \
  | docker compose exec -T -u postgres postgres pg_restore -U postgres --no-owner -d velochat
PGIMG="$(docker compose config --images postgres | head -n1)"
age -d -i "$ID" "$FROM/files.tar.age" | docker run --rm -i --network none \
  -v velochat_attachments:/data/attachments -v velochat_userbackups:/data/userbackups \
  "$PGIMG" sh -c 'rm -rf /data/attachments/* /data/userbackups/* && tar -C /data -xf - && chown -R 10001:10001 /data/attachments /data/userbackups'
docker compose run --rm migrate
docker compose up -d server
echo "live restore done"
