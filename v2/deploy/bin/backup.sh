#!/usr/bin/env bash
# Encrypted backup of the database and the stored blobs.
#   backup.sh [--local-only] [--label NAME]
#
# Everything is encrypted with age to the PUBLIC keys in
# /opt/velochat/backup_recipients.txt before it touches disk; the matching
# private key stays offline with the owner, so a stolen server or a leaked
# B2 bucket does not reveal the backups. Without a recipients file this
# script refuses to run rather than write plaintext.
#
# Off-site copy: rclone remote "velochat-backup" in secrets/rclone.conf
# (Backblaze B2, see README). Local copies: newest 7 are kept.
set -euo pipefail
cd /opt/velochat
LOCAL_ONLY=0 LABEL=daily
while [ $# -gt 0 ]; do
  case "$1" in
    --local-only) LOCAL_ONLY=1; shift ;;
    --label) LABEL="$2"; shift 2 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
[[ "$LABEL" =~ ^[A-Za-z0-9._-]{1,80}$ ]] || { echo "bad label" >&2; exit 2; }
RCPT=/opt/velochat/backup_recipients.txt
[ -s "$RCPT" ] || { echo "no $RCPT: refusing to write an unencrypted backup" >&2; exit 1; }

ts="$(date -u +%Y%m%dT%H%M%SZ)"
dir="backup-staging/$ts-$LABEL"
mkdir -p "$dir"
chmod 0700 backup-staging "$dir"

# Database: custom format, streamed straight into age.
docker compose exec -T -u postgres postgres pg_dump -U postgres -Fc velochat \
  | age -R "$RCPT" -o "$dir/db.dump.age"

# Attachments and per-account backup blobs (already end-to-end encrypted by
# the apps; encrypted again so file names and sizes are not exposed).
PGIMG="$(docker compose config --images postgres | head -n1)"
docker run --rm --network none \
  -v velochat_attachments:/data/attachments:ro \
  -v velochat_userbackups:/data/userbackups:ro \
  "$PGIMG" tar -C /data -cf - attachments userbackups \
  | age -R "$RCPT" -o "$dir/files.tar.age"

( cd "$dir" && sha256sum db.dump.age files.tar.age > SHA256SUMS )
date -u +%FT%TZ > backup-staging/last-success
echo "backup written: $dir ($(du -sh "$dir" | cut -f1))"

# Keep the newest 7 local copies.
ls -1d backup-staging/*/ 2>/dev/null | sort | head -n -7 | xargs -r rm -rf

if [ "$LOCAL_ONLY" = 1 ]; then exit 0; fi
CONF=/opt/velochat/secrets/rclone.conf
if [ ! -s "$CONF" ]; then
  echo "WARNING: no off-site backup configured (secrets/rclone.conf)" >&2
  exit 3
fi
rclone --config "$CONF" copy "$dir" "velochat-backup:$ts-$LABEL"
# Off-site retention: 35 days.
rclone --config "$CONF" delete --min-age 35d velochat-backup:
rclone --config "$CONF" rmdirs --leave-root velochat-backup: || true
date -u +%FT%TZ > backup-staging/last-offsite
echo "off-site copy done"
