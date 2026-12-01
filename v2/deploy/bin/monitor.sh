#!/usr/bin/env bash
# Health checks, every 5 minutes (systemd timer). Problems go to the journal
# (journalctl -t velochat-monitor) and, if VELOCHAT_ALERT_URL is set in
# /opt/velochat/.env, to that URL (for example an ntfy.sh topic or a
# healthchecks.io check). Nothing about users or messages is sent: only
# which check failed.
set -uo pipefail
cd /opt/velochat || exit 1
set -a; . ./.env; set +a
problems=()

curl -fsS --max-time 5 "https://$VELOCHAT_API_DOMAIN/healthz" >/dev/null \
  || problems+=("public /healthz failed")
for s in postgres server caddy livekit coturn; do
  docker compose ps --status running "$s" | grep -q "$s" || problems+=("$s not running")
done
use="$(df --output=pcent / | tail -n1 | tr -dc 0-9)"
[ "$use" -lt 85 ] || problems+=("disk ${use}% full")
if [ -f backup-staging/last-success ]; then
  age_h=$(( ( $(date +%s) - $(date -d "$(cat backup-staging/last-success)" +%s) ) / 3600 ))
  [ "$age_h" -lt 26 ] || problems+=("last backup ${age_h}h ago")
else
  problems+=("no backup yet")
fi
[ -f backup-staging/last-offsite ] || problems+=("no off-site backup yet")
exp="$(echo | openssl s_client -connect "$VELOCHAT_API_DOMAIN:443" -servername "$VELOCHAT_API_DOMAIN" 2>/dev/null \
  | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)"
if [ -n "$exp" ]; then
  days=$(( ( $(date -d "$exp" +%s) - $(date +%s) ) / 86400 ))
  [ "$days" -gt 14 ] || problems+=("TLS certificate expires in ${days} days")
fi

if [ ${#problems[@]} -eq 0 ]; then
  [ -n "${VELOCHAT_HEARTBEAT_URL:-}" ] && curl -fsS --max-time 5 "$VELOCHAT_HEARTBEAT_URL" >/dev/null
  exit 0
fi
msg="velochat: $(IFS='; '; echo "${problems[*]}")"
logger -t velochat-monitor "$msg"
[ -n "${VELOCHAT_ALERT_URL:-}" ] && curl -fsS --max-time 5 -d "$msg" "$VELOCHAT_ALERT_URL" >/dev/null
exit 1
