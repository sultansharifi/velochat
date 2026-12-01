#!/usr/bin/env bash
# Give coturn the TLS certificate Caddy obtained for the domain (Caddy
# renews it; this runs daily and restarts coturn when it changed).
set -euo pipefail
cd /opt/velochat
set -a; . ./.env; set +a
d="$VELOCHAT_API_DOMAIN"
vol="$(docker volume inspect -f '{{.Mountpoint}}' velochat_caddy_data)"
src="$(find "$vol/caddy/certificates" -type d -name "$d" | head -n1)"
[ -n "$src" ] || { echo "no certificate for $d yet (Caddy obtains it on first start)" >&2; exit 1; }
dst=secrets/turn-tls
if ! cmp -s "$src/$d.crt" "$dst/fullchain.pem" 2>/dev/null; then
  install -o 65534 -m 0444 "$src/$d.crt" "$dst/fullchain.pem"
  install -o 65534 -m 0400 "$src/$d.key" "$dst/privkey.pem"
  docker compose restart coturn
  echo "coturn certificate updated"
fi
