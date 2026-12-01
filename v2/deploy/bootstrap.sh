#!/usr/bin/env bash
# One-time setup of a fresh Ubuntu 24.04 server for Velochat v2.
# Run as root from a checkout of the repository:
#
#   sudo ./v2/deploy/bootstrap.sh --domain chat.example.org --ip 203.0.113.7 \
#        [--image ghcr.io/OWNER/velochat-server] [--tag sha-abc1234] \
#        [--apk-sha256 AA:BB:...]   # Android signing certificate fingerprint
#
# Every secret is generated HERE, on the server, and stays in
# /opt/velochat/secrets (root only). Nothing secret is printed except the
# sealed-sender trust root's PUBLIC key, which the apps are built with.
# Running it again keeps existing secrets and only refreshes config files.
set -euo pipefail

DOMAIN="" IP="" IMAGE="ghcr.io/sultansharifi/velochat-server" TAG="" APK_SHA="" HOST_SETUP=1
while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --ip) IP="$2"; shift 2 ;;
    --image) IMAGE="$2"; shift 2 ;;
    --tag) TAG="$2"; shift 2 ;;
    --apk-sha256) APK_SHA="$2"; shift 2 ;;
    # CI and local tests only: no packages, firewall or systemd timers.
    --no-host-setup) HOST_SETUP=0; shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
[[ "$DOMAIN" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ || ( "$DOMAIN" = localhost && "$HOST_SETUP" = 0 ) ]] \
  || { echo "--domain must be a hostname like chat.example.org" >&2; exit 2; }
[[ "$IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "--ip must be the public IPv4" >&2; exit 2; }

SRC="$(cd "$(dirname "$0")" && pwd)"
ROOT=/opt/velochat
S="$ROOT/secrets"

if [ "$HOST_SETUP" = 1 ]; then
  echo "== packages"
  apt-get update -q
  apt-get install -y -q docker.io docker-compose-v2 ufw age rclone openssl curl iproute2
  systemctl enable --now docker
  # Security updates install themselves.
  apt-get install -y -q unattended-upgrades
fi

echo "== files"
install -d -m 0755 "$ROOT" "$ROOT/bin" "$ROOT/well-known" "$ROOT/migrations"
install -d -m 0700 "$S" "$S/turn-tls" "$ROOT/backup-staging"
install -m 0644 "$SRC/compose.yaml" "$SRC/Caddyfile" "$SRC/livekit.yaml" "$ROOT/"
install -m 0755 "$SRC"/bin/*.sh "$ROOT/bin/"

rand() { openssl rand -base64 48 | tr -d '\n/+=' | cut -c1-48; }
keep_or_new() { [ -s "$1" ] || { umask 077; rand > "$1"; }; }

echo "== secrets (kept if they already exist)"
keep_or_new "$S/postgres_password"
keep_or_new "$S/app_db_password"
keep_or_new "$S/turn_secret"
keep_or_new "$S/livekit_secret"
[ -s "$S/livekit_key" ] || { umask 077; echo "vc$(openssl rand -hex 6)" > "$S/livekit_key"; }

if [ ! -s "$S/sender_cert.env" ]; then
  # Sealed-sender trust root. Generated here for a test server; the private
  # root key is not stored anywhere, so a future server certificate means a
  # new root and an app update. For production, run velochat-certgen on an
  # offline machine instead and copy only the two server values here.
  [ -n "$TAG" ] || { echo "--tag is required the first time" >&2; exit 2; }
  out="$(docker run --rm --entrypoint velochat-certgen "$IMAGE:$TAG")"
  umask 077
  grep -E '^VELOCHAT_(SERVER_CERTIFICATE|SENDER_CERT_KEY)=' <<<"$out" > "$S/sender_cert.env"
  grep -E '^TRUST_ROOT_PUBLIC=' <<<"$out" | cut -d= -f2 > "$ROOT/trust_root_public.txt"
  unset out
fi

umask 077
cat > "$S/server.env" <<EOF
VELOCHAT_DATABASE_URL=postgres://velochat_app:$(cat "$S/app_db_password")@127.0.0.1:5432/velochat
VELOCHAT_TURN_SECRET=$(cat "$S/turn_secret")
VELOCHAT_LIVEKIT_API_KEY=$(cat "$S/livekit_key")
VELOCHAT_LIVEKIT_API_SECRET=$(cat "$S/livekit_secret")
$(cat "$S/sender_cert.env")
EOF
cat > "$S/livekit.env" <<EOF
LIVEKIT_KEYS=$(cat "$S/livekit_key"): $(cat "$S/livekit_secret")
EOF
{ sed "s/^realm=.*/realm=$DOMAIN/" "$SRC/turnserver.conf"; echo "static-auth-secret=$(cat "$S/turn_secret")"; } \
  > "$S/turnserver.conf"
# coturn runs as "nobody" (65534) inside its container and must read its
# config (which holds the TURN secret) and TLS key; nothing else is readable.
chown 65534 "$S/turnserver.conf"
chmod 0400 "$S/turnserver.conf"
chmod 0755 "$S" "$S/turn-tls"
chmod 0600 "$S"/*_password "$S"/*_secret "$S"/livekit_key "$S"/*.env
umask 022

if [ ! -s "$ROOT/backup_recipients.txt" ]; then
  # Backup encryption key pair. Only the PUBLIC half stays on the server; the
  # private half is shown once and then destroyed. Without it no backup
  # can be read, by anyone, including whoever steals the server.
  kd="$(mktemp -d)"; k="$kd/key"
  age-keygen -o "$k" 2>/dev/null
  age-keygen -y "$k" > "$ROOT/backup_recipients.txt"
  echo
  echo "================ BACKUP KEY: SAVE THIS NOW, IT IS SHOWN ONCE ================"
  grep '^AGE-SECRET-KEY-' "$k"
  echo "Store it in your password manager. It is needed to restore a backup."
  echo "==============================================================================="
  echo
  shred -u "$k" 2>/dev/null || rm -f "$k"
  rmdir "$kd"
fi

echo "== settings"
cur_tag="$TAG"
if [ -z "$cur_tag" ] && [ -f "$ROOT/.env" ]; then
  cur_tag="$(grep -E '^VELOCHAT_SERVER_TAG=' "$ROOT/.env" | cut -d= -f2)"
fi
cat > "$ROOT/.env" <<EOF
VELOCHAT_API_DOMAIN=$DOMAIN
VELOCHAT_PUBLIC_IPV4=$IP
VELOCHAT_SERVER_IMAGE=$IMAGE
VELOCHAT_SERVER_TAG=$cur_tag
EOF

if [ -n "$APK_SHA" ]; then
  cat > "$ROOT/well-known/assetlinks.json" <<EOF
[{"relation":["delegate_permission/common.handle_all_urls","delegate_permission/common.get_login_creds"],
  "target":{"namespace":"android_app","package_name":"org.velochat.velochat",
            "sha256_cert_fingerprints":["$APK_SHA"]}}]
EOF
elif [ ! -f "$ROOT/well-known/assetlinks.json" ]; then
  echo '[]' > "$ROOT/well-known/assetlinks.json"
fi

if [ "$HOST_SETUP" = 1 ]; then
  echo "== firewall"
  "$ROOT/bin/firewall.sh"

  echo "== deploy user (for the GitHub deploy workflow; no shell, no password)"
  id deploy >/dev/null 2>&1 || useradd --create-home --shell /bin/bash deploy
  passwd -l deploy >/dev/null
  install -d -o deploy -g deploy -m 0700 /home/deploy/.ssh
  touch /home/deploy/.ssh/authorized_keys
  chown deploy:deploy /home/deploy/.ssh/authorized_keys && chmod 0600 /home/deploy/.ssh/authorized_keys
  echo "deploy ALL=(root) NOPASSWD: /opt/velochat/bin/deploy.sh, /opt/velochat/bin/rollback.sh" \
    > /etc/sudoers.d/velochat-deploy
  chmod 0440 /etc/sudoers.d/velochat-deploy
  visudo -cf /etc/sudoers.d/velochat-deploy >/dev/null

  echo "== timers"
  for unit in "$SRC"/systemd/*; do install -m 0644 "$unit" /etc/systemd/system/; done
  systemctl daemon-reload
  systemctl enable --now velochat-backup.timer velochat-monitor.timer velochat-turn-cert.timer
fi

echo "== first start"
"$ROOT/bin/deploy.sh" "$cur_tag"

echo
echo "Done. Build the apps with:"
echo "  --dart-define=VELOCHAT_SERVER_URL=https://$DOMAIN/"
echo "  --dart-define=VELOCHAT_TRUST_ROOT=$(cat "$ROOT/trust_root_public.txt" 2>/dev/null || echo '<see trust_root_public.txt>')"
echo "Next: configure off-site backups (deploy/README.md, step 6)."
