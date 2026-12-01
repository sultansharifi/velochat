#!/usr/bin/env bash
# Host firewall (ufw). Everything inbound is closed except:
#   22/tcp   SSH (rate limited; key-only login is set in README step 2)
#   80,443   Caddy: HTTPS API, LiveKit signalling, ACME; 443/udp for HTTP/3
#   3478     TURN (udp+tcp), 5349/tcp TURN over TLS
#   49160-49999/udp  TURN relay range (turnserver.conf)
#   7881/tcp, 50000-50999/udp  LiveKit media (livekit.yaml)
# PostgreSQL (5432), the API (8080) and LiveKit signalling (7880) listen on
# 127.0.0.1 only and are not opened here.
set -euo pipefail
ufw --force reset >/dev/null
ufw default deny incoming
ufw default allow outgoing
ufw limit 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw allow 443/udp
ufw allow 3478/udp
ufw allow 3478/tcp
ufw allow 5349/tcp
ufw allow 49160:49999/udp
ufw allow 7881/tcp
ufw allow 50000:50999/udp
ufw --force enable
ufw status verbose
