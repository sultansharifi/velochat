#!/usr/bin/env bash
# Start the tag that ran before the current one (from deploy-history.log).
set -euo pipefail
cd /opt/velochat
prev="$(grep -E ' deploy [^ ]+ ok$' deploy-history.log | awk '{print $3}' | tail -n 2 | head -n 1)"
[ -n "$prev" ] || { echo "no earlier successful deploy recorded" >&2; exit 1; }
exec ./bin/deploy.sh "$prev"
