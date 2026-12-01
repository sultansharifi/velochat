#!/usr/bin/env bash
# Forced command for the "deploy" SSH user (README step 8). The GitHub
# deploy workflow can only ask for "deploy sha-<12 hex>" or "rollback";
# anything else is refused, so the CI key cannot open a shell.
set -euo pipefail
read -r action tag extra <<<"${SSH_ORIGINAL_COMMAND:-}"
[ -z "${extra:-}" ] || { echo "refused" >&2; exit 1; }
case "$action" in
  deploy)
    [[ "${tag:-}" =~ ^sha-[0-9a-f]{12}$ ]] || { echo "refused: bad tag" >&2; exit 1; }
    exec sudo -n /opt/velochat/bin/deploy.sh "$tag" ;;
  rollback)
    exec sudo -n /opt/velochat/bin/rollback.sh ;;
  *) echo "refused" >&2; exit 1 ;;
esac
