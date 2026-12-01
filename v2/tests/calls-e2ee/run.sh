#!/usr/bin/env bash
# Real end-to-end call encryption test (see run.cjs): Chromium participants
# in a real LiveKit room, frame keys from the call key schedule.
# Usage: LIVEKIT_SECRET=... [LIVEKIT_HTTP=http://127.0.0.1:7880] tests/calls-e2ee/run.sh
# Needs: node, npm, and the `playwright` npm package with Chromium
# (NODE_PATH pointing at it).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
: "${LIVEKIT_SECRET:?set LIVEKIT_SECRET to the test LiveKit API secret}"
npm ci --prefix "$here" --no-audit --no-fund --silent
node "$here/run.cjs"
