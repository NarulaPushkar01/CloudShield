#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
export CLOUDSHIELD_PORT="${1:-3001}"
export CLOUDSHIELD_MODE=demo CLOUDSHIELD_SECURE_COOKIES=false CLOUDSHIELD_ALLOW_LIVE_ACTIONS=false
export CLOUDSHIELD_ALLOWED_ORIGINS="http://localhost:$CLOUDSHIELD_PORT,http://127.0.0.1:$CLOUDSHIELD_PORT"
docker compose -p cloudshield-presentation up -d --build
printf 'Open http://localhost:%s/demo\n' "$CLOUDSHIELD_PORT"
printf '%s\n' 'First start: docker compose -p cloudshield-presentation exec dashboard-api python scripts/manage_user.py pushkar --role admin'
