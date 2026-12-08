#!/usr/bin/env bash
set -euo pipefail
PORT="${PORTAL_PORT:-8000}"
echo "Stopping SecOps Tier 1 GUI on port ${PORT} (if running locally)..."
if command -v ss >/dev/null 2>&1; then
  PIDS=$(ss -ltnp "sport = :${PORT}" 2>/dev/null | sed -n 's/.*pid=\([0-9]\+\).*/\1/p' | sort -u)
  if [ -n "$PIDS" ]; then
    echo "$PIDS" | xargs -r kill
    echo "Stopped: $PIDS"
    exit 0
  fi
fi
echo "No local listener found on port ${PORT}."
