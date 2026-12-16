#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

HOST="${PORTAL_HOST:-127.0.0.1}"
PORT="${PORTAL_PORT:-3000}"

echo "== SecOps Tier 1 GUI =="

# Prefer the project virtualenv. Fall back to the system interpreter when the
# venv cannot be created on this host (some distros ship python3 without venv),
# as long as the runtime dependencies are already importable.
PYTHON_BIN=""
if [ -x ".venv/bin/python" ] && .venv/bin/python -c 'import requests, cryptography' >/dev/null 2>&1; then
  PYTHON_BIN=".venv/bin/python"
elif python3 -c 'import requests, cryptography' >/dev/null 2>&1; then
  PYTHON_BIN="python3"
else
  echo "Runtime dependencies are missing. Run ./install.sh first." >&2
  exit 1
fi
echo "Using interpreter: ${PYTHON_BIN}"

# One-time account bootstrap. The script removes the protected bootstrap file
# after success, so this is a no-op for normal starts.
if [ -f "scripts/.bootstrap-users.json" ]; then
  echo "Applying one-time account bootstrap..."
  "$PYTHON_BIN" -u scripts/provision-users.py
fi

echo "Starting server on ${HOST}:${PORT}"
if command -v xdg-open >/dev/null 2>&1; then
  (sleep 1; xdg-open "http://127.0.0.1:${PORT}" >/dev/null 2>&1 || true) &
fi
export PORTAL_HOST="$HOST" PORTAL_PORT="$PORT"
exec "$PYTHON_BIN" -u backend/main.py
