#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

HOST="${PORTAL_HOST:-127.0.0.1}"
PORT="${PORTAL_PORT:-8000}"

echo "== SecOps Tier 1 GUI =="
if [ ! -d ".venv" ]; then
  echo "Virtual environment not found. Run ./install.sh first."
  exit 1
fi
# shellcheck disable=SC1091
source .venv/bin/activate

python - <<'PY'
import importlib, sys
for m in ["requests","cryptography"]:
    try:
        importlib.import_module(m)
    except Exception:
        print(f"Missing dependency: {m}. Run ./install.sh")
        sys.exit(2)
print("Dependencies OK.")
PY

echo "Starting server on http://${HOST}:${PORT}"
if command -v xdg-open >/dev/null 2>&1; then
  (sleep 1; xdg-open "http://${HOST}:${PORT}" >/dev/null 2>&1 || true) &
fi
export PORTAL_HOST="$HOST" PORTAL_PORT="$PORT"
exec python -u backend/main.py
