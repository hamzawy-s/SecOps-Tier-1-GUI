#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

echo "== SecOps Tier 1 GUI Installer (Linux) =="
if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: Python 3 is required (3.10+ recommended)." >&2
  exit 1
fi
python3 - <<'PY'
import sys
if sys.version_info < (3,10):
    print('ERROR: Python 3.10+ is required.')
    sys.exit(1)
print('Python OK:', sys.version.split()[0])
PY

if [ ! -d ".venv" ]; then
  echo "Creating virtual environment..."
  python3 -m venv .venv || true
fi

# Use the venv when it is functional; otherwise fall back to the system
# interpreter if the runtime dependencies are already present.
PYTHON_BIN=""
if [ -x ".venv/bin/python" ] && .venv/bin/python -c 'import pip' >/dev/null 2>&1; then
  PYTHON_BIN=".venv/bin/python"
  "$PYTHON_BIN" -m pip install --upgrade pip >/dev/null
  "$PYTHON_BIN" -m pip install -r requirements.txt
elif python3 -c 'import requests, cryptography' >/dev/null 2>&1; then
  echo "Virtual environment unavailable; using system Python with existing dependencies."
  PYTHON_BIN="python3"
else
  echo "ERROR: Could not create a working virtual environment. Install python3-venv and re-run." >&2
  exit 1
fi

# Initialize local data dir (OS user data dir by default)
"$PYTHON_BIN" - <<'PY'
from backend.security import ensure_data_dir, load_config, DATA_DIR
from backend.database.database import init_db
ensure_data_dir()
load_config()
init_db()
print('Local data dir:', DATA_DIR)
PY

[ "$PYTHON_BIN" = ".venv/bin/python" ] && chmod 700 .venv 2>/dev/null || true
if [ -f "scripts/.bootstrap-users.json" ]; then
  echo "Applying one-time account bootstrap..."
  "$PYTHON_BIN" -u scripts/provision-users.py
fi
echo "Installation complete."
echo "Run: PORTAL_HOST=0.0.0.0 PORTAL_PORT=3000 ./run.sh"
