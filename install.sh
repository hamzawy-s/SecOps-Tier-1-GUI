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
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
python -m pip install --upgrade pip >/dev/null
python -m pip install -r requirements.txt

# Initialize local data dir (OS user data dir by default)
python - <<'PY'
from backend.security import ensure_data_dir, load_config, DATA_DIR
from backend.database.database import init_db
ensure_data_dir()
load_config()
init_db()
print('Local data dir:', DATA_DIR)
PY

chmod 700 .venv 2>/dev/null || true
echo "Installation complete."
echo "Run: ./run.sh"
