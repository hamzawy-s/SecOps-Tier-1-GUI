$ErrorActionPreference = "Stop"
Write-Host "== SecOps Tier 1 GUI Installer (Windows) =="

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
  Write-Error "Python 3.10+ is required. Install Python from https://www.python.org/downloads/ and re-run."
}

$pyver = python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
Write-Host "Python version: $pyver"

if (-not (Test-Path ".venv")) {
  Write-Host "Creating virtual environment..."
  python -m venv .venv
}

.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip | Out-Null
python -m pip install -r requirements.txt

python - <<'PY'
from backend.security import ensure_data_dir, load_config, DATA_DIR
from backend.database.database import init_db
ensure_data_dir(); load_config(); init_db()
print('Local data dir:', DATA_DIR)
PY

Write-Host "Installation complete."
Write-Host "Run: .\run.ps1"
