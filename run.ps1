$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not (Test-Path ".venv\Scripts\Activate.ps1")) {
  Write-Error "Virtual environment not found. Run .\setup.ps1 first."
}
.\.venv\Scripts\Activate.ps1
$env:PORTAL_HOST = if ($env:PORTAL_HOST) { $env:PORTAL_HOST } else { "127.0.0.1" }
$env:PORTAL_PORT = if ($env:PORTAL_PORT) { $env:PORTAL_PORT } else { "8000" }
Write-Host "Starting SecOps Tier 1 GUI at http://$($env:PORTAL_HOST):$($env:PORTAL_PORT)"
Start-Process "http://$($env:PORTAL_HOST):$($env:PORTAL_PORT)"
python -u backend/main.py
