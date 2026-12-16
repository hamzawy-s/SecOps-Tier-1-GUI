$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not $env:SOC_PORTAL_DATA_DIR) {
  $env:SOC_PORTAL_DATA_DIR = Join-Path $HOME ".soc_portal_gui"
}

$PreferredPython = Join-Path $env:LOCALAPPDATA "SecOps-Tier1-GUI-venv\Scripts\python.exe"
$ProjectPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (Test-Path $PreferredPython) {
  $Python = $PreferredPython
} elseif (Test-Path $ProjectPython) {
  $Python = $ProjectPython
} else {
  Write-Error "Python environment not found. Run .\setup.ps1 or create the configured application venv."
}

# The app only supports unencrypted HTTP on the local machine.
$env:PORTAL_HOST = "127.0.0.1"
$env:PORTAL_PORT = if ($env:PORTAL_PORT) { $env:PORTAL_PORT } else { "3000" }
Write-Host "Starting SecOps Tier 1 GUI at http://$($env:PORTAL_HOST):$($env:PORTAL_PORT)"
Write-Host "Using Python: $Python"
Write-Host "Using application data: $env:SOC_PORTAL_DATA_DIR"
Start-Process "http://$($env:PORTAL_HOST):$($env:PORTAL_PORT)"
& $Python -u backend\main.py
