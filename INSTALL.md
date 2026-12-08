# Installation Guide

## Linux (Ubuntu/Debian)
1. Install Python 3.10+ and venv support:
```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
```
2. Clone/download the repo.
3. Run:
```bash
chmod +x install.sh run.sh stop.sh
./install.sh
./run.sh
```
4. Open http://127.0.0.1:8000

## Windows (10/11)
1. Install Python 3.10+ (check "Add Python to PATH").
2. Extract/clone the repo.
3. In PowerShell:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\setup.ps1
.\run.ps1
```
4. Open http://127.0.0.1:8000

## Local data location
- Linux: `~/.local/share/secops-tier1-gui/`
- Windows: `%APPDATA%\SecOpsTier1GUI\`
- Override: `SOC_PORTAL_DATA_DIR`

## Clean uninstall
- Stop the app.
- Delete the app folder.
- Delete the local data directory (this removes local config/DB/master key).
