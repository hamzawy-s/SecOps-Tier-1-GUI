# SecOps Tier 1 GUI

A portable SOC Analyst web portal for Tier 1 incident management. It connects directly to **Splunk** (alert retrieval) and **Shuffle SOAR** (decision webhook + workflow tracking) over your local network.

This application runs on the analyst's workstation (default: `127.0.0.1:8000`). It does **not** depend on the developer machine, SSH to the Shuffle VM, OpenCode, or manual API commands.

## What it does
- First-launch setup wizard (local admin account + Splunk + Shuffle connections)
- Secure local credential storage (encrypted config + local master key, per-installation)
- Splunk alert retrieval (Management REST API, read-only search)
- Alert investigation view (details, network evidence, raw JSON viewer)
- Tier 1 decision submission to existing Shuffle WF2 decision webhook (`ESCALATE`, `RESOLVE`, `NEEDS_INFO`)
- Workflow/execution tracking (WF1/WF2/WF3 correlation via Shuffle API)
- Incident lifecycle timeline and local audit history

## System requirements
- Windows 10/11 or Ubuntu/Debian Linux
- Python 3.10+ (3.11+ recommended)
- Network access from analyst workstation to:
  - Splunk Management API (default port 8089)
  - Splunk HEC (optional, default 8088)
  - Shuffle API (default 3001, `/api/v1`)
- A modern browser (Chrome/Edge/Firefox)

## Security / data storage (important)
- No credentials are stored in browser localStorage or frontend code.
- Connection secrets are stored locally in an encrypted config file (Fernet when `cryptography` is available) under the OS user data directory.
- A per-installation local master key is generated on first initialization.
- Runtime data (config, DB, key, logs) is **not** committed to Git.
- Default mode binds to `127.0.0.1` only (local workstation mode).

Default local data directory:
- Linux: `~/.local/share/secops-tier1-gui/`
- Windows: `%APPDATA%\SecOpsTier1GUI\`
- Override with `SOC_PORTAL_DATA_DIR` (optional)

## Download
```bash
git clone https://github.com/hamzawy-s/SecOps-Tier-1-GUI.git
cd SecOps-Tier-1-GUI
```
Or download a release ZIP from GitHub and extract it.

## Install (Ubuntu/Debian Linux)
```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip
cd SecOps-Tier-1-GUI
chmod +x install.sh run.sh stop.sh
./install.sh
```

## Run (Linux)
```bash
./run.sh
```
Then open: http://127.0.0.1:8000

## Install (Windows 10/11 PowerShell)
```powershell
cd SecOps-Tier-1-GUI
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\setup.ps1
```

## Run (Windows)
```powershell
.\run.ps1
```
Then open: http://127.0.0.1:8000

## First launch (required)
1. Open the app in your browser.
2. Create the **local portal administrator** account (username + strong password).
3. Enter **Splunk** connection details (server, port 8089, protocol, auth method, credentials). HEC settings are optional.
4. Enter **Shuffle** connection details (server, API base URL, Personal API Key).
5. Click **Test Splunk Connection** and **Test Shuffle Connection** (or **Test All**).
6. When both required tests pass, click **Save Configuration & Open Dashboard**.

## Splunk configuration notes
- The app uses Splunk **Management REST API** (default `https://SPLUNK_HOST:8089`) for searches/alerts.
- **HEC token is not the same as Splunk search credentials**. Provide Splunk username/password or a Splunk bearer token with search permissions.
- HEC endpoint/token are optional and used only for HEC health checks (no HEC events are sent during normal connection tests).
- If using self-signed certs in a lab, you may disable TLS verification in the setup wizard (or provide a CA cert path).

## Shuffle configuration notes
- Provide the Shuffle API base URL (example: `http://SHUFFLE_HOST:3001/api/v1`) and a Personal API Key.
- The app discovers workflows via `GET /workflows` and uses the existing WF2 decision webhook. It does **not** modify workflows.

## Troubleshooting
- **Cannot connect to Splunk/Shuffle**: verify IP/port, firewall rules, and that the analyst workstation can reach the servers on the LAN.
- **Splunk Authentication Failed**: confirm management API credentials and permissions (search capability). HEC token will not work for search.
- **Shuffle Authentication Failed**: verify Personal API Key and base URL (`/api/v1`).
- **TLS/SSL error**: enable self-signed option for lab or configure a trusted CA certificate.
- **Port already in use**: stop the previous instance (`./stop.sh` / `./stop.ps1`) or set `PORTAL_PORT`.

## Update
1. Stop the app.
2. Backup your local data directory (config/db/key).
3. `git pull` (or download new release).
4. Re-run installer (`./install.sh` or `.\setup.ps1`).
5. Start the app. Existing local config/DB are preserved (not stored in repo).

## Development / local checks
```bash
python3 -m py_compile backend/main.py backend/security.py backend/database/database.py backend/integrations/splunk.py backend/integrations/shuffle.py
python3 -m pytest -q   # if pytest installed
```

## Repository safety
Before publishing, ensure no secrets/runtime data are committed. `.gitignore` excludes `data/`, `.env`, keys, DBs, logs, and venvs.
