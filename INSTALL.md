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
4. Open http://127.0.0.1:3000

## Windows (10/11)
1. Install Python 3.10+ (check "Add Python to PATH").
2. Extract/clone the repo.
3. In PowerShell:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\setup.ps1
.\run.ps1
```
4. Open http://127.0.0.1:3000

After signing in as an `ADMIN`, configure Splunk and Shuffle under **Connections & Settings**, then create a user with the `TIER3_ANALYST` role from **User Accounts**. Tier 3 users can work local cases without integration setup; importing eligible WF3 `TIER2_ACTION_REQUIRED` executions requires Shuffle. If Shuffle/WF3 is unavailable, the portal reports the failure and keeps existing local cases intact.

## Windows LAN portal (one shared server)

Run the portal on one Windows machine for both Tier 1 and Tier 2 workstations:

```powershell
.\run-portal-lan.ps1
```

The script selects the machine's private IPv4 address, creates a dedicated
Windows Firewall rule limited to that address and its local subnet (approve the
UAC prompt the first time), then starts the portal. On the Tier 1 and Tier 2
devices, open the printed URL, for example `http://192.168.1.20:3000`, and sign
in with each user's provisioned account. To choose a specific server address:

```powershell
.\run-portal-lan.ps1 -LanHost 192.168.1.20
```

This mode uses plain HTTP without certificates, so login details and portal
traffic are not encrypted. Use it only on a trusted LAN. It does not change the
Splunk or Shuffle connection settings; those connections continue to be made
from the portal server.

## Local data location
- Linux: `~/.local/share/secops-tier1-gui/`
- Windows: `%USERPROFILE%\.soc_portal_gui\`
- Override: `SOC_PORTAL_DATA_DIR`

## Clean uninstall
- Stop the app.
- Delete the app folder.
- Delete the local data directory (this removes local config/DB/master key).
