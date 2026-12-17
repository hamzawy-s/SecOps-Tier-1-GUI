# SycOps System

A web-based security operations portal for Tier 1 investigations. SycOps System gives analysts one place to review security alerts from Splunk, investigate incident details, submit Tier 1 decisions to Shuffle SOAR, and track incident progress using available workflow evidence.

> **Screenshots:** Screenshots will be added later (no packaged screenshots are included in this repository yet).

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-4A6E8A)
![UI](https://img.shields.io/badge/Interface-Web%20Portal-5B9BDB)
![Integration](https://img.shields.io/badge/Integrations-Splunk%20%7C%20Shuffle-294B70)

---

## Overview

SycOps System is designed for Tier 1, Tier 2, Tier 3, and administrator workflows. It runs locally on the analyst workstation and communicates with Splunk and Shuffle over the network.

The portal integrates with:

- **Splunk Enterprise** (Management API search for alerts/events; optional HEC connectivity check)
- **Shuffle SOAR** (workflow discovery, execution correlation, and Tier 1 decision submission)
- **WF1** – alert processing / normalization and publishing
- **WF2** – Tier 1 incident intake and decision handling
- **WF3** – Tier 2 escalation handling and tracking (when escalated)

**Important workflow boundary:** the portal submits Tier 1 decisions to the **existing WF2 decision webhook**. It does **not** bypass WF2 and does **not** submit Tier 1 decisions directly to WF3.

---

## Key Features

### A. Sign-in and Account Provisioning
- Login-first portal: unauthenticated visitors see the sign-in page only (no public registration, no in-app admin creation).
- Accounts are created by an administrator. The available roles are `TIER1_ANALYST`, `TIER2_ANALYST`, `TIER3_ANALYST`, and `ADMIN`.
- Initial passwords are temporary and must be changed at first sign-in.
- `TIER3_ANALYST` accounts receive the Tier 3 workspace; `ADMIN` retains user management, connection settings, and access to all tiers.

### B. Dashboard (Overview)
- Alert/incident overview cards and severity statistics.
- Pending review / escalated / resolved counters (based on loaded portal data and local decisions).
- Recent alerts table with quick access to incident details.
- Connection/status indicators for Splunk and Shuffle.

### C. Alerts (raw Splunk detections)
This section displays **raw security detection events retrieved from Splunk** (Management API search).

Includes:
- Alert search and filtering (severity, status, date range).
- Sorting and pagination.
- Alert detail view with extracted fields and raw event JSON.

> The raw-alert query excludes WF1-published incident records (`source=shuffle:wf1` / `sourcetype=shuffle:soc:incident`) to avoid confusing detection alerts with published SOC incidents.

### D. Tier 1 Review Queue (WF1-published incidents)
This section displays incidents published by **WF1 to Splunk** and correlated with **WF2 intake evidence**.

- Separate from raw detection alerts to prevent duplicate ingestion and ingestion loops.
- Shows key incident fields (incident ID, alert name, severity, category, source/destination IP, detection time, status).
- Shows WF2 intake confirmation when matching WF2 execution evidence is found.
- An incident is marked **"Pending Tier 1 Review (WF2 intake confirmed)"** only when corresponding WF2 intake evidence is confirmed (e.g., intake/review-queue node evidence in the WF2 execution results).

### E. Incident Investigation (Alert Details)
Analysts can inspect:
- Incident ID / Alert ID
- Alert name, severity, category, status
- Source IP / Destination IP / ports / protocol
- Hostname / username (when present in the event)
- Detection rule and detection time (plus first/last seen when available)
- Raw Splunk event and extracted fields
- Workflow/incident timeline and local decision history
- Tier 2 visibility section (based on available local + Shuffle correlation evidence)

### F. Tier 1 Analyst Decisions
The incident detail page supports three Tier 1 decisions:

| Decision | What it does |
|---|---|
| **ESCALATE** | Sends the Tier 1 investigation decision to the existing **WF2 decision webhook** for Tier 2 escalation handling. |
| **RESOLVE** | Submits a Tier 1 resolution decision through **WF2**. |
| **NEEDS_INFO** | Submits a "needs more information" decision through **WF2** (incident remains pending for follow-up). |

Decision form fields:
- **Analyst Name** (required)
- **Investigation Notes** (required)

On successful submission, the portal records the response and shows a **Shuffle execution reference** (execution ID) when returned by the webhook response.

### G. Incident Lifecycle Tracking
The portal displays a timeline based on available local records and Shuffle execution evidence.

```mermaid
flowchart LR
    A[Splunk Detection] --> B[WF1 Processing]
    B --> C[Splunk Publishing]
    C --> D[WF2 Incident Intake]
    D --> E[Tier 1 Review]
    E --> F[Tier 1 Decision]
    F --> G[WF3 Tier 2 Handling<br/>when escalated]
```

The UI shows **confirmed workflow states** where evidence is available (for example, WF2 intake/execution results or local decision submission records). If evidence is not found, the portal shows a pending/unknown state rather than guessing.

### H. Settings and Local Audit History
- Update Splunk and Shuffle connection settings from the portal.
- Test connections from the settings page.
- Save local portal access settings (admin username/password change).
- View local decision/audit records stored by the portal (local decision history and tracked workflow references).

### I. Tier 3 Incident Command (`TIER3_ANALYST` / `ADMIN`)
Tier 3 has a dedicated `TIER3_ANALYST` role. Administrators can create Tier 3 accounts in **User Accounts**; `ADMIN` accounts also retain Tier 3 access and administration. Tier 3 analysts do not get Tier 1, Tier 2, user-management, or connection-settings access.

- **Explicit WF3 intake:** an administrator starts a sync. Only WF3 execution records whose status is `TIER2_ACTION_REQUIRED`, with a valid execution and incident reference, are imported. Cases are stored locally and duplicate executions are skipped. A Shuffle/WF3 connection failure is reported; existing cases remain available.
- **Investigation workspace:** lifecycle transitions, assignment, append-only notes, evidence references, IOC tracking, MITRE ATT&CK mappings, root-cause analysis, remediation verification, and generated incident reports.
- **Threat hunts:** saved Splunk searches run on the server using configured Splunk credentials. Searches are bounded to 90 days and 100 results, require an `index=` or `sourcetype=` scope, and reject destructive SPL commands.
- **Response governance:** high-impact actions require approval by a different Tier 3 analyst or administrator. The portal records proposals, approvals, and analyst-entered execution/rollback evidence; **it never executes endpoint isolation, blocking, account changes, or other response commands**.
- **Operations:** severity-based acknowledgement/containment/resolution SLA targets, audit history, and case metrics are local to the portal database.

Tier 3 data is not inferred when source records are missing. The workspace identifies unavailable Tier 1/2 or original-alert context. Live WF3 intake depends on Shuffle returning the expected execution fields; no workflow-side changes are made by this module.

---

## Getting Started as a Tier 1 Analyst

1. **Launch the application** (see Installation below).
2. **Sign in** with your assigned account. Change the temporary password when prompted.
3. An administrator opens **Connections & Settings** and configures Splunk/Shuffle if needed.
4. Enter the **Splunk server address** and **Splunk Management API** credentials (or bearer token, if used).
5. Enter the **Shuffle API address** (base URL) and **Personal API Key**.
6. **Test** Splunk and Shuffle connections (individually or together).
7. **Save configuration**.
8. Open the **Overview** dashboard.
9. Navigate to **Tier 1 Review Queue**.
10. Open an incident to investigate.
11. Review alert evidence (fields, raw event, timeline, network details).
12. Enter your **Analyst Name** and **Investigation Notes**.
13. Select **ESCALATE**, **RESOLVE**, or **NEEDS_INFO**.
14. Confirm the decision.
15. Review the returned **execution reference** and follow the incident lifecycle/timeline.

---

## Installation

### Requirements
- Python **3.10+** (recommended)
- Network access from the analyst workstation to the Splunk and Shuffle servers
- Valid Splunk and Shuffle credentials/API key (entered in the app UI)

### Linux (Ubuntu/Debian)

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
```

```bash
git clone https://github.com/hamzawy-s/SecOps-Tier-1-GUI.git
cd SecOps-Tier-1-GUI
chmod +x install.sh run.sh stop.sh
./install.sh
./run.sh
```

Open the application locally:

```text
http://127.0.0.1:3000
```

The portal binds to `127.0.0.1:3000` and is intended for local workstation use.

Stop the app:

```bash
./stop.sh
```

### Windows (PowerShell)

```powershell
git clone https://github.com/hamzawy-s/SecOps-Tier-1-GUI.git
cd SecOps-Tier-1-GUI
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\setup.ps1
.\run.ps1
```

Open the application:

```text
http://127.0.0.1:3000
```

After signing in as an `ADMIN`, configure Splunk and Shuffle from **Connections & Settings**, then create Tier 3 accounts from **User Accounts** by selecting `TIER3_ANALYST`. Tier 3 users open the Tier 3 dashboard directly; local case work remains available even if integrations are not configured. WF3 synchronization and Splunk hunts require their respective integrations.

Stop the app:

```powershell
.\stop.ps1
```

### Notes
- `install.sh` / `setup.ps1` create a local `.venv`, install dependencies from `requirements.txt`, and initialize the local data directory/database. On Windows the default data directory is `%USERPROFILE%\.soc_portal_gui`.
- `run.ps1` prefers `%LOCALAPPDATA%\SecOps-Tier1-GUI-venv` when present, then falls back to the project `.venv`. Set `SOC_PORTAL_DATA_DIR` before launch to override the default data path.
- `run.sh` / `run.ps1` start the local web server on `127.0.0.1:3000`.
- The application refuses non-loopback HTTP binds. For remote access, place a TLS-terminating reverse proxy in front of the loopback server and set `PORTAL_COOKIE_SECURE=1`.

---

## Splunk and Shuffle Configuration

All connection details are entered through **Connections & Settings** by an administrator (no first-run account wizard). **Do not hardcode credentials in source files.**

### Splunk (Management API) – required for alert retrieval
- **Default port:** `8089`
- **Used for:** searching/retrieving alerts and event details
- **Authentication:** username/password (basic) or bearer token (as supported by the portal)
- **TLS:** HTTPS by default; self-signed TLS can be allowed in the settings (lab use)

### Splunk HEC – optional for portal operation
- **Default port:** `8088`
- **Used for:** optional HEC connectivity test in the portal
- **Important:** HEC token is **not** the same as Splunk Management API credentials
- The **HEC token alone cannot authenticate Splunk searches** (the portal uses the Management API for searches)

### Shuffle SOAR – required for decision submission and workflow tracking
- **Default port:** `3001`
- **API base path:** `/api/v1` (example format: `http://<shuffle-host>:3001/api/v1`)
- **Authentication:** Shuffle **Personal API Key** (Bearer token)

### Configuration fields (portal UI)
The portal stores connection settings locally (server-side) and masks secret values in the UI. Typical fields include:
- Splunk server, port, scheme, auth method, username/password or token
- Splunk search query and earliest time range
- Optional Splunk HEC URL/token
- Shuffle base URL and API key
- Local portal admin username/password (local access only)

---

## Architecture

### Portal integration (runtime view)

```mermaid
flowchart TB
    SE[Splunk Enterprise] <-->|Management API search / events| P[SycOps System<br/>Security Operations Portal]
    P -->|Tier 1 decision webhook<br/>(existing WF2 webhook)| WF2[Shuffle WF2]
    WF2 -->|Escalation path / workflow handoff| WF3[Shuffle WF3]
```

### Detection-to-review relationship (WF1 / WF2)

```mermaid
flowchart LR
    SD[Splunk Detection] --> WF1[WF1]
    WF1 -->|Publish incident/event| HEC[Splunk HEC / Splunk Index]
    WF1 -->|Incident intake| WF2I[WF2 Incident Intake]
    HEC --> P[SycOps System]
    P -->|Tier 1 decision| WF2D[WF2 Decision Webhook]
    WF2D --> WF3[WF3 when escalated]
```

**Design note:** the portal reads Splunk data for analyst review and submits decisions to WF2. It does not bypass WF2 and does not call WF3 directly for Tier 1 decision submission.

---

## Security

The following controls are implemented in the current source code (see also `SECURITY.md`):

- **Server-side secrets handling:** Splunk credentials, HEC token, and Shuffle API key are stored in local server-side configuration, not in frontend code.
- **No secret echo to frontend:** API responses return masked secret status (e.g., set/not set), not secret values.
- **No browser localStorage for credentials:** credentials are not stored in browser localStorage.
- **Protected local config:** sensitive config values are encrypted at rest (Fernet when available via `cryptography`, with a local key file in the app data directory).
- **Local portal-owned data:** a local SQLite database stores portal audit/decision/workflow reference records.
- **Session authentication:** login session cookie (`HttpOnly`, `SameSite=Lax`).
- **CSRF protection:** state-changing API requests require `X-Requested-With: XMLHttpRequest`.
- **Decision idempotency:** decision submissions use an idempotency key and are deduplicated server-side.
- **Secret redaction in logs:** known secret values are redacted from request log messages.
- **Local-only HTTP:** The application binds to loopback by default and rejects non-loopback HTTP binds. Use a TLS-terminating reverse proxy for remote access, keep the backend bound to loopback, and set `PORTAL_COOKIE_SECURE=1`.

> Do not expose the built-in HTTP server directly to a network.

---

## Project Structure

```text
SecOps-Tier-1-GUI/
├── backend/
│   ├── main.py                  # HTTP server, routes, API handlers, page serving
│   ├── security.py              # local config, secret handling, sessions, password hashing
│   ├── database/
│   │   └── database.py          # local SQLite storage (decisions, workflow refs, audit)
│   └── integrations/
│       ├── splunk.py            # Splunk Management API search/test and normalization
│       └── shuffle.py           # Shuffle API discovery, decision webhook, execution lookup
├── frontend/
│   ├── templates/               # HTML pages (login, main app, settings)
│   └── static/                  # JS/CSS assets
├── tests/                       # smoke/security tests
├── docs/                        # documentation assets (e.g. release checklist)
├── install.sh / run.sh / stop.sh
├── setup.ps1 / run.ps1 / stop.ps1
├── README.md / INSTALL.md / SECURITY.md
└── requirements.txt
```

### Key file responsibilities
- `backend/main.py`: serves the web UI and implements API endpoints (auth, setup, config, alerts, review queue, timeline, decision submission).
- `backend/integrations/splunk.py`: connects to Splunk Management API, runs searches, normalizes events, and provides the separate WF1-published review-queue query.
- `backend/integrations/shuffle.py`: verifies Shuffle connectivity/workflows, submits Tier 1 decisions to the WF2 decision webhook, and reads execution evidence.
- `backend/security.py`: manages local data paths, config persistence, secret masking/encryption-at-rest handling, sessions, and password hashing.
- `backend/database/database.py`: creates/uses the local SQLite database for audit log, decision records, and workflow references.
- `frontend/templates/` and `frontend/static/`: portal UI (dashboard, alerts, review queue, investigation view, settings, login/setup).
- `tests/`: basic smoke and security-focused tests.

---

## Troubleshooting

### Splunk shows "Connection Failed" or "Authentication Failed"
- Confirm the Splunk **Management API** address/port (`8089` by default) and credentials.
- Use a Splunk account with permission to run the configured searches.
- If using HTTPS with a self-signed certificate in a lab, set TLS verification appropriately in the portal settings.

### No alerts appear
- Confirm the configured Splunk query and time range.
- Verify the target index/sourcetype/fields exist in your Splunk environment.
- Remember: **raw Alerts** exclude WF1-published incident records by design.

### Tier 1 Review Queue is empty
- Confirm WF1 has published incidents to Splunk (`source=shuffle:wf1`, `sourcetype=shuffle:soc:incident`).
- Confirm Shuffle connectivity and that WF2 executions are available for correlation.
- The queue marks incidents as pending Tier 1 review only when WF2 intake evidence is confirmed.

### Decision submission fails
- Check Shuffle API URL and API key in Connections & Settings.
- Confirm WF2 is reachable and the WF2 decision webhook is available.
- Review the error message shown in the portal and the local portal logs/output.

### UI looks outdated after an update
- Hard refresh the browser (`Ctrl+Shift+R`).
- Restart the local portal process (`./stop.sh` / `./run.sh` or `.\stop.ps1` / `.\run.ps1`).

---

## Known Limitations

- Splunk alert retrieval requires valid **Splunk Management API** credentials and search permissions.
- **Splunk HEC authentication** and **Splunk Search/Management API authentication** are separate; an HEC token alone is not sufficient for searches.
- The default alert query may need tuning for the indexes, sourcetypes, and field names used in your Splunk deployment.
- Workflow tracking depends on available **Shuffle execution evidence** and the configured time/history window.
- Full Tier 2 progression depends on a successful analyst escalation and successful WF3 execution.
- The repository includes Linux/Windows install scripts, but this README does **not** claim cross-device or Windows end-to-end installation has been validated in this environment unless separately tested.
- No LICENSE file is currently included in this repository (no license grant is documented here).

---

## Documentation and References

- Installation guide: [`INSTALL.md`](./INSTALL.md)
- Security notes: [`SECURITY.md`](./SECURITY.md)
- Release checklist (internal): [`docs/RELEASE_CHECKLIST.md`](./docs/RELEASE_CHECKLIST.md)

Repository: <https://github.com/hamzawy-s/SecOps-Tier-1-GUI>

---

## License

No `LICENSE` file is currently present in this repository. Add a license file if you intend to define reuse/distribution terms.
