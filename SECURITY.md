# Security Notes

## Secrets handling
- Splunk credentials, HEC tokens, and Shuffle API keys are entered in **Connections & Settings** by an administrator and stored only on the analyst workstation.
- Secrets are never stored in browser localStorage, frontend JS, or URL parameters.
- The backend stores sensitive config fields encrypted at rest (Fernet when available via `cryptography`) in a local config file.
- A unique local master key is generated per installation (`.portal_secret`) with restrictive permissions.
- Logs and UI errors redact secret values.

## Network exposure
- Default bind is `0.0.0.0:3000` so the portal is reachable from the lab LAN; keep the host firewall enabled and restrict access to the trusted lab network.
- Do not expose the portal publicly. LAN hosting should be explicitly configured only in trusted networks with firewall controls.

## Reporting
If you find a security issue, do not post secrets. Provide reproduction steps and sanitized logs.
