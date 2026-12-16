# Security Notes

## Secrets handling
- Splunk credentials, HEC tokens, and Shuffle API keys are entered in **Connections & Settings** by an administrator and stored only on the analyst workstation.
- Secrets are never stored in browser localStorage, frontend JS, or URL parameters.
- The backend stores sensitive config fields encrypted at rest (Fernet when available via `cryptography`) in a local config file.
- A unique local master key is generated per installation (`.portal_secret`) with restrictive permissions.
- Logs and UI errors redact secret values.

## Network exposure
- The built-in HTTP server binds to loopback (`127.0.0.1`) and refuses non-loopback binds.
- Do not expose the built-in HTTP server directly to a network. For remote access, use a TLS-terminating reverse proxy that connects to the loopback server and set `PORTAL_COOKIE_SECURE=1`.
- The server uses an in-memory session store, so sessions expire on logout, after eight hours, or when the process restarts.
- Requests are checked against `PORTAL_ALLOWED_HOSTS`; supplied `Origin` headers must match `PORTAL_ALLOWED_ORIGINS`. The app does not consume forwarded client-address headers.

## Windows LAN HTTPS mode
- `run-lan.ps1` keeps the backend on `127.0.0.1:3001`, sets Secure cookies, and allowlists the configured LAN host and HTTPS origin.
- `run-caddy.ps1` starts Caddy bound only to the selected host IPv4 address on TCP 3000 by default. The `Caddyfile` uses Caddy's local CA, disables HTTP redirects, and proxies to `127.0.0.1:3001`. The Caddy admin endpoint stays on `127.0.0.1:2019`; no plain-HTTP or database listener is opened by this configuration.
- Open the portal using `https://<host-LAN-IPv4>:3000`. Do not use plain `http://` or expose backend port 3001.
- Caddy's local root certificate is at `%APPDATA%\Caddy\pki\authorities\local\root.crt`. Because the local CA is not publicly trusted, every client must import this root before connecting. Transfer only `root.crt` over a trusted channel, verify its SHA-256 fingerprint through an independent channel, and import it into that user's `Cert:\CurrentUser\Root` store. Never bypass a certificate warning and never transfer `root.key`.
- No public DNS, router forwarding, or public-Internet exposure is required. The LAN IPv4 may change unless reserved in the router; update the scripts, proxy binding, and firewall scope if it changes.

### Windows firewall configuration
Run `configure-lan-firewall.ps1` from an elevated PowerShell after confirming the host LAN address. Preview first with `-WhatIf`, inspect the proposed changes, then run without `-WhatIf` to apply them. It exports the current firewall policy to `%USERPROFILE%\.soc_portal_gui\firewall-before-socportal-<timestamp>.wfw` before applying changes.

The script enables the active Public profile with default inbound action `Block`, removes Public applicability from enabled inbound Allow rules (preserving Domain/Private applicability where present and disabling Public-only rules), and creates this single portal rule. Other inbound services currently allowed on the Public profile may stop accepting connections.

| Rule | Direction | Protocol/port | Local address | Remote scope | Profile |
|---|---|---|---|---|---|
| `SecOpsPortal-LAN-HTTPS-<port>` (default: `SecOpsPortal-LAN-HTTPS-3000`) | Inbound Allow | Selected HTTPS port (default TCP 3000) | Selected host LAN IPv4 | The connected IPv4 subnet derived from that interface | Public |

It does not add a rule for backend TCP 3001, port 80, SQLite, PostgreSQL, or Splunk. The firewall policy backup can be imported to restore the previous policy.

### Host startup (Windows PowerShell)
Use an elevated window for the firewall preview and configuration. The firewall script is intentionally restricted to the active Public network profile and only permits the HTTPS port from the host's connected subnet.

```powershell
cd "$HOME\SecOps-Tier-1-GUI"
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\configure-lan-firewall.ps1 -LanHost 172.20.10.2 -HttpsPort 3000 -WhatIf
.\configure-lan-firewall.ps1 -LanHost 172.20.10.2 -HttpsPort 3000
```

Stop the existing local backend with Ctrl+C in its PowerShell window before switching it to LAN mode; do not run two backend instances against the same SQLite database. In a regular PowerShell window, start the backend and keep it open:

```powershell
cd "$HOME\SecOps-Tier-1-GUI"
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
$env:SOC_PORTAL_DATA_DIR = "$HOME\.soc_portal_gui"
.\run-lan.ps1 -LanHost 172.20.10.2 -HttpsPort 3000
```

In a second regular PowerShell window, start Caddy and keep it open:

```powershell
cd "$HOME\SecOps-Tier-1-GUI"
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\run-caddy.ps1 -LanHost 172.20.10.2 -HttpsPort 3000
```

After Caddy starts, get the root-certificate fingerprint to verify with each client through an independent trusted channel:

```powershell
$RootCert = Join-Path $env:APPDATA "Caddy\pki\authorities\local\root.crt"
Get-FileHash -Algorithm SHA256 -LiteralPath $RootCert
```

### Client certificate enrollment and connectivity (Windows PowerShell)
Copy only `root.crt` from the host to the client using a trusted method. First compare its SHA-256 fingerprint with the value communicated through a separate trusted channel. Stop if the values differ; do not import the file or bypass browser warnings.

```powershell
$PortalHost = "172.20.10.2"
$RootCert = Join-Path $HOME "Downloads\root.crt"
$ExpectedSha256 = (Read-Host "Enter the 64-character SHA-256 fingerprint verified out-of-band") -replace "\s", ""
if ($ExpectedSha256 -notmatch "^[A-Fa-f0-9]{64}$") { throw "Fingerprint must contain exactly 64 hexadecimal characters." }
$ActualSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $RootCert).Hash
if ($ActualSha256 -ne $ExpectedSha256.ToUpperInvariant()) { throw "Fingerprint mismatch. Do not trust this certificate." }

$Pem = Get-Content -Raw -LiteralPath $RootCert
$Base64 = $Pem -replace "-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s", ""
$DerPath = Join-Path $env:TEMP "soc-portal-root.cer"
[IO.File]::WriteAllBytes($DerPath, [Convert]::FromBase64String($Base64))
$Certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($DerPath)
$Constraints = $Certificate.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] } | Select-Object -First 1
if (-not $Constraints -or -not $Constraints.CertificateAuthority) { throw "The supplied certificate is not a CA root." }
Import-Certificate -FilePath $DerPath -CertStoreLocation Cert:\CurrentUser\Root | Format-List Subject,Thumbprint

Test-NetConnection $PortalHost -Port 3000
Invoke-RestMethod "https://${PortalHost}:3000/api/health"
Start-Process "https://${PortalHost}:3000"
```

Use the existing Anas account and its authorized first-login credential; the account is configured to require a password change. Do not use Aya's account or reset Anas's password. The root certificate must also be trusted on the host if the host itself opens the HTTPS URL in a browser.

## Authentication protections
- Login attempts are limited per source address: five failures within 15 minutes trigger a 60-second cooldown.
- Active sessions are checked against the current database account state and invalidated when the account is disabled, its role changes, or its password changes.
- Decision records use the authenticated account identity; client-supplied analyst names are not trusted.

## Reporting
If you find a security issue, do not post secrets. Provide reproduction steps and sanitized logs.
