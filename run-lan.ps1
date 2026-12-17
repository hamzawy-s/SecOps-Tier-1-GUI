param(
  [string]$LanHost = "",
  [ValidateRange(1, 65535)]
  [int]$HttpsPort = 3000
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not $LanHost) {
  $LanHost = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
    Sort-Object RouteMetric |
    Select-Object -First 1 |
    ForEach-Object {
      Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $_.InterfaceIndex -AddressState Preferred -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike "169.254.*" } |
        Sort-Object PrefixLength |
        Select-Object -First 1 -ExpandProperty IPAddress
    }
  if (-not $LanHost) { throw "Could not determine the active LAN IPv4 address." }
}

$parsedIp = $null
if (-not [System.Net.IPAddress]::TryParse($LanHost, [ref]$parsedIp) -or $parsedIp.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
  throw "LanHost must be an IPv4 address."
}

$bytes = $parsedIp.GetAddressBytes()
$isPrivateIpv4 = $bytes[0] -eq 10 -or
  ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) -or
  ($bytes[0] -eq 192 -and $bytes[1] -eq 168)
if (-not $isPrivateIpv4) {
  throw "Refusing a non-private LAN address."
}

$assignedAddress = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $LanHost -ErrorAction SilentlyContinue |
  Where-Object { $_.AddressState -eq "Preferred" }
if (-not $assignedAddress) {
  throw "LanHost $LanHost is not currently assigned to this computer."
}
$defaultRoute = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" -InterfaceIndex $assignedAddress[0].InterfaceIndex -ErrorAction SilentlyContinue
if (-not $defaultRoute) {
  throw "LanHost must belong to the host interface with the active default route."
}

if (-not $env:SOC_PORTAL_DATA_DIR) {
  $env:SOC_PORTAL_DATA_DIR = Join-Path $HOME ".soc_portal_gui"
}
$env:PORTAL_EXTERNAL_HOST = $LanHost
$env:PORTAL_EXTERNAL_PORT = [string]$HttpsPort
$env:PORTAL_HOST = "127.0.0.1"
$env:PORTAL_PORT = "3001"
$env:PORTAL_COOKIE_SECURE = "1"
$env:PORTAL_ALLOWED_HOSTS = "$LanHost,127.0.0.1,localhost"
$env:PORTAL_ALLOWED_ORIGINS = "https://${LanHost}:$HttpsPort,http://127.0.0.1:3001,http://localhost:3001"

$PreferredPython = Join-Path $env:LOCALAPPDATA "SecOps-Tier1-GUI-venv\Scripts\python.exe"
$ProjectPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (Test-Path $PreferredPython) {
  $Python = $PreferredPython
} elseif (Test-Path $ProjectPython) {
  $Python = $ProjectPython
} else {
  throw "Python environment not found. Run .\setup.ps1 or create the configured application venv."
}

Write-Host "Starting loopback-only backend at http://127.0.0.1:3001"
Write-Host "The LAN endpoint will be https://${LanHost}:$HttpsPort after Caddy is started."
Write-Host "Using application data: $env:SOC_PORTAL_DATA_DIR"
& $Python -u backend\main.py
