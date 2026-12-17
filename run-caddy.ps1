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
  Where-Object { $_.AddressState -eq "Preferred" } |
  Select-Object -First 1
if (-not $assignedAddress) {
  throw "LanHost $LanHost is not currently assigned to this computer."
}
$defaultRoute = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" -InterfaceIndex $assignedAddress.InterfaceIndex -ErrorAction SilentlyContinue
if (-not $defaultRoute) {
  throw "LanHost must belong to the host interface with the active default route."
}

$env:PORTAL_EXTERNAL_HOST = $LanHost
$env:PORTAL_EXTERNAL_PORT = [string]$HttpsPort
$CaddyCommand = Get-Command caddy -ErrorAction SilentlyContinue
if ($CaddyCommand) {
  $Caddy = $CaddyCommand.Source
} else {
  $Caddy = Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Links\caddy.exe"
}
if (-not (Test-Path $Caddy)) {
  throw "Caddy was not found. Reopen PowerShell after installing Caddy."
}

& $Caddy validate --config (Join-Path $PSScriptRoot "Caddyfile") --adapter caddyfile
if ($LASTEXITCODE -ne 0) {
  throw "Caddy configuration validation failed."
}

Write-Host "Starting HTTPS reverse proxy at https://${LanHost}:$HttpsPort"
& $Caddy run --config (Join-Path $PSScriptRoot "Caddyfile") --adapter caddyfile
