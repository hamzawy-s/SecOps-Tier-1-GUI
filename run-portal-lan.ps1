[CmdletBinding()]
param(
  [string]$LanHost,
  [ValidateRange(1, 65535)]
  [int]$Port = 3000,
  [switch]$FirewallOnly,
  [string]$RemoteSubnet
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Test-IsAdministrator {
  $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$ruleName = "SecOpsPortal-LAN-HTTP-$Port"

if ($FirewallOnly) {
  if (-not (Test-IsAdministrator)) {
    throw "The firewall setup step must run as Administrator."
  }
  if (-not $LanHost -or -not $RemoteSubnet) {
    throw "LanHost and RemoteSubnet are required for firewall setup."
  }

  Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  New-NetFirewallRule `
    -Name $ruleName `
    -DisplayName "SycOps System HTTP from LAN (TCP $Port)" `
    -Direction Inbound `
    -Enabled True `
    -Action Allow `
    -Profile Any `
    -Protocol TCP `
    -LocalAddress $LanHost `
    -LocalPort $Port `
    -RemoteAddress $RemoteSubnet `
    -EdgeTraversalPolicy Block | Out-Null
  return
}

if (-not $LanHost) {
  $defaultRoute = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
    Sort-Object RouteMetric, InterfaceMetric |
    Select-Object -First 1
  if ($defaultRoute) {
    $LanHost = Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $defaultRoute.InterfaceIndex -ErrorAction SilentlyContinue |
      Where-Object { $_.AddressState -eq "Preferred" } |
      ForEach-Object {
        $candidate = [System.Net.IPAddress]::Parse($_.IPAddress).GetAddressBytes()
        if (
          $candidate[0] -eq 10 -or
          ($candidate[0] -eq 172 -and $candidate[1] -ge 16 -and $candidate[1] -le 31) -or
          ($candidate[0] -eq 192 -and $candidate[1] -eq 168)
        ) {
          $_
        }
      } |
      Select-Object -First 1 -ExpandProperty IPAddress
  }
}

$parsedIp = $null
if (-not [System.Net.IPAddress]::TryParse($LanHost, [ref]$parsedIp) -or $parsedIp.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
  throw "Could not select an IPv4 LAN address. Specify one with -LanHost, for example .\run-portal-lan.ps1 -LanHost 192.168.1.20."
}

$addressBytes = $parsedIp.GetAddressBytes()
$isPrivateIpv4 = $addressBytes[0] -eq 10 -or
  ($addressBytes[0] -eq 172 -and $addressBytes[1] -ge 16 -and $addressBytes[1] -le 31) -or
  ($addressBytes[0] -eq 192 -and $addressBytes[1] -eq 168)
if (-not $isPrivateIpv4) {
  throw "Refusing a non-private LAN address."
}

$assigned = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $LanHost -ErrorAction SilentlyContinue |
  Where-Object { $_.AddressState -eq "Preferred" } |
  Select-Object -First 1
if (-not $assigned) {
  throw "LanHost $LanHost is not currently assigned to this computer."
}
if ($assigned.PrefixLength -lt 1 -or $assigned.PrefixLength -gt 30) {
  throw "Unexpected LAN prefix length: $($assigned.PrefixLength)"
}

$networkBytes = New-Object byte[] 4
for ($index = 0; $index -lt 4; $index++) {
  $remainingBits = [int]$assigned.PrefixLength - (8 * $index)
  if ($remainingBits -ge 8) {
    $mask = 255
  } elseif ($remainingBits -le 0) {
    $mask = 0
  } else {
    $mask = (255 -shl (8 - $remainingBits)) -band 255
  }
  $networkBytes[$index] = [byte]($addressBytes[$index] -band $mask)
}
$remoteSubnet = "$($networkBytes -join '.')/$($assigned.PrefixLength)"

$existingRule = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
$firewallReady = $false
if ($existingRule) {
  $portFilter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $existingRule
  $addressFilter = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $existingRule
  $firewallReady = $existingRule.Enabled -eq "True" -and
    $existingRule.Direction -eq "Inbound" -and
    $existingRule.Action -eq "Allow" -and
    $portFilter.Protocol -eq "TCP" -and
    $portFilter.LocalPort -eq [string]$Port -and
    $addressFilter.LocalAddress -contains $LanHost -and
    $addressFilter.RemoteAddress -contains $remoteSubnet
}

if (-not $firewallReady) {
  $elevatedArguments = @(
    "-NoProfile",
    "-ExecutionPolicy", "Bypass",
    "-File", ('"{0}"' -f $PSCommandPath),
    "-FirewallOnly",
    "-LanHost", $LanHost,
    "-RemoteSubnet", $remoteSubnet,
    "-Port", [string]$Port
  )
  if (Test-IsAdministrator) {
    $elevatedProcess = Start-Process -FilePath (Join-Path $PSHOME "powershell.exe") -ArgumentList $elevatedArguments -Wait -PassThru
  } else {
    $elevatedProcess = Start-Process -FilePath (Join-Path $PSHOME "powershell.exe") -ArgumentList $elevatedArguments -Verb RunAs -Wait -PassThru
  }
  if ($elevatedProcess.ExitCode -ne 0) {
    throw "Could not configure the Windows Firewall rule (exit code $($elevatedProcess.ExitCode))."
  }
}

if (-not $env:SOC_PORTAL_DATA_DIR) {
  $env:SOC_PORTAL_DATA_DIR = Join-Path $HOME ".soc_portal_gui"
}

$preferredPython = Join-Path $env:LOCALAPPDATA "SecOps-Tier1-GUI-venv\Scripts\python.exe"
$projectPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (Test-Path $preferredPython) {
  $python = $preferredPython
} elseif (Test-Path $projectPython) {
  $python = $projectPython
} else {
  throw "Python environment not found. Run .\setup.ps1 first."
}

$env:PORTAL_HOST = $LanHost
$env:PORTAL_PORT = [string]$Port
$env:PORTAL_ALLOW_INSECURE_LAN = "1"
$env:PORTAL_COOKIE_SECURE = "0"
$env:PORTAL_ALLOWED_HOSTS = "$LanHost,127.0.0.1,localhost"
$env:PORTAL_ALLOWED_ORIGINS = "http://${LanHost}:$Port,http://127.0.0.1:$Port,http://localhost:$Port"

Write-Host "Starting the portal on http://${LanHost}:$Port"
Write-Host "Tier 1 and Tier 2 devices on $remoteSubnet can open that URL."
Write-Host "Press Ctrl+C to stop. HTTP is unencrypted; do not use this on an untrusted network."
Write-Host "Using application data: $env:SOC_PORTAL_DATA_DIR"
& $python -u backend\main.py
