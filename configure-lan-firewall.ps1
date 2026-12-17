[CmdletBinding(SupportsShouldProcess = $true)]
param(
  [string]$LanHost = "",
  [ValidateRange(1, 65535)]
  [int]$HttpsPort = 3000
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this script from an elevated PowerShell window."
}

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

$ipBytes = $parsedIp.GetAddressBytes()
$isPrivateIpv4 = $ipBytes[0] -eq 10 -or
  ($ipBytes[0] -eq 172 -and $ipBytes[1] -ge 16 -and $ipBytes[1] -le 31) -or
  ($ipBytes[0] -eq 192 -and $ipBytes[1] -eq 168)
if (-not $isPrivateIpv4) {
  throw "Refusing a non-private LAN address."
}

$assigned = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $LanHost -ErrorAction SilentlyContinue |
  Where-Object { $_.AddressState -eq "Preferred" } |
  Select-Object -First 1
if (-not $assigned) {
  throw "LanHost $LanHost is not currently assigned to this computer."
}

$connection = Get-NetConnectionProfile -InterfaceIndex $assigned.InterfaceIndex -ErrorAction SilentlyContinue
if (-not $connection -or $connection.NetworkCategory -ne "Public") {
  throw "The selected host interface is no longer classified as Public. Review the network before changing firewall rules."
}

$prefixLength = [int]$assigned.PrefixLength
if ($prefixLength -lt 1 -or $prefixLength -gt 30) {
  throw "Unexpected LAN prefix length: $prefixLength"
}

$networkBytes = New-Object byte[] 4
for ($index = 0; $index -lt 4; $index++) {
  $remainingBits = $prefixLength - (8 * $index)
  if ($remainingBits -ge 8) {
    $mask = 255
  } elseif ($remainingBits -le 0) {
    $mask = 0
  } else {
    $mask = (255 -shl (8 - $remainingBits)) -band 255
  }
  $networkBytes[$index] = [byte]($ipBytes[$index] -band $mask)
}
$networkAddress = ($networkBytes -join ".")
$remoteSubnet = "$networkAddress/$prefixLength"

$caddyCommand = Get-Command caddy -ErrorAction SilentlyContinue
if ($caddyCommand) {
  $caddyPath = $caddyCommand.Source
} else {
  $caddyPath = Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Links\caddy.exe"
}
if (-not (Test-Path -LiteralPath $caddyPath)) {
  throw "Caddy executable not found. Reopen PowerShell after installing Caddy."
}

$dataDir = Join-Path $HOME ".soc_portal_gui"
if (-not (Test-Path -LiteralPath $dataDir)) {
  New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
}
$backupPath = Join-Path $dataDir ("firewall-before-socportal-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".wfw")
$ruleName = "SecOpsPortal-LAN-HTTPS-$HttpsPort"

if ($PSCmdlet.ShouldProcess($backupPath, "Export current Windows Firewall policy")) {
  & netsh.exe advfirewall export $backupPath | Out-Null
  if ($LASTEXITCODE -ne 0) {
    throw "Firewall policy export failed; no rules were changed."
  }
}

try {
  $allowRules = Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow
  $changed = 0
  $disabled = 0

  foreach ($rule in $allowRules) {
    if ($rule.Name -eq $ruleName) {
      continue
    }

    $profiles = @($rule.Profile.ToString() -split "," | ForEach-Object { $_.Trim() })
    if ($profiles -contains "Any") {
      $remainingProfiles = @("Domain", "Private")
    } elseif ($profiles -contains "Public") {
      $remainingProfiles = @($profiles | Where-Object { $_ -ne "Public" })
    } else {
      continue
    }

    if ($remainingProfiles.Count -gt 0) {
      if ($PSCmdlet.ShouldProcess($rule.DisplayName, "Remove Public profile applicability")) {
        Set-NetFirewallRule -Name $rule.Name -Profile $remainingProfiles
      }
      $changed++
    } else {
      if ($PSCmdlet.ShouldProcess($rule.DisplayName, "Disable Public-only inbound allow rule")) {
        Set-NetFirewallRule -Name $rule.Name -Enabled False
      }
      $disabled++
    }
  }

  if ($PSCmdlet.ShouldProcess("Windows Firewall Public profile", "Enable with default inbound block")) {
    Set-NetFirewallProfile -Profile Public -Enabled True -DefaultInboundAction Block
  }

  if ($PSCmdlet.ShouldProcess($ruleName, "Replace the LAN HTTPS allow rule")) {
    Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule `
      -Name $ruleName `
      -DisplayName "SycOps System HTTPS from LAN (TCP $HttpsPort)" `
      -Direction Inbound `
      -Enabled True `
      -Action Allow `
      -Profile Public `
      -Protocol TCP `
      -LocalAddress $LanHost `
      -LocalPort $HttpsPort `
      -RemoteAddress $remoteSubnet `
      -EdgeTraversalPolicy Block | Out-Null
  }
} catch {
  if (-not $WhatIfPreference -and (Test-Path -LiteralPath $backupPath)) {
    & netsh.exe advfirewall import $backupPath | Out-Null
    if ($LASTEXITCODE -ne 0) {
      Write-Error "Firewall update failed and automatic restore from $backupPath also failed."
    }
  }
  throw
}

Write-Host "Backup: $backupPath"
Write-Host "Allowed app endpoint: TCP $HttpsPort on $LanHost from $remoteSubnet"
Write-Host "Other enabled inbound Public allow rules changed: $changed; Public-only rules disabled: $disabled"
Write-Host "Backend TCP 3001 is not allowed from the LAN."
