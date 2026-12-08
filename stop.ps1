$port = if ($env:PORTAL_PORT) { $env:PORTAL_PORT } else { "8000" }
Write-Host "Stopping SecOps Tier 1 GUI on port $port..."
$conns = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
if ($conns) {
  $pids = $conns | Select-Object -ExpandProperty OwningProcess -Unique
  foreach ($pid in $pids) { Stop-Process -Id $pid -Force -ErrorAction SilentlyContinue; Write-Host "Stopped PID $pid" }
} else {
  Write-Host "No listener found on port $port."
}
