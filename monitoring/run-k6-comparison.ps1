<#
.SYNOPSIS
    Runs identical 15-second symmetric k6 load bursts against Legacy (:3001) and HyperII (:4000)
    and streams metrics directly to Grafana Prometheus Remote Write (:9090/api/v1/write).
#>
[CmdletBinding()]
param(
    [int]$CooldownSeconds = 8
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$k6Exe = (Get-Command 'k6' -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source)
if (-not $k6Exe -and (Test-Path 'C:\Program Files\k6\k6.exe')) {
    $k6Exe = 'C:\Program Files\k6\k6.exe'
}
if (-not $k6Exe) {
    throw 'k6 is not installed. Run: winget install GrafanaLabs.k6 --accept-package-agreements --accept-source-agreements'
}

$scriptPath = Join-Path $PSScriptRoot 'k6\symmetric-burst.js'
$env:K6_PROMETHEUS_RW_SERVER_URL = 'http://localhost:9090/api/v1/write'
$env:K6_PROMETHEUS_RW_TREND_STATS = 'p(50),p(95),p(99),avg,max'
$env:K6_PROMETHEUS_RW_PUSH_INTERVAL = '1s'

Write-Host '========================================================================' -ForegroundColor Cyan
Write-Host '  Symmetric 15s k6 Load Comparison -> Prometheus RW (:9090/api/v1/write)' -ForegroundColor White
Write-Host '========================================================================' -ForegroundColor Cyan

Write-Host "`n[1/2] Running 15s burst (up to 40 VUs) against Legacy API (https://127.0.0.1:3001)..." -ForegroundColor Yellow
& $k6Exe run -o experimental-prometheus-rw --tag stack=legacy -e TARGET=legacy $scriptPath
if ($LASTEXITCODE -ne 0) { throw "k6 legacy burst failed (exit $LASTEXITCODE)." }

Write-Host "`nCooling down $CooldownSeconds seconds so Legacy vs HyperII bursts sit cleanly side-by-side..." -ForegroundColor DarkGray
Start-Sleep -Seconds $CooldownSeconds

Write-Host "`n[2/2] Running 15s burst (up to 40 VUs) against HyperII Backend (https://127.0.0.1:4000)..." -ForegroundColor Magenta
& $k6Exe run -o experimental-prometheus-rw --tag stack=hyperii -e TARGET=hyperii $scriptPath
if ($LASTEXITCODE -ne 0) { throw "k6 hyperii burst failed (exit $LASTEXITCODE)." }

Write-Host "`n========================================================================" -ForegroundColor Green
Write-Host '  Symmetric k6 Load Bursts Complete — Row 3 Dashboard Populated!' -ForegroundColor Green
Write-Host '  Open Grafana: http://localhost:3005/d/legacy-vs-hyperii/b4e5c4f?from=now-5m&to=now&refresh=2s' -ForegroundColor White
Write-Host '========================================================================' -ForegroundColor Green
