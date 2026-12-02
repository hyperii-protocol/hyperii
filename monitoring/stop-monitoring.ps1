<#
.SYNOPSIS
    Gracefully stops the standalone Grafana / OpenTelemetry LGTM observability stack.

.DESCRIPTION
    Stops `monitoring-lgtm` and `monitoring-otel-docker-collector` while preserving the
    `lgtm_data` Prometheus/Grafana history volume by default. Supply `-PurgeData` to wipe
    historical benchmark data for a completely clean run.
    Verifies ports 3005, 9090, 4317, and 4318 are FREE after shutdown.

.PARAMETER PurgeData
    Remove the persistent `lgtm_data` Docker volume (wipes all saved Legacy/HyperII run history).
#>
[CmdletBinding()]
param(
    [switch]$PurgeData
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = $PSScriptRoot
$composeFile = Join-Path $root 'docker-compose.yml'

function Test-PortListening([int]$Port) {
    $conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    return ($null -ne $conn)
}

Write-Host "========================================================================" -ForegroundColor Yellow
Write-Host "  StandardDispatch — Stopping Standalone Observability Stack" -ForegroundColor Yellow
Write-Host "========================================================================" -ForegroundColor Yellow

$composeArgs = @('down', '--remove-orphans')
if ($PurgeData) {
    $composeArgs += '-v'
    Write-Host "[INFO] -PurgeData specified: lgtm_data volume will be removed." -ForegroundColor Yellow
} else {
    Write-Host "[INFO] Preserving lgtm_data volume so Legacy/HyperII benchmark history remains saved." -ForegroundColor Cyan
}

$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    & docker compose -f $composeFile @composeArgs
    if ($LASTEXITCODE -ne 0) {
        throw "docker compose down failed with exit code $LASTEXITCODE."
    }
} finally {
    $ErrorActionPreference = $prevEap
}

Start-Sleep -Seconds 1
$portReport = @(3005, 9090, 4317, 4318) | ForEach-Object {
    [PSCustomObject]@{
        Port   = $_
        Status = if (Test-PortListening -Port $_) { 'IN_USE' } else { 'FREE' }
    }
}

Write-Host ""
Write-Host "Port Verification:" -ForegroundColor Cyan
$portReport | Format-Table -AutoSize

$stillBusy = @($portReport | Where-Object { $_.Status -eq 'IN_USE' })
if ($stillBusy.Count -gt 0) {
    Write-Warning "One or more monitoring ports are still bound by another process."
    exit 1
}

Write-Host "[OK] Standalone monitoring stack stopped cleanly and all ports are FREE." -ForegroundColor Green
