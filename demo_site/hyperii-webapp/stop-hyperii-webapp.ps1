<#
.SYNOPSIS
    Gracefully stops the StandardDispatch HyperII v3.0 Webapp Docker Compose stack.

.DESCRIPTION
    Tears down all 3 HyperII containers (hyperii-postgres, hyperii-backend, hyperii-frontend),
    removes runtime state metadata, optionally deletes the PostgreSQL named volume when
    -PurgeData is supplied, and verifies that ports 4000, 5176, and 5434 are FREE.

.PARAMETER PurgeData
    Also remove Docker named volumes (resets PostgreSQL back to the clean 2,012-row seed on next start).
#>
[CmdletBinding()]
param(
    [switch]$PurgeData
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = $PSScriptRoot
$composeFile = Join-Path $root 'docker-compose.yml'
$runtimeDir = Join-Path $root '.runtime'

function Test-PortListening([int]$Port) {
    $conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    return ($null -ne $conn)
}

Write-Host "========================================================================" -ForegroundColor Yellow
Write-Host "  StandardDispatch HyperII v3.0 — Graceful Shutdown" -ForegroundColor Yellow
Write-Host "========================================================================" -ForegroundColor Yellow

$composeArgs = @('down', '--remove-orphans')
if ($PurgeData) {
    $composeArgs += '-v'
    Write-Host "[INFO] -PurgeData specified: PostgreSQL named volume will be removed." -ForegroundColor Yellow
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

if (Test-Path -LiteralPath $runtimeDir) {
    Remove-Item -LiteralPath $runtimeDir -Recurse -Force -ErrorAction SilentlyContinue
}

# Verify all allocated ports are completely released
Start-Sleep -Seconds 1
$portReport = @(4000, 5176, 5434) | ForEach-Object {
    $busy = Test-PortListening -Port $_
    [PSCustomObject]@{
        Port   = $_
        Status = if ($busy) { 'IN_USE' } else { 'FREE' }
    }
}

Write-Host ""
Write-Host "Port Verification:" -ForegroundColor Cyan
$portReport | Format-Table -AutoSize

$stillBusy = @($portReport | Where-Object { $_.Status -eq 'IN_USE' })
if ($stillBusy.Count -gt 0) {
    Write-Warning "One or more ports are still in use by another process on the host."
    exit 1
}

Write-Host "[OK] StandardDispatch HyperII v3.0 stack stopped cleanly and all ports are FREE." -ForegroundColor Green
