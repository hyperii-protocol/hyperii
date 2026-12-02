<#
.SYNOPSIS
    External Unified 6-Demo Viva Harness (strictly outside victim webapps).

.DESCRIPTION
    Interactive stage controller for NIBM HDSE Mid-Viva Demos #1-#6 plus DB reset and health check:
      [1] Demo 1 — Post-Quantum Wire Secrecy & AEAD 1-Bit Tamper Probe
      [2] Demo 2 — Anti-Replay & 5x Concurrent Retry Storm (Legacy 5 rows vs. HyperII FLIP 1 row)
      [3] Demo 3 — HoK Stolen Token Reject + Offline WASM Child Escalation Block + CCBF Revoke
      [4] Demo 4 — Wire Tainted<T> (0x05) + Parameter-Committed Enclave (0x04) + TOCTOU Swap
      [5] Demo 5 — CPCP 50 MiB P3 Stream Preemption + Symmetric k6 Load -> Grafana (:3005)
      [6] Demo 6 — Zero-Rewrite Custom JSONB Attribute Persistence Across Legacy (:5433) & HyperII (:5434)
      [A] Run All Automated Proofs (1..6 + k6)
      [R] Reset Both PostgreSQL Databases Back to Clean 2,012 Seeded Rows
      [S] Stack Health Check (Monitoring + Legacy + HyperII + Burp :8080 status)
#>
[CmdletBinding()]
param(
    [string]$TargetHost = '127.0.0.1',
    [ValidateSet('menu', 'demo1', 'demo2', 'demo3', 'demo4', 'demo5', 'demo6', 'all', 'reset', 'status')]
    [string]$Action = 'menu'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$harnessDir = $PSScriptRoot
$repoRoot = (Resolve-Path (Join-Path $harnessDir '..\..')).Path
$probeScript = Join-Path $harnessDir 'viva_probe.mjs'
$k6Runner = Join-Path $repoRoot 'monitoring\run-k6-comparison.ps1'

function Show-StackStatus {
    Write-Host "`n=== Simultaneous 3-Stack Health & Port Status ($TargetHost) ===" -ForegroundColor Cyan
    $checks = @(
        @{ Name = 'Grafana LGTM'; Url = "http://${TargetHost}:3005/api/health" },
        @{ Name = 'Prometheus';   Url = "http://${TargetHost}:9090/-/ready" },
        @{ Name = 'Legacy UI';    Url = "http://${TargetHost}:5175/" },
        @{ Name = 'Legacy API';   Url = "https://${TargetHost}:3001/api/health" },
        @{ Name = 'HyperII UI';   Url = "http://${TargetHost}:5176/" },
        @{ Name = 'HyperII API';  Url = "https://${TargetHost}:4000/api/hyperii/health" }
    )
    foreach ($c in $checks) {
        $ok = $false
        $prev = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & curl.exe -ksSf --max-time 3 $c.Url > $null 2>&1
        if ($LASTEXITCODE -eq 0) { $ok = $true }
        $ErrorActionPreference = $prev
        $badge = if ($ok) { '[HEALTHY]' } else { '[DOWN]   ' }
        $color = if ($ok) { 'Green' } else { 'Red' }
        Write-Host ("  {0} {1,-14} -> {2}" -f $badge, $c.Name, $c.Url) -ForegroundColor $color
    }
    $burp = Get-NetTCPConnection -LocalPort 8080 -State Listen -ErrorAction SilentlyContinue
    if ($burp) {
        Write-Host '  [OPEN]    Burp Suite (:8080) is listening' -ForegroundColor Yellow
    } else {
        Write-Host '  [FREE]    Port :8080 is FREE for Burp Suite Pro' -ForegroundColor Green
    }
}

function Reset-BothDatabases {
    Write-Host "`nResetting both Legacy (:5433) and HyperII (:5434) PostgreSQL DBs back to 2,012 seeded rows..." -ForegroundColor Yellow
    foreach ($pair in @(
        @{ Container = 'standarddispatch-postgres'; Label = 'Legacy :5433' },
        @{ Container = 'hyperii-postgres'; Label = 'HyperII :5434' }
    )) {
        & docker exec $pair.Container psql -U postgres -d standarddispatch -c "DELETE FROM posts WHERE id > 2012;" | Out-Null
        $cnt = (& docker exec $pair.Container psql -U postgres -d standarddispatch -tAc "SELECT COUNT(*) FROM posts;").Trim()
        Write-Host ("  [OK] {0,-14} post count = {1}" -f $pair.Label, $cnt) -ForegroundColor Green
    }
}

function Invoke-Probe([string]$Mode) {
    Write-Host "`nRunning external cryptographic probe [$Mode] against $TargetHost..." -ForegroundColor Cyan
    & node $probeScript $Mode --host $TargetHost
    if ($LASTEXITCODE -ne 0) {
        throw "Probe [$Mode] failed (exit $LASTEXITCODE)."
    }
}

function Invoke-Action([string]$Choice) {
    switch ($Choice.ToLower()) {
        'demo1' { Invoke-Probe 'demo1' }
        'demo2' { Invoke-Probe 'demo2' }
        'demo3' { Invoke-Probe 'demo3' }
        'demo4' { Invoke-Probe 'demo4' }
        'demo5' {
            Invoke-Probe 'demo5'
            if ($TargetHost -eq '127.0.0.1' -or $TargetHost -eq 'localhost') {
                & powershell -NoProfile -ExecutionPolicy Bypass -File $k6Runner
            }
        }
        'demo6' { Invoke-Probe 'demo6' }
        'all'   {
            Invoke-Probe 'all'
            if ($TargetHost -eq '127.0.0.1' -or $TargetHost -eq 'localhost') {
                & powershell -NoProfile -ExecutionPolicy Bypass -File $k6Runner
            }
        }
        'reset' { Reset-BothDatabases }
        'status'{ Show-StackStatus }
    }
}

if ($Action -ne 'menu') {
    Invoke-Action $Action
    exit 0
}

while ($true) {
    Write-Host "`n========================================================================" -ForegroundColor Cyan
    Write-Host "  HyperII v3.0 vs. Legacy — External Live Viva Demo Controller ($TargetHost)" -ForegroundColor White
    Write-Host "========================================================================" -ForegroundColor Cyan
    Write-Host "  [1] Demo 1 — Post-Quantum Wire Secrecy & AEAD 1-Bit Tamper"
    Write-Host "  [2] Demo 2 — Anti-Replay & 5x Concurrent Retry Storm (FLIP)"
    Write-Host "  [3] Demo 3 — HoK Stolen Token, Offline WASM Child Escalation & CCBF"
    Write-Host "  [4] Demo 4 — Wire Tainted<T> (0x05) + Enclave (0x04) + TOCTOU Swap"
    Write-Host "  [5] Demo 5 — CPCP 50 MiB P3 Stream + Symmetric k6 Load -> Grafana :3005"
    Write-Host "  [6] Demo 6 — Zero-Rewrite Custom JSONB Attribute Verification"
    Write-Host "  [A] Run All Automated Demonstrations (1..6)"
    Write-Host "  [R] Reset Both PostgreSQL Databases to Clean 2,012 Seeded Rows"
    Write-Host "  [S] Check All Simultaneous Services & Ports"
    Write-Host "  [Q] Quit"
    $sel = Read-Host "`nSelect action"
    switch ($sel.Trim().ToUpper()) {
        '1' { Invoke-Action 'demo1' }
        '2' { Invoke-Action 'demo2' }
        '3' { Invoke-Action 'demo3' }
        '4' { Invoke-Action 'demo4' }
        '5' { Invoke-Action 'demo5' }
        '6' { Invoke-Action 'demo6' }
        'A' { Invoke-Action 'all' }
        'R' { Invoke-Action 'reset' }
        'S' { Invoke-Action 'status' }
        'Q' { exit 0 }
        default { Write-Host 'Invalid selection.' -ForegroundColor Yellow }
    }
}
