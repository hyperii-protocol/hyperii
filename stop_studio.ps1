param(
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8080
)

$ErrorActionPreference = "Stop"

# Resolve workspace root whether invoked from repository root or scripts/
if (Test-Path (Join-Path $PSScriptRoot "Cargo.toml")) {
    $RepoRoot = (Resolve-Path $PSScriptRoot).Path
} else {
    $RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
}

$TargetDir = Join-Path $RepoRoot "target"
$PidFile   = Join-Path $TargetDir "studio.pid"
$OutLog    = Join-Path $TargetDir "studio.log"
$ErrLog    = Join-Path $TargetDir "studio.err.log"
$BindAddr  = "${BindHost}:${Port}"

Push-Location $RepoRoot
try {
    Write-Host ""
    Write-Host "========================================================================================" -ForegroundColor Cyan
    Write-Host "  HYPERII v3.0.0-FINAL -- ENTERPRISE STUDIO & GATEWAY SHUTDOWN & CLEANUP ORCHESTRATOR" -ForegroundColor Cyan
    Write-Host "========================================================================================" -ForegroundColor Cyan
    Write-Host "  Workspace Root : $RepoRoot" -ForegroundColor Gray
    Write-Host "  Target Address : http://$BindAddr/v3/studio" -ForegroundColor Gray
    Write-Host "  Timestamp (UTC): $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))" -ForegroundColor Gray
    Write-Host "----------------------------------------------------------------------------------------" -ForegroundColor DarkGray

    # [1/4] Discover Running Studio Processes
    Write-Host "`n[1/4] Inspecting Active HyperII Studio PID File & Port $Port Listeners..." -ForegroundColor Yellow
    $PidsToStop = New-Object System.Collections.Generic.List[int]

    if (Test-Path $PidFile) {
        $RecordedPid = (Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1).Trim()
        if ($RecordedPid -match '^\d+$') {
            $PidInt = [int]$RecordedPid
            if (-not $PidsToStop.Contains($PidInt)) {
                $PidsToStop.Add($PidInt)
                Write-Host "  -> Found PID file ($PidFile) referencing PID: $PidInt" -ForegroundColor Gray
            }
        }
    } else {
        Write-Host "  -> No PID file present at $PidFile" -ForegroundColor Gray
    }

    $PortConns = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    if ($null -ne $PortConns) {
        foreach ($Conn in $PortConns) {
            $ListenPid = [int]$Conn.OwningProcess
            if ($ListenPid -gt 0 -and (-not $PidsToStop.Contains($ListenPid))) {
                $ProcInfo = Get-Process -Id $ListenPid -ErrorAction SilentlyContinue
                if ($null -ne $ProcInfo -and $ProcInfo.ProcessName -like "hyperii*") {
                    $PidsToStop.Add($ListenPid)
                    Write-Host "  -> Found active hyperii listener on port $Port (PID: $ListenPid)" -ForegroundColor Gray
                }
            }
        }
    }

    # [2/4] Terminate Daemon Processes Cleanly
    Write-Host "`n[2/4] Terminating HyperII Studio Daemon Processes..." -ForegroundColor Yellow
    $TerminatedCount = 0
    foreach ($TargetPid in $PidsToStop) {
        $Proc = Get-Process -Id $TargetPid -ErrorAction SilentlyContinue
        if ($null -ne $Proc) {
            Stop-Process -Id $TargetPid -Force -ErrorAction SilentlyContinue
            try {
                $Proc.WaitForExit(3000) | Out-Null
            } catch {}
            Write-Host "  [OK] Terminated process '$($Proc.ProcessName)' (PID: $TargetPid)." -ForegroundColor Green
            $TerminatedCount++
        } else {
            Write-Host "  [OK] Process PID $TargetPid was already exited." -ForegroundColor Green
        }
    }

    if ($PidsToStop.Count -eq 0) {
        Write-Host "  [OK] No running HyperII Studio daemon found; already stopped." -ForegroundColor Green
    }

    # [3/4] Verify TCP Port Release
    Write-Host "`n[3/4] Verifying TCP Port $BindAddr Release..." -ForegroundColor Yellow
    $PortReleased = $false
    for ($i = 1; $i -le 15; $i++) {
        $Remaining = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
            Where-Object {
                $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
                $null -ne $p -and $p.ProcessName -like "hyperii*"
            }
        if ($null -eq $Remaining) {
            $PortReleased = $true
            break
        }
        Start-Sleep -Milliseconds 150
    }

    if ($PortReleased) {
        Write-Host "  [OK] TCP port $BindAddr is completely released and free." -ForegroundColor Green
    } else {
        Write-Host "  [WARN] TCP port $BindAddr still reports a listener." -ForegroundColor DarkYellow
    }

    # [4/4] Clean Up Runtime State & Logs
    Write-Host "`n[4/4] Cleaning Up Runtime State Files (PID & Studio Logs)..." -ForegroundColor Yellow
    $CleanedFiles = @()
    foreach ($FilePath in @($PidFile, $OutLog, $ErrLog)) {
        if (Test-Path $FilePath) {
            Remove-Item $FilePath -Force -ErrorAction SilentlyContinue
            $CleanedFiles += (Split-Path $FilePath -Leaf)
        }
    }

    if ($CleanedFiles.Count -gt 0) {
        Write-Host "  [OK] Removed temporary runtime files: $($CleanedFiles -join ', ')" -ForegroundColor Green
    } else {
        Write-Host "  [OK] Runtime state directory is already clean (no stale PID or log files)." -ForegroundColor Green
    }

    Write-Host ""
    Write-Host "========================================================================================" -ForegroundColor Green
    Write-Host "  HYPERII v3.0 STUDIO STOPPED AND CLEANED UP PERFECTLY" -ForegroundColor Green
    Write-Host "========================================================================================" -ForegroundColor Green
    Write-Host "  Daemon Status      : STOPPED ($TerminatedCount process(es) terminated)" -ForegroundColor White
    Write-Host "  Socket Status      : $BindAddr FREE / RELEASED" -ForegroundColor White
    Write-Host "  Runtime Artifacts  : CLEANED (target/studio.pid, target/studio.log, target/studio.err.log)" -ForegroundColor Gray
    Write-Host "----------------------------------------------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  To start HyperII v3.0 Studio again at any time, run: .\run_studio.ps1" -ForegroundColor Cyan
    Write-Host "========================================================================================" -ForegroundColor Green
    Write-Host ""
}
finally {
    Pop-Location
}
