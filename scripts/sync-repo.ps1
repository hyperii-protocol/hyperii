# =============================================================================
# HyperII v3.0 -- Cross-Laptop Dual-Remote Sync Helper (Windows PowerShell 5.1)
# Usage:
#   powershell -ExecutionPolicy Bypass -File scripts/sync-repo.ps1 -Action status
#   powershell -ExecutionPolicy Bypass -File scripts/sync-repo.ps1 -Action pull
#   powershell -ExecutionPolicy Bypass -File scripts/sync-repo.ps1 -Action push
# =============================================================================
param(
    [ValidateSet("status", "pull", "push")]
    [string]$Action = "status"
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location $RepoRoot

function Show-SyncState {
    Write-Host "================================================================================" -ForegroundColor Cyan
    Write-Host "  HyperII v3.0 -- Dual-Remote Sync Status (Windows)" -ForegroundColor Cyan
    Write-Host "  Workspace : $RepoRoot" -ForegroundColor Cyan
    Write-Host "================================================================================" -ForegroundColor Cyan

    git fetch origin --prune; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    git fetch github --prune; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $branch = (git rev-parse --abbrev-ref HEAD).Trim()
    $localSha = (git rev-parse HEAD).Trim()
    $originSha = (git rev-parse origin/main).Trim()
    $githubSha = (git rev-parse github/main).Trim()
    $originDiff = (git rev-list --left-right --count HEAD...origin/main).Trim()
    $githubDiff = (git rev-list --left-right --count HEAD...github/main).Trim()

    Write-Host "  Branch         : $branch"
    Write-Host "  Local HEAD     : $localSha"
    Write-Host "  origin/main    : $originSha  (ahead behind: $originDiff)"
    Write-Host "  github/main    : $githubSha  (ahead behind: $githubDiff)"

    if ($originSha -ne $githubSha) {
        Write-Warning "origin/main and github/main differ!"
    }

    Write-Host "--- Working Tree (short) ---"
    git status --short | Out-Host
    Write-Host "================================================================================" -ForegroundColor Cyan
    return @{ Origin = $originSha; Github = $githubSha }
}

function Test-TrackedDirty {
    git diff --quiet
    if ($LASTEXITCODE -ne 0) { return $true }
    git diff --cached --quiet
    if ($LASTEXITCODE -ne 0) { return $true }
    return $false
}

try {
    switch ($Action) {
        "status" {
            $null = Show-SyncState
        }
        "pull" {
            $shas = Show-SyncState
            if (Test-TrackedDirty) {
                throw "Refusing pull: tracked modified or staged changes exist. Commit or stash first."
            }
            if ($shas.Origin -ne $shas.Github) {
                throw "Refusing automatic pull: origin/main and github/main are not at the same commit. Reconcile explicitly."
            }
            git pull --ff-only origin main; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            Write-Host "[OK] Local main fast-forwarded to $($shas.Origin) (synced with both origin and github)." -ForegroundColor Green
        }
        "push" {
            $null = Show-SyncState
            if (Test-TrackedDirty) {
                throw "Refusing push: tracked uncommitted or staged changes remain. Selectively stage ('git add -- <files>') and commit first. Never use 'git add -A'."
            }
            git push origin main; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            git push github main; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            Write-Host "[OK] Pushed main to both origin (GitLab) and github (GitHub)." -ForegroundColor Green
        }
    }
}
finally {
    Pop-Location
}
