<#
.SYNOPSIS
    Starts the complete StandardDispatch HyperII v3.0 Webapp stack via Docker Compose.

.DESCRIPTION
    Performs preflight Docker/TLS checks, generates LAN-ready SAN certificates if missing
    (localhost, hyperii-backend, api, 127.0.0.1, 192.168.19.1), builds and starts:
      1. PostgreSQL 18 (127.0.0.1:5434) with exact 2,012-row editorial + JSONB seed dataset
      2. Modular Rust HyperII v3.0 Server (:4000, 1.0 vCPU / 512 MiB cap, X-Wing + AEAD + HCap + IFC/HITL)
      3. Frontend SPA + compiled hyperii-wasm over Nginx (:5176, zero legacy REST/WS)
    Verifies active health probes across all endpoints and records runtime metadata in .runtime/processes.json.

.PARAMETER Rebuild
    Force a fresh Docker image rebuild for hyperii-backend and frontend before starting.

.PARAMETER ForceCerts
    Regenerate self-signed TLS certificates even if certs/server.crt and certs/server.key already exist.
#>
[CmdletBinding()]
param(
    [switch]$Rebuild,
    [switch]$ForceCerts
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = $PSScriptRoot
$composeFile = Join-Path $root 'docker-compose.yml'
$runtimeDir = Join-Path $root '.runtime'
$runtimeStatePath = Join-Path $runtimeDir 'processes.json'

function Write-Step([string]$Message) {
    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
}

# Wrapper to invoke Docker Compose cleanly under PowerShell 5.1 without stderr progress failing the script
function Invoke-Compose([string[]]$ComposeArgs) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & docker compose -f $composeFile @ComposeArgs
        if ($LASTEXITCODE -ne 0) {
            throw "docker compose $($ComposeArgs -join ' ') failed with exit code $LASTEXITCODE."
        }
    } finally {
        $ErrorActionPreference = $prevEap
    }
}

# Active HTTP/HTTPS health probe using curl.exe (-k allows local self-signed dev SAN certs)
function Wait-EndpointReady([string]$Label, [string]$Url, [int]$TimeoutSeconds = 90) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            & curl.exe -ksSf --max-time 3 $Url > $null 2>&1
            if ($LASTEXITCODE -eq 0) {
                Write-Host "  [READY] $Label ($Url)" -ForegroundColor Green
                return
            }
        } finally {
            $ErrorActionPreference = $prevEap
        }
        Start-Sleep -Seconds 2
    }
    throw "Timed out waiting for $Label at $Url after $TimeoutSeconds seconds."
}

Write-Host "========================================================================" -ForegroundColor Magenta
Write-Host "  StandardDispatch HyperII v3.0 — Full-Stack Startup" -ForegroundColor Magenta
Write-Host "========================================================================" -ForegroundColor Magenta

# 1. Verify Docker Engine availability
Write-Step "1/5 Checking Docker Engine availability"
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    & docker info > $null 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Docker Engine is not reachable. Start Docker Desktop and re-run this script."
    }
} finally {
    $ErrorActionPreference = $prevEap
}
Write-Host "  [OK] Docker Engine is running." -ForegroundColor Green

# 2. Ensure LAN-ready TLS SAN certificates exist (includes IP:192.168.19.1 for VMnet1 testing)
Write-Step "2/5 Verifying TLS certificates (localhost + hyperii-backend + 192.168.19.1)"
$certScript = Join-Path $root 'scripts\generate-dev-certs.ps1'
if ($ForceCerts) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File $certScript -Force
} else {
    & powershell -NoProfile -ExecutionPolicy Bypass -File $certScript
}
if ($LASTEXITCODE -ne 0) {
    throw "TLS certificate verification/generation failed."
}

# 3. Start the full 3-container HyperII stack (auto-builds missing images; use -Rebuild to force rebuild)
Write-Step "3/5 Starting Docker Compose stack (postgres, hyperii-backend, frontend)"
if ($Rebuild) {
    Invoke-Compose @('build', '--no-cache')
    Invoke-Compose @('up', '-d')
} else {
    Invoke-Compose @('up', '-d')
}

# 4. Run active readiness checks on every exposed service
Write-Step "4/5 Verifying live service readiness probes"
Wait-EndpointReady -Label "HyperII v3.0 Backend Health" -Url "https://127.0.0.1:4000/api/hyperii/health" -TimeoutSeconds 90
Wait-EndpointReady -Label "HyperII Frontend (Nginx + WASM)" -Url "http://127.0.0.1:5176/" -TimeoutSeconds 60

# 5. Persist runtime metadata for stop-hyperii-webapp.ps1 and operational diagnostics
Write-Step "5/5 Recording runtime session metadata"
if (-not (Test-Path -LiteralPath $runtimeDir)) {
    New-Item -ItemType Directory -Path $runtimeDir -Force | Out-Null
}
$statePayload = [ordered]@{
    startedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
    composeFile  = $composeFile
    containers   = @('hyperii-postgres', 'hyperii-backend', 'hyperii-frontend')
    ports        = [ordered]@{
        postgres       = 5434
        hyperiiBackend = 4000
        frontend       = 5176
    }
}
$statePayload | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $runtimeStatePath -Encoding UTF8

# Display concise operational dashboard table
Write-Host ""
Write-Host "========================================================================" -ForegroundColor Green
Write-Host "  StandardDispatch HyperII v3.0 Stack is LIVE" -ForegroundColor Green
Write-Host "========================================================================" -ForegroundColor Green
@(
    [PSCustomObject]@{ Service = 'Frontend (Web + WASM)'; LocalURL = 'http://localhost:5176';                    LanURL = 'http://192.168.19.1:5176';               Limit = 'Nginx SPA' }
    [PSCustomObject]@{ Service = 'HyperII Tunnel (WSS)';  LocalURL = 'wss://localhost:4000/hyperii';             LanURL = 'wss://192.168.19.1:4000/hyperii';        Limit = '1.0 vCPU / 512M' }
    [PSCustomObject]@{ Service = 'HyperII Health';        LocalURL = 'https://localhost:4000/api/hyperii/health'; LanURL = 'https://192.168.19.1:4000/api/hyperii/health'; Limit = 'TLS 1.3 / rustls' }
    [PSCustomObject]@{ Service = 'Security Metrics';      LocalURL = 'https://localhost:4000/metrics/security';   LanURL = 'https://192.168.19.1:4000/metrics/security'; Limit = 'OpenMetrics' }
    [PSCustomObject]@{ Service = 'PostgreSQL 18';         LocalURL = '127.0.0.1:5434 (standarddispatch)';        LanURL = 'Loopback only';                          Limit = '2,012 seeded rows' }
) | Format-Table -AutoSize
Write-Host "Seeded Accounts:" -ForegroundColor Yellow
Write-Host "  Admin : admin@standarddispatch.dev  / AdminPass123!"
Write-Host "  Reader: reader@standarddispatch.dev / ReaderPass123!"
Write-Host ""
Write-Host "To stop cleanly: .\stop-hyperii-webapp.ps1  (add -PurgeData to reset DB volume)" -ForegroundColor DarkGray
