<#
.SYNOPSIS
    Starts the standalone Grafana / OpenTelemetry LGTM enterprise observability stack.

.DESCRIPTION
    Boots `monitoring-lgtm` (Grafana :3005, Prometheus :9090, OTLP gRPC :4317, OTLP HTTP :4318)
    and `monitoring-otel-docker-collector` (`docker_stats` 2s scraper over Docker Engine API).
    Stays completely independent of both webapps so Legacy run history remains persisted in
    the `lgtm_data` volume while you stop Legacy and start HyperII.

    Verifies live readiness on Grafana, Prometheus, and active container metric ingestion
    before displaying the operational dashboard table.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = $PSScriptRoot
$composeFile = Join-Path $root 'docker-compose.yml'

function Write-Step([string]$Message) {
    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
}

# PowerShell 5.1 safe Docker Compose wrapper (stderr progress does not trigger NativeCommandError)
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

function Wait-HttpReady([string]$Label, [string]$Url, [int]$TimeoutSeconds = 120) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            & curl.exe -sSf --max-time 3 $Url > $null 2>&1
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
Write-Host "  StandardDispatch — Enterprise Observability Stack (Grafana OTel LGTM)" -ForegroundColor Magenta
Write-Host "========================================================================" -ForegroundColor Magenta

# 1. Verify Docker Engine availability
Write-Step "1/4 Checking Docker Engine availability"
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

# 2. Start LGTM + OTel Docker Stats Collector
Write-Step "2/4 Starting standalone LGTM & OTel Docker Collector containers"
Invoke-Compose @('up', '-d')

# 3. Poll Grafana & Prometheus health endpoints
Write-Step "3/4 Waiting for Grafana (:3005) and Prometheus (:9090) readiness"
Wait-HttpReady -Label "Grafana UI & API" -Url "http://127.0.0.1:3005/api/health" -TimeoutSeconds 120
Wait-HttpReady -Label "Prometheus TSDB"  -Url "http://127.0.0.1:9090/-/ready"  -TimeoutSeconds 120

# 4. Verify otel-docker-collector is actively ingesting container metrics into Prometheus
Write-Step "4/4 Verifying live container metric ingestion via Prometheus API"
$ingestedCount = 0
$deadline = (Get-Date).AddSeconds(45)
while ((Get-Date) -lt $deadline) {
    try {
        $resp = Invoke-RestMethod -Uri 'http://127.0.0.1:9090/api/v1/query?query=count({__name__=~"container_memory.*"})' -TimeoutSec 4
        if ($resp.status -eq 'success' -and $resp.data.result.Count -gt 0) {
            $ingestedCount = [int]$resp.data.result[0].value[1]
            if ($ingestedCount -gt 0) {
                break
            }
        }
    } catch {
        # Collector still warming up first 2s scrape
    }
    Start-Sleep -Seconds 2
}

if ($ingestedCount -gt 0) {
    Write-Host "  [OK] OTel Docker Collector actively streaming metrics ($ingestedCount live container_memory* series)." -ForegroundColor Green
} else {
    Write-Warning "No webapp containers are currently running or metrics are still warming up. Start Legacy or HyperII webapp to populate live charts."
}

Write-Host ""
Write-Host "========================================================================" -ForegroundColor Green
Write-Host "  Standalone Monitoring Stack is LIVE (Data persisted in lgtm_data)" -ForegroundColor Green
Write-Host "========================================================================" -ForegroundColor Green
@(
    [PSCustomObject]@{ Service = 'Grafana Dashboard'; URL = 'http://localhost:3005';  AuthOrNotes = 'admin / admin (Dark Mode + PNG Image Renderer)' }
    [PSCustomObject]@{ Service = 'Image Renderer';    URL = 'http://renderer:8081';   AuthOrNotes = 'Headless Chrome PNG export (Panel -> Share -> Direct link rendered image)' }
    [PSCustomObject]@{ Service = 'Prometheus API';    URL = 'http://localhost:9090';  AuthOrNotes = '30d TSDB retention' }
    [PSCustomObject]@{ Service = 'OTLP HTTP Ingest';  URL = 'http://localhost:4318';  AuthOrNotes = 'k6 OTLP & OTel Collector' }
    [PSCustomObject]@{ Service = 'OTLP gRPC Ingest';  URL = 'localhost:4317';         AuthOrNotes = 'High-throughput OTLP gRPC' }
) | Format-Table -AutoSize

Write-Host "k6 OTLP Load Streaming Example:" -ForegroundColor Yellow
Write-Host '  k6 run -o experimental-prometheus-rw --env K6_PROMETHEUS_RW_SERVER_URL=http://localhost:9090/api/v1/write script.js'
Write-Host '  # Or via OTLP HTTP: K6_OTEL_METRIC_EXPORTER=http K6_OTEL_HTTP_EXPORTER_ENDPOINT=http://localhost:4318/v1/metrics k6 run -o experimental-opentelemetry script.js'
Write-Host ""
Write-Host "To stop cleanly (preserving history): .\stop-monitoring.ps1" -ForegroundColor DarkGray
Write-Host "To wipe history before final run    : .\stop-monitoring.ps1 -PurgeData" -ForegroundColor DarkGray
