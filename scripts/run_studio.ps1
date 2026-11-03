param(
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8080,
    [switch]$NoBrowser
)
$RootScript = Join-Path (Resolve-Path (Join-Path $PSScriptRoot "..")).Path "run_studio.ps1"
& $RootScript -BindHost $BindHost -Port $Port -NoBrowser:$NoBrowser
