#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$dist = Join-Path $root 'dist'

Write-Host '==> Building and testing HyperII v3.0.0 Smart Windows Installer...' -ForegroundColor Cyan
dotnet restore (Join-Path $root 'HyperII.Installer.sln')
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

dotnet build (Join-Path $root 'HyperII.Installer.sln') -c Release --no-restore
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

dotnet test (Join-Path $root 'HyperII.Installer.Tests\HyperII.Installer.Tests.csproj') -c Release --no-build --filter 'Category!=LiveE2E'
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '==> Publishing standalone single-file Administrator .exe...' -ForegroundColor Cyan
dotnet publish (Join-Path $root 'HyperII.Installer.App\HyperII.Installer.App.csproj') `
    -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:DebugSymbols=false `
    -o $dist
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Remove-Item (Join-Path $dist '*.pdb') -ErrorAction SilentlyContinue

$exe = Join-Path $dist 'HyperII-Setup-v3.0.0-win-x64.exe'
$fi = Get-Item $exe
Write-Host ("`n[OK] Published: {0} ({1:N2} MB)" -f $fi.FullName, ($fi.Length / 1MB)) -ForegroundColor Green
