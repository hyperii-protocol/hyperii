#Requires -Version 5.1
param(
    [string]$CertThumbprint = '',
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [string]$SignToolPath = '',
    [switch]$IncludeLiveE2E
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$dist = Join-Path $root 'dist'

function Get-Sha256Hex([string]$FilePath) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [System.IO.File]::OpenRead($FilePath)
    try {
        return ([System.BitConverter]::ToString($sha.ComputeHash($fs))).Replace('-', '').ToLower()
    } finally {
        $fs.Dispose()
        $sha.Dispose()
    }
}

function Find-SignTool([string]$ExplicitPath) {
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath) -and (Test-Path $ExplicitPath)) {
        return $ExplicitPath
    }
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $kits = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Filter 'signtool.exe' -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
        Sort-Object FullName -Descending |
        Select-Object -First 1
    if ($kits) { return $kits.FullName }
    return $null
}

Write-Host '==> 1/5 Auditing installer directory for zero offensive/scanning scripts...' -ForegroundColor Cyan
$disallowed = Get-ChildItem -Path $root -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -notmatch '\\(bin|obj|dist)\\' -and $_.Name -match '^kali_' }
if ($disallowed) {
    throw "Disallowed security-scanning script found under installer/windows-csharp/: $($disallowed.FullName -join ', ')"
}
Write-Host '  [OK] Zero offensive/scanning scripts present.' -ForegroundColor Green

Write-Host '==> 2/5 Restoring, building (Release, Deterministic) & running unit/UI suite...' -ForegroundColor Cyan
dotnet restore (Join-Path $root 'HyperII.Installer.sln')
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

dotnet build (Join-Path $root 'HyperII.Installer.sln') -c Release --no-restore
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

dotnet test (Join-Path $root 'HyperII.Installer.Tests\HyperII.Installer.Tests.csproj') `
    -c Release --no-build --filter 'Category!=LiveE2E&Category!=PostPublish'
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($IncludeLiveE2E) {
    Write-Host '==> Running Live E2E provisioning test suite (-IncludeLiveE2E)...' -ForegroundColor Cyan
    dotnet test (Join-Path $root 'HyperII.Installer.Tests\HyperII.Installer.Tests.csproj') `
        -c Release --no-build --filter 'Category=LiveE2E'
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host '==> 3/5 Publishing standalone single-file Least-Privilege User-Mode (asInvoker) .exe...' -ForegroundColor Cyan
dotnet publish (Join-Path $root 'HyperII.Installer.App\HyperII.Installer.App.csproj') `
    -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:DebugSymbols=false `
    -o $dist
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Remove-Item (Join-Path $dist '*.pdb') -ErrorAction SilentlyContinue

$exe = Join-Path $dist 'HyperII-Setup-v3.1.0-win-x64.exe'

if (-not [string]::IsNullOrWhiteSpace($CertThumbprint)) {
    Write-Host "==> Signing $exe with RFC 3161 timestamp ($TimestampUrl)..." -ForegroundColor Cyan
    $signTool = Find-SignTool $SignToolPath
    if (-not $signTool) {
        throw 'signtool.exe not found. Install Windows 10/11 SDK or pass -SignToolPath.'
    }

    & $signTool sign /fd SHA256 /tr $TimestampUrl /td SHA256 /sha1 $CertThumbprint /d 'HyperII v3.1.0 Smart Windows Installer' /du 'https://hyperii.pages.dev/' $exe
    if ($LASTEXITCODE -ne 0) { throw "signtool.exe failed with exit code $LASTEXITCODE" }

    $sig = Get-AuthenticodeSignature -FilePath $exe
    Write-Host ("  Authenticode Status : {0}" -f $sig.Status) -ForegroundColor Green
    Write-Host ("  Signer Subject      : {0}" -f $sig.SignerCertificate.Subject) -ForegroundColor Green
    if ($sig.Status -ne 'Valid') {
        throw "Authenticode signature verification failed: $($sig.Status)"
    }
}

Write-Host '==> 4/5 Generating SHA-256 & verifying PE VersionInfo + Windows 10/11 Manifest...' -ForegroundColor Cyan
$hash = Get-Sha256Hex $exe
$shaFile = "$exe.sha256"
Set-Content -Path $shaFile -Value ("$hash  HyperII-Setup-v3.1.0-win-x64.exe") -Encoding Ascii

$fi = Get-Item $exe
$vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($exe)

if ($vi.ProductName -ne 'HyperII') { throw "PE ProductName mismatch: '$($vi.ProductName)' (expected 'HyperII')" }
if ($vi.ProductVersion -ne '3.1.0') { throw "PE ProductVersion mismatch: '$($vi.ProductVersion)' (expected '3.1.0')" }
if ($vi.CompanyName -ne 'hyperii-protocol') { throw "PE CompanyName mismatch: '$($vi.CompanyName)' (expected 'hyperii-protocol')" }
if ($vi.FileDescription -ne 'HyperII v3.1.0 Smart Windows Installer') { throw "PE FileDescription mismatch: '$($vi.FileDescription)'" }
if ($vi.FileVersion -ne '3.1.0.0') { throw "PE FileVersion mismatch: '$($vi.FileVersion)' (expected '3.1.0.0')" }

$rawUtf8 = [System.Text.Encoding]::UTF8.GetString([System.IO.File]::ReadAllBytes($exe))
$manifestChecks = @('asInvoker', 'longPathAware', 'SegmentHeap', 'PerMonitorV2', '{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}')
foreach ($tok in $manifestChecks) {
    if (-not $rawUtf8.Contains($tok)) {
        throw "Embedded Windows manifest missing required declaration: $tok"
    }
}
if ($rawUtf8.Contains('requireAdministrator')) {
    throw 'Embedded Windows manifest must declare asInvoker (not requireAdministrator).'
}

Write-Host '==> 5/5 Running Post-Publish Binary PE/Manifest/SHA-256 xUnit Health Gate...' -ForegroundColor Cyan
dotnet test (Join-Path $root 'HyperII.Installer.Tests\HyperII.Installer.Tests.csproj') `
    -c Release --no-build --filter 'Category=PostPublish'
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ("`n[OK] Published : {0} ({1:N2} MB)" -f $fi.FullName, ($fi.Length / 1MB)) -ForegroundColor Green
Write-Host ("     Product   : {0} {1} (FileVersion {2})" -f $vi.ProductName, $vi.ProductVersion, $vi.FileVersion)
Write-Host ("     Company   : {0}" -f $vi.CompanyName)
Write-Host ("     Desc      : {0}" -f $vi.FileDescription)
Write-Host ("     Copyright : {0}" -f $vi.LegalCopyright)
Write-Host ("     Manifest  : asInvoker (Least-Privilege User Mode) | longPathAware | SegmentHeap | PerMonitorV2 | Win10/11 GUID [PASS]")
Write-Host ("     SHA-256   : {0}" -f $hash)
