#Requires -Version 5.1
param(
    [string]$CertThumbprint = '',
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [string]$SignToolPath = ''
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

Write-Host '==> Building and testing HyperII v3.0.0 Smart Windows Installer...' -ForegroundColor Cyan
dotnet restore (Join-Path $root 'HyperII.Installer.sln')
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

dotnet build (Join-Path $root 'HyperII.Installer.sln') -c Release --no-restore
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

dotnet test (Join-Path $root 'HyperII.Installer.Tests\HyperII.Installer.Tests.csproj') -c Release --no-build --filter 'Category!=LiveE2E&Category!=PostPublish'
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '==> Publishing standalone single-file Administrator .exe...' -ForegroundColor Cyan
dotnet publish (Join-Path $root 'HyperII.Installer.App\HyperII.Installer.App.csproj') `
    -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:DebugSymbols=false `
    -o $dist
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Remove-Item (Join-Path $dist '*.pdb') -ErrorAction SilentlyContinue

$exe = Join-Path $dist 'HyperII-Setup-v3.0.0-win-x64.exe'

if (-not [string]::IsNullOrWhiteSpace($CertThumbprint)) {
    Write-Host "==> Signing $exe with RFC 3161 timestamp ($TimestampUrl)..." -ForegroundColor Cyan
    $signTool = Find-SignTool $SignToolPath
    if (-not $signTool) {
        throw 'signtool.exe not found. Install Windows 10/11 SDK or pass -SignToolPath.'
    }

    & $signTool sign /fd SHA256 /tr $TimestampUrl /td SHA256 /sha1 $CertThumbprint /d 'HyperII v3.0.0 Smart Windows Installer' /du 'https://hyperii.pages.dev/' $exe
    if ($LASTEXITCODE -ne 0) { throw "signtool.exe failed with exit code $LASTEXITCODE" }

    $sig = Get-AuthenticodeSignature -FilePath $exe
    Write-Host ("  Authenticode Status : {0}" -f $sig.Status) -ForegroundColor Green
    Write-Host ("  Signer Subject      : {0}" -f $sig.SignerCertificate.Subject) -ForegroundColor Green
    if ($sig.Status -ne 'Valid') {
        throw "Authenticode signature verification failed: $($sig.Status)"
    }
}

$hash = Get-Sha256Hex $exe
$shaFile = "$exe.sha256"
Set-Content -Path $shaFile -Value ("$hash  HyperII-Setup-v3.0.0-win-x64.exe") -Encoding Ascii

dotnet test (Join-Path $root 'HyperII.Installer.Tests\HyperII.Installer.Tests.csproj') -c Release --no-build --filter 'Category=PostPublish'
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$fi = Get-Item $exe
$vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($exe)
Write-Host ("`n[OK] Published : {0} ({1:N2} MB)" -f $fi.FullName, ($fi.Length / 1MB)) -ForegroundColor Green
Write-Host ("     Company   : {0} | Product: {1} | Version: {2}" -f $vi.CompanyName, $vi.ProductName, $vi.FileVersion)
Write-Host ("     Desc      : {0}" -f $vi.FileDescription)
Write-Host ("     Copyright : {0}" -f $vi.LegalCopyright)
Write-Host ("     SHA-256   : {0}" -f $hash)
