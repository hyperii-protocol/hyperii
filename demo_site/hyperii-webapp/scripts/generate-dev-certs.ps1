<#
.SYNOPSIS
    Generates self-signed TLS certificates (certs/server.crt and certs/server.key) with full
    Subject Alternative Names (DNS:localhost, DNS:hyperii-backend, DNS:api, IP:127.0.0.1, IP:192.168.19.1).
#>
[CmdletBinding()]
param(
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$certsDir = Join-Path $root 'certs'
$certPath = Join-Path $certsDir 'server.crt'
$keyPath = Join-Path $certsDir 'server.key'

if (-not (Test-Path -LiteralPath $certsDir)) {
    New-Item -ItemType Directory -Path $certsDir -Force | Out-Null
}

if (-not $Force -and (Test-Path -LiteralPath $certPath) -and (Test-Path -LiteralPath $keyPath)) {
    Write-Host "[OK] TLS certificates already exist at $certsDir" -ForegroundColor Green
    exit 0
}

$opensslCfg = @'
[req]
default_bits       = 2048
prompt             = no
default_md         = sha256
x509_extensions    = v3_req
distinguished_name = dn

[dn]
CN = standarddispatch.local
O  = StandardDispatch

[v3_req]
subjectAltName = @alt_names
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth

[alt_names]
DNS.1 = localhost
DNS.2 = hyperii-backend
DNS.3 = api
IP.1  = 127.0.0.1
IP.2  = 192.168.19.1
'@

$cfgPath = Join-Path $certsDir 'openssl.cnf'
Set-Content -LiteralPath $cfgPath -Value $opensslCfg -Encoding ASCII

$opensslCandidates = @(
    (Get-Command openssl -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue),
    'C:\Program Files\Git\usr\bin\openssl.exe',
    'C:\Program Files\Git\mingw64\bin\openssl.exe'
) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }

$opensslExe = $opensslCandidates | Select-Object -First 1

if ($opensslExe) {
    $proc = Start-Process -FilePath $opensslExe `
        -ArgumentList @('req', '-x509', '-nodes', '-days', '365', '-newkey', 'rsa:2048', '-keyout', $keyPath, '-out', $certPath, '-config', $cfgPath, '-extensions', 'v3_req') `
        -NoNewWindow -Wait -PassThru `
        -RedirectStandardError (Join-Path $certsDir 'openssl.stderr.tmp')
    Remove-Item -LiteralPath (Join-Path $certsDir 'openssl.stderr.tmp') -Force -ErrorAction SilentlyContinue
    if ($proc.ExitCode -ne 0) {
        throw "OpenSSL certificate generation failed (exit $($proc.ExitCode))."
    }
} else {
    throw "OpenSSL was not found in PATH or Git for Windows. Install OpenSSL or Git for Windows."
}

Remove-Item -LiteralPath $cfgPath -Force -ErrorAction SilentlyContinue
Write-Host "[OK] Generated TLS certificate with SANs (localhost, hyperii-backend, api, 127.0.0.1, 192.168.19.1):" -ForegroundColor Green
Write-Host "     Cert: $certPath"
Write-Host "     Key : $keyPath"
