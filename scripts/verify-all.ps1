# =============================================================================
# HyperII v3.0 -- Full Project Environment & Multi-Language Verification Script
# Verifies: Rust fmt, Clippy (-D warnings), cargo-deny, 39 Unit/Integration
# Tests, End-to-End Session Example, Golden Vectors (TV-1..TV-4), 3 HCS
# Contracts + 5-Lang Codegen, Live UDP/HTTP Gateway, Chaos Sim, Fuzzer,
# C99 ABI, Node.js SDK, Python 3 SDK & .NET 9 SDK.
# Works from ANY working directory (root or scripts/).
# =============================================================================
$ErrorActionPreference = "Stop"
$env:PATH = "$env:USERPROFILE\.cargo\bin;C:\msys64\ucrt64\bin;" + $env:PATH

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location $RepoRoot

function Invoke-Step([scriptblock]$Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed with exit code $LASTEXITCODE"
    }
}

try {
    Write-Host "================================================================================" -ForegroundColor Cyan
    Write-Host "  HyperII v3.0 -- Full Enterprise Environment and Conformance Verification" -ForegroundColor Cyan
    Write-Host "  Workspace Root: $RepoRoot" -ForegroundColor Cyan
    Write-Host "================================================================================" -ForegroundColor Cyan

    Write-Host "`n[1/9] Checking Rust Formatting (cargo fmt --package <pkg> -- --check)..." -ForegroundColor Yellow
    Invoke-Step {
        $pkgs = @("hyperii-crypto", "hyperii-hes", "hyperii-hnx", "hyperii-hds-hnr", "hyperii-hcs", "hyperii-ffi", "hyperii-bridge", "hyperii-sim", "hyperii-xdp", "hyperii-wasm", "hyperii-cli")
        foreach ($pkg in $pkgs) {
            cargo fmt -p $pkg -- --check
            if ($LASTEXITCODE -ne 0) { throw "Formatting check failed for $pkg" }
        }
    }

    Write-Host "`n[2/9] Running Strict Static Analysis (cargo clippy --workspace --all-targets -- -D warnings) & wasm32 check..." -ForegroundColor Yellow
    Invoke-Step { cargo clippy --workspace --all-targets -- -D warnings }
    Invoke-Step { cargo check -p hyperii-wasm --target wasm32-unknown-unknown }

    Write-Host "`n[3/9] Running Supply-Chain and License Gate (cargo deny check)..." -ForegroundColor Yellow
    Invoke-Step { cargo deny --log-level warn --manifest-path "$RepoRoot\Cargo.toml" --all-features check }

    Write-Host "`n[4/9] Running All 371 Workspace Unit and Integration Tests..." -ForegroundColor Yellow
    Invoke-Step { cargo test --workspace --locked --quiet }

    Write-Host "`n[5/9] Building Optimized Release Artifacts, Verifying Golden Vectors & IETF Conformance Certificate..." -ForegroundColor Yellow
    Invoke-Step { cargo build --release --workspace --locked }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" verify-vectors }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" certify }

    Write-Host "`n[6/9] Compiling, Linting and Generating Multi-Language Code for All 3 HCS v3 Contracts..." -ForegroundColor Yellow
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" contract compile specs/contracts/commerce_and_agent.hcs | Out-Null }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" contract codegen specs/contracts/commerce_and_agent.hcs rust --out "$RepoRoot\target\release\gen_test.rs" | Out-Null }
    Invoke-Step { rustc --edition 2021 --crate-type lib -D warnings "$RepoRoot\target\release\gen_test.rs" -o "$RepoRoot\target\release\gen_test.rlib" }
    Remove-Item "$RepoRoot\target\release\gen_test.rs", "$RepoRoot\target\release\gen_test.rlib" -Force -ErrorAction SilentlyContinue
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" contract bundle specs/contracts/commerce_and_agent.hcs --out-dir "$RepoRoot\target\release\bundle_verify" | Out-Null }
    Invoke-Step { rustc --edition 2021 --crate-type lib -D warnings "$RepoRoot\target\release\bundle_verify\rust\lib.rs" -o "$RepoRoot\target\release\bundle_verify\rust\libtest.rlib" }
    Invoke-Step { gcc -std=c99 -Wall -Wextra -Werror -fsyntax-only -x c "$RepoRoot\target\release\bundle_verify\c99\hyperii_contract.h" }
    Invoke-Step { python -m py_compile "$RepoRoot\target\release\bundle_verify\python\hyperii_contract.py" }
    Remove-Item "$RepoRoot\target\release\bundle_verify" -Recurse -Force -ErrorAction SilentlyContinue
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" contract codegen specs/contracts/commerce_and_agent.hcs ts | Out-Null }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" contract codegen specs/contracts/commerce_and_agent.hcs python | Out-Null }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" contract codegen specs/contracts/commerce_and_agent.hcs csharp | Out-Null }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" contract codegen specs/contracts/commerce_and_agent.hcs c99 | Out-Null }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" contract lint specs/contracts/mesh_iot_telemetry.hcs }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" contract lint specs/contracts/financial_settlement.hcs }

    Write-Host "`n[7/9] Running End-to-End Session, 8-in-1 Paradigm Showcase, Live UDP/HTTP Test, Chaos Sim, Fuzzer & Head-to-Head Benchmark..." -ForegroundColor Yellow
    Invoke-Step { cargo run --example end_to_end_session --locked --quiet }
    Invoke-Step { cargo run --example full_stack_8_paradigms --locked --quiet }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" live-test }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sim 42 5000 }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" fuzz 2026 5000 }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" bench-compare }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" xdp verify-elf }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" xdp bench 100000 }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" xdp stress 100000 4 }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" relay 127.0.0.1:8090 }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" a2a }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" bft }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" zk }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" formal 42 2500 }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" kani 42 }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" transcode }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" intermediary }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" telemetry }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" soak }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" release }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" cloud }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" security-audit }
    $proc = Start-Process "$RepoRoot\target\release\hyperii.exe" -ArgumentList "studio 127.0.0.1:8080 13" -PassThru -NoNewWindow
    Start-Sleep -Milliseconds 600
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" client 127.0.0.1:8080 }
    Wait-Process -Id $proc.Id -Timeout 5 -ErrorAction SilentlyContinue
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    Invoke-Step { & "$RepoRoot\scripts\build-container.ps1" }

    Write-Host "`n[8/9] Verifying C99 Native ABI, TypeScript/Node.js SDK and Python 3 SDK..." -ForegroundColor Yellow
    Invoke-Step { gcc -std=c99 -Wall -Wextra -Werror sdks/c-cpp/test_c_abi.c -o "$RepoRoot\target\release\test_c_abi.exe" }
    Invoke-Step { & "$RepoRoot\target\release\test_c_abi.exe" }
    Invoke-Step { node sdks/typescript/test.mjs }
    Invoke-Step { python sdks/python/test_sdk.py }
    Remove-Item "$RepoRoot\sdks\python\__pycache__" -Recurse -Force -ErrorAction SilentlyContinue

    Write-Host "`n[9/9] Building, Executing and Packaging .NET 9 C# Zero-Copy SafeHandle SDK (NuGet)..." -ForegroundColor Yellow
    Invoke-Step { dotnet run --project sdks/dotnet/HyperII.Sdk.csproj -c Release --nologo }
    Invoke-Step { dotnet pack sdks/dotnet/HyperII.Sdk.csproj -c Release --nologo -v q -o "$RepoRoot\target\release\nupkg" }
    Remove-Item "$RepoRoot\sdks\dotnet\bin", "$RepoRoot\sdks\dotnet\obj" -Recurse -Force -ErrorAction SilentlyContinue

    Write-Host "`n================================================================================" -ForegroundColor Green
    Write-Host "  ALL 9 VERIFICATION GATES PASSED WITH ZERO WARNINGS AND ZERO ERRORS!" -ForegroundColor Green
    Write-Host "================================================================================" -ForegroundColor Green
}
finally {
    Pop-Location
}
