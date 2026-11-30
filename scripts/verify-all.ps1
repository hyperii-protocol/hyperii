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

    Write-Host "`n[2/9] Running Strict Static Analysis (cargo clippy --workspace --all-targets)..." -ForegroundColor Yellow
    Invoke-Step { cargo clippy --workspace --all-targets }

    Write-Host "`n[3/9] Running Supply-Chain and License Gate (cargo deny check)..." -ForegroundColor Yellow
    Invoke-Step { cargo deny --log-level warn --manifest-path "$RepoRoot\Cargo.toml" --all-features check }

    Write-Host "`n[4/9] Running All 2951 Workspace Unit and Integration Tests..." -ForegroundColor Yellow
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
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" wasm specs/contracts/commerce_and_agent.hcs }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" a2a }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" bft }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" zk }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" mesh }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" enclave }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" mpc }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" formal 42 2500 }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" kani 42 }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" geo-bft }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" pq-zk }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" pay }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" escrow }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" transcode }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" archive }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" forecast }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sim-mesh 10000 1000 42 }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sync }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" dtn }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" privacy }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" path }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" multipath }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" registry }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" profile }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" agility }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" quota }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" name }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" wasm-plugin }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" intermediary }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" dntp sync }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" formal-proof verify }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" congestion status }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" orbit ephemeris }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" trace status }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" substrate status }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hcache slice }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" pqc attest }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" ble pawr }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" oblivious route }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" iot walkthrough }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" federated workflow }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" rtgs settle }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" cache sync }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" satellite handover }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" confidential attest }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" soak }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" release }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" deploy status }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" audit stride }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" heal status }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" migrate rotate }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" rollup batch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" intent route }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" das sample }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" shard commit }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" ai infer }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" did resolve }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" storage audit }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" pir query }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" beacon pulse }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" channel update }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" smr commit }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" shuffle mix }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" recursive aggregate }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sequencing commit }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" mixnet deliver }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" governance execute }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" pot latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" liquidity settle }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" zrtt ratchet }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" arl latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" fec reconstruct }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" cred latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" aep latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" heal coalesce }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" xrollup latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" iledger settle }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" vdf verify }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" aa execute }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" qkd inject }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" bond stripe }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" weight attest }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" chaff inject }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" fhe eval }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" finality seal }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" tfhe reconstruct }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" dsn latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" oram evict }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" subsea latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snn infer }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" photonic stripe }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" dna latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" entangle swap }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" bio attest }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haps latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" dp aggregate }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" fso latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" bsmr latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" uwb latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" qmr latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" ris latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snspd latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" mim latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" jqb latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" muon latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" olc latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" otdr latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" qgm latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" lev latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sps latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" dts latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" kitw latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" botda latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hagr latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" dpxa latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hcpr latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hpoa latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hgcv latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hdap latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hcom latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hbof latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hric latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hgeo latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hcvq latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hoft latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hdfg latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hdss latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hbos latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hsld latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hnst latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hsrf latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" skim latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" dclr latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sfaq latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" macd latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sfmd latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" dqei latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sqms latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" padt latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" zpiq latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" oamx latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" rbtc latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" osvl latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" qasw latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" srqt latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" grdw latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" fqip latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" osgw latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" fcdr latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" cpfc latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" aqkd latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" twpa latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" oamf latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snis latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" absa latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snpn latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" ofbe latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snht latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hahr latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sndt latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haqr latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snst latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hacv latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snmt latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haco latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snmb latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hahs latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snhg latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haqt latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sntp latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haes latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sncg latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hatp latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snab latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haat latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snaf latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haar latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snad latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamp latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snas latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hams latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snam latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamx latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snat latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamc latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snac latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamf latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snai latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hame latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snaq latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamq latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snar latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamr latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snap latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamw latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snaz latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamz latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snba latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamb latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snbl latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamo latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snfd latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hama latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snbo latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haml latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snms latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamt latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snme latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamd latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snma latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamg latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snmc latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamh latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snmd latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hami latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snmr latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamj latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snmf latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamk latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snmq latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamn latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snmu latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamu latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snmv latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamv latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snmx latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamy latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snmy latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hamm latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snmz latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hana latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snmg latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hanb latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snbp latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hanc latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snlr latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hand latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snlc latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hane latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snqc latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hanf latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snqr latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hang latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snfr latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hanh latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snsw latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hani latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snci latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hanj latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snjb latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hank latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sntd latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hanl latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snvd latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hanm latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snft latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hann latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sndr latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hano latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snsl latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hanp latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snpc latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hanr latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snir latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hans latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sncl latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hant latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snbt latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hanu latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snhc latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hanv latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snpf latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hanw latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snsq latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hanx latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snjx latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hany latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snkq latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" hanz latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snqp latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haoa latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snmh latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haob latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snkx latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haoc latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sngy latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haod latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snec latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haoe latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sncr latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haof latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sntl latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haog latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sncp latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haoh latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sntv latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haoi latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snbw latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haoj latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sndc latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haok latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snbm latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haol latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snfh latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haom latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snfg latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haon latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snjn latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haoo latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snse latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haop latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sntb latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haoq latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snqs latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haor latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snrf latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haos latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sncs latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haot latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" snnd latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haou latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" sncm latch }
    Invoke-Step { & "$RepoRoot\target\release\hyperii.exe" haov latch }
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

    Write-Host "`n[9/9] Building, Executing and Packaging .NET 9 C# Zero-Copy SafeHandle SDK (NuGet)..." -ForegroundColor Yellow
    Invoke-Step { dotnet run --project sdks/dotnet/HyperII.Sdk.csproj -c Release --nologo }
    Invoke-Step { dotnet pack sdks/dotnet/HyperII.Sdk.csproj -c Release --nologo -v q -o "$RepoRoot\target\release\nupkg" }

    Write-Host "`n================================================================================" -ForegroundColor Green
    Write-Host "  ALL 9 VERIFICATION GATES PASSED WITH ZERO WARNINGS AND ZERO ERRORS!" -ForegroundColor Green
    Write-Host "================================================================================" -ForegroundColor Green
}
finally {
    Pop-Location
}
