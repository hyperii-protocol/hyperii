#!/usr/bin/env bash
# =============================================================================
# HyperII v3.0 — Cross-Platform POSIX (Linux / macOS) Verification Script
# Works from ANY working directory (root or scripts/).
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "[1/8] Checking Rust Formatting..."
cargo fmt --all -- --check

echo "[2/8] Running Strict Clippy Static Analysis..."
cargo clippy --workspace --all-targets

echo "[3/8] Running All Workspace Unit & Integration Tests..."
cargo test --workspace --locked

echo "[4/8] Building Release Artifacts, Verifying Golden Vectors (TV-1..TV-4) & IETF Conformance Certificate..."
cargo build --release --workspace --locked
./target/release/hyperii verify-vectors
./target/release/hyperii certify

echo "[5/8] Linting, Compiling & Generating Multi-Language Code for All 3 Normative HCS v3 Contracts..."
./target/release/hyperii contract compile specs/contracts/commerce_and_agent.hcs > /dev/null
./target/release/hyperii contract codegen specs/contracts/commerce_and_agent.hcs rust --out target/release/gen_test.rs > /dev/null
rustc --edition 2021 --crate-type lib -D warnings target/release/gen_test.rs -o target/release/gen_test.rlib
rm -f target/release/gen_test.rs target/release/gen_test.rlib
./target/release/hyperii contract codegen specs/contracts/commerce_and_agent.hcs ts > /dev/null
./target/release/hyperii contract codegen specs/contracts/commerce_and_agent.hcs python > /dev/null
./target/release/hyperii contract codegen specs/contracts/commerce_and_agent.hcs csharp > /dev/null
./target/release/hyperii contract codegen specs/contracts/commerce_and_agent.hcs c99 > /dev/null
./target/release/hyperii contract lint specs/contracts/mesh_iot_telemetry.hcs
./target/release/hyperii contract lint specs/contracts/financial_settlement.hcs

echo "[6/8] Running End-to-End Session, 8-in-1 Paradigm Showcase, Live UDP/HTTP Test, Chaos Simulator, Fuzzer & Benchmark Comparison..."
cargo run --example end_to_end_session --locked
cargo run --example full_stack_8_paradigms --locked
./target/release/hyperii live-test
./target/release/hyperii sim 42 5000
./target/release/hyperii fuzz 2026 5000
./target/release/hyperii bench-compare

echo "[7/8] Running C99 Native ABI Test..."
cc -std=c99 -Wall -Wextra -Werror sdks/c-cpp/test_c_abi.c -ldl -o target/release/test_c_abi
./target/release/test_c_abi

echo "[8/8] Running Node.js & Python 3 Zero-Copy SDK Suites..."
node sdks/typescript/test.mjs
python3 sdks/python/test_sdk.py

echo "ALL VERIFICATION GATES PASSED!"
