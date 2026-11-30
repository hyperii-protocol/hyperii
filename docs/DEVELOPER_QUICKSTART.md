# HyperII v3.0 (`v3.0.0-FINAL`) — 5-Minute Developer Quickstart Guide

> **Universal Target Support:** Web Apps, Mobile Apps (iOS Swift / Android Kotlin), Desktop Apps, CLI Tools, Microservices, IoT/BLE 5.4 Sensors (`<= 48 KiB RAM`), and Autonomous AI Agents (`MCP` / `A2A`).

---

## 1. Verify Your Local Environment in One Command

From any directory (repository root or `scripts/`), run the 9-gate enterprise verification pipeline:

```powershell
# Windows PowerShell
powershell -ExecutionPolicy Bypass -File .\scripts\verify-all.ps1
```

```bash
# Linux / macOS
./scripts/verify-all.sh
```

---

## 2. Launch & Stop the Interactive FUI Command Matrix Studio (`/v3/studio`)

Explore all 8 unified API paradigms, the 3D wireframe mesh globe, real-time HNX 16-byte hex frames, and the `ADR-014` `Tainted<T>` prompt-injection firewall interactively in your browser:

```powershell
# Start Studio daemon on http://127.0.0.1:8080/v3/studio and open browser
.\run_studio.ps1

# Start in headless mode (without opening a browser tab)
.\run_studio.ps1 -NoBrowser

# Stop Studio daemon cleanly, release port 8080, and clean up runtime PID/log files
.\stop_studio.ps1
```

```bash
# Linux / macOS
./run_studio.sh
./stop_studio.sh
```

---

## 3. Step 1: Write One `.hcs` Contract (Replaces 5 Separate Schema Files)

Instead of maintaining OpenAPI YAML + `.proto` + `.graphql` + AsyncAPI + MCP JSON Schema, define a single `.hcs` contract (see [`specs/contracts/commerce_and_agent.hcs`](../specs/contracts/commerce_and_agent.hcs)):

```text
contract com.acme.commerce @version("3.0.0")

type OrderSummary struct {
    1: order_id       u64;
    2: customer_hgei  bytes;
    3: total_cents    u64;
    4: status_code    u32;
    5: sku_title      string;
    6: agent_note     tainted<string>;
    reserved 7, 8;
}

entity OrderService {
    @capability("commerce.order.read")
    get GetOrder(order_id: u64) -> OrderSummary;

    @capability("commerce.order.write")
    act PlaceOrder(sku: string, qty: u32) -> OrderSummary;

    @capability("commerce.order.refund")
    @ai_tool(approval = HUMAN_ENCLAVE_SIGNATURE)
    act RefundCustomer(order_id: u64, reason: tainted<string>) -> OrderSummary;
}
```

---

## 4. Step 2: Lint, Compile & Generate Zero-Copy Multi-Language Bindings

```powershell
# 1. Lint contract for tag ordering, reserved tag safety & capability annotations
cargo run --release --bin hyperii -- contract lint specs/contracts/commerce_and_agent.hcs

# 2. Generate zero-copy bindings or a complete 5-language bundle (Rust, TypeScript, Python, C#, C99)
cargo run --release --bin hyperii -- contract bundle specs/contracts/commerce_and_agent.hcs --out-dir target/release/bundle_commerce
cargo run --release --bin hyperii -- contract codegen specs/contracts/commerce_and_agent.hcs rust
cargo run --release --bin hyperii -- contract codegen specs/contracts/commerce_and_agent.hcs ts
cargo run --release --bin hyperii -- contract codegen specs/contracts/commerce_and_agent.hcs python
cargo run --release --bin hyperii -- contract codegen specs/contracts/commerce_and_agent.hcs csharp
cargo run --release --bin hyperii -- contract codegen specs/contracts/commerce_and_agent.hcs c99
```

---

## 5. Step 3: Use in Any Programming Language

### 5.1 Rust (`crates/hyperii-hnx` & `crates/hyperii-hes`)
```powershell
cargo run --example full_stack_8_paradigms
```

### 5.2 TypeScript / Node.js / Web (`sdks/typescript`)
```powershell
node sdks/typescript/test.mjs
```

### 5.3 Python 3.11+ / AI Agents (`sdks/python`)
```powershell
python sdks/python/test_sdk.py
```

### 5.4 C99 / C++20 Native ABI (`sdks/c-cpp`)
```powershell
gcc -std=c99 -Wall -Wextra -Werror sdks/c-cpp/test_c_abi.c -o target/release/test_c_abi.exe
.\target\release\test_c_abi.exe
```

### 5.5 .NET 9 / C# (`sdks/dotnet`)
```powershell
dotnet run --project sdks/dotnet/HyperII.Sdk.csproj --configuration Release
```

---

## 6. Step 4: Run Live Head-to-Head Benchmarks, Conformance Certification & Fuzzing

```powershell
# Generate and verify the signed 57-gate IETF Conformance Certificate (CONF-001..CONF-057)
cargo run --release --bin hyperii -- certify

# Verify real WebAssembly browser compilation (wasm32-unknown-unknown + wasm-bindgen)
cargo check -p hyperii-wasm --target wasm32-unknown-unknown

# Compare HyperII v3 against gRPC/Protobuf, REST/JSON, and GraphQL on your CPU
cargo run --release --bin hyperii -- bench-compare

# Run 5,000-step deterministic chaos network simulation
cargo run --release --bin hyperii -- sim 42 5000

# Run 20,000-input in-process fuzzing campaign across all wire boundaries
cargo run --release --bin hyperii -- fuzz 2026 5000
```

---

## 7. Step 5: Run Automated 13-Endpoint Diagnostic Client Sweep

```powershell
# Verify all 13 live protocol boundaries against any running Studio or Gateway
cargo run --release --bin hyperii -- client 127.0.0.1:8080
```
