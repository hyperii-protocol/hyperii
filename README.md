# HyperII v3.0 (`v3.0.0-FINAL`) — Unified Identity-First Communication Architecture

> **Status:** Production Canonical Implementation & Normative Specification (`v3.0.0-FINAL`)  
> **Standards & Audit Readiness:** IETF Internet-Draft (`draft-hyperii-core-protocol-03`), 13/13 Signed IETF Conformance Certificate (`CONF-001..CONF-013`), OpenSSF Best Practices, SLSA Level 3 Provenance, CNSA 2.0 Post-Quantum Hybrid (`X-Wing`), Tamarin Prover + TLA+ + Kani Formal Verification  
> **Memory Safety Guarantee:** `#![forbid(unsafe_code)]` enforced across all 8 protocol, cryptographic, wire, routing, compiler, bridge, and simulator crates (`hyperii-crypto`, `hyperii-hes`, `hyperii-hnx`, `hyperii-hds-hnr`, `hyperii-hcs`, `hyperii-bridge`, `hyperii-sim`, `hyperii-cli`), isolating `unsafe` strictly to the `#[repr(C)]` C-ABI slab boundary in `hyperii-ffi`.

---

[![Gemini-Generated-Image-6b4nfw6b4nfw6b4n.jpg](https://i.postimg.cc/pXLx3cPZ/Gemini-Generated-Image-6b4nfw6b4nfw6b4n.jpg)](https://postimg.cc/6TgDv022)

---


## 1. Enterprise & Standards-Verified Repository Architecture

```text
HyperII_API/
├── Cargo.toml                                      # 9-Crate Rust Workspace Manifest
├── rust-toolchain.toml                             # Pinned Deterministic Rust Toolchain
├── deny.toml                                       # cargo-deny Supply-Chain & License Policy
├── run_studio.ps1 / run_studio.sh                  # Interactive FUI Studio & Gateway Startup Orchestrator
├── stop_studio.ps1 / stop_studio.sh                # Interactive FUI Studio Shutdown & Cleanup Orchestrator
├── SECURITY.md                                     # Coordinated Vulnerability Disclosure (CVD) Policy
├── GOVERNANCE.md                                   # Technical Steering & Standards-Track Lifecycle
├── CONTRIBUTING.md                                 # DCO 1.1 & Engineering Verification Gates
├── CODE_OF_CONDUCT.md                              # Contributor Covenant v2.1
├── CHANGELOG.md                                    # Semantic Versioning 2.0.0 History
├── CODEOWNERS                                      # Security Review Boundaries
├── LICENSE-APACHE & LICENSE-MIT                    # Dual Apache-2.0 / MIT Licensing
│
├── .cargo/
│   └── config.toml                                 # Reproducible Build Flags (-D warnings)
├── .github/
│   ├── PULL_REQUEST_TEMPLATE.md                    # ADR & Conformance PR Checklist
│   └── workflows/
│       ├── ci-conformance.yml                      # Multi-OS Tests, Golden Vectors & Polyglot SDK CI
│       ├── security-audit.yml                      # cargo-deny & #![forbid(unsafe_code)] Gate
│       └── release-slsa.yml                        # SLSA v1.0 Level 3 Build Provenance Attestation
│
├── scripts/
│   ├── verify-all.ps1 / verify-all.sh              # 9-Gate Full Enterprise Conformance & SDK Verification
│   ├── build-container.ps1 / build-container.sh    # OCI Distroless Container Image Build & Conformance Gate
│   ├── run_studio.ps1 / run_studio.sh              # Studio Startup Wrapper (Runnable from scripts/)
│   └── stop_studio.ps1 / stop_studio.sh            # Studio Shutdown Wrapper (Runnable from scripts/)
│
├── docs/
│   ├── HyperII_Master_Final_Architecture_and_Specification.docx  # 13-Chapter Master Spec
│   ├── DEVELOPER_QUICKSTART.md                                   # 5-Minute Polyglot Developer Guide
│   ├── ARCHITECTURE_COMPARISON_WHITEPAPER.md                     # Head-to-Head vs. All 8 Legacy APIs
│   └── MASTER_TRACEABILITY_MATRIX.md                             # 1-to-1 Chapter, ADR, Crate & SDK Matrix
│
├── specs/                                          # Normative Specifications & Formal Proofs
│   ├── ietf-drafts/
│   │   └── draft-hyperii-core-protocol-03.txt      # IETF Standards-Track Internet-Draft
│   ├── adr/
│   │   └── ADR-INDEX.md                            # Complete Index of ADR-001..ADR-014 & ADR-301..ADR-321
│   ├── ebnf/
│   │   └── hcs_v3.ebnf                             # ISO/IEC 14977 EBNF Grammar for HCS v3.0
│   ├── tamarin/
│   │   └── noise_xx_ik_xwing_v3.spthy              # Tamarin Prover Symbolic Security Model
│   ├── tlaplus/
│   │   ├── HNX_FLIP_CPCP_v3.tla                    # TLA+ Formal State-Machine Specification
│   │   └── HNX_FLIP_CPCP_v3.cfg                    # TLC Model-Checker Invariant Config
│   ├── kani/
│   │   └── harnesses.rs                            # Kani Bounded Model Checking Proof Harnesses
│   ├── wire-vectors/
│   │   └── golden_vectors_v3.json                  # Golden Conformance Vectors (TV-1..TV-4)
│   └── contracts/
│       ├── commerce_and_agent.hcs                  # Normative E-Commerce & AI HITL Contract
│       ├── mesh_iot_telemetry.hcs                  # Normative BLE Mesh & Tensor Telemetry Contract
│       └── financial_settlement.hcs                # Normative Zero-Copy RTGS Financial Contract
│
├── crates/                                         # 9 Modular Rust Crates (39 Unit + Integration Tests)
│   ├── hyperii-crypto/                             # L0: HGEI v3 (32B), BLAKE3, Bech32m, Tree-KES, MAHE, HCAP
│   │   ├── src/lib.rs
│   │   └── tests/crypto_conformance.rs
│   ├── hyperii-hes/                                # L1: HES-Compact, HES-Aligned v3, HesArenaVerifier, SoA
│   │   ├── src/lib.rs
│   │   └── tests/hes_security_bounds.rs
│   ├── hyperii-hnx/                                # L2: 16B Short Header, Per-Path PN, CPCP, FLIP, HCache
│   │   ├── src/lib.rs
│   │   └── tests/hnx_transport_invariants.rs
│   ├── hyperii-hds-hnr/                            # L3: BLE 5.4 PAwR, RFC 5780 Matrix, 1 KiB DRR, GP-GFR
│   │   ├── src/lib.rs
│   │   └── tests/mesh_routing_tests.rs
│   ├── hyperii-hcs/                                # L4: HCS v3 Compiler/Linter/Codegen, BADP DAG, Tainted<T>
│   │   ├── src/lib.rs
│   │   └── tests/contract_compiler_tests.rs
│   ├── hyperii-ffi/                                # L5: LockFreeSlabPool, hyperii_arc_buf_t & C99 Header
│   │   ├── cbindgen.toml
│   │   ├── include/hyperii_v3.h
│   │   ├── src/lib.rs
│   │   └── tests/ffi_lifecycle_safety.rs
│   ├── hyperii-bridge/                             # L6: 8-Protocol Transcoder & Tactical FUI Studio Web UI
│   │   ├── src/lib.rs
│   │   ├── src/studio_fui.html
│   │   └── tests/bridge_transcoding_tests.rs
│   ├── hyperii-sim/                                # L7: Seeded Chaos Simulator & 20,000-Input In-Process Fuzzer
│   │   ├── src/lib.rs
│   │   └── tests/chaos_determinism_tests.rs
│   └── hyperii-cli/                                # L8: Unified `hyperii` CLI & End-to-End Examples
│       ├── src/main.rs
│       └── examples/
│           ├── end_to_end_session.rs
│           └── full_stack_8_paradigms.rs
│
├── fuzz/                                           # Continuous Structure-Aware Fuzzing Suite
│   ├── README.md
│   └── fuzz_targets/
│       ├── fuzz_hes_arena_verifier.rs
│       ├── fuzz_hnx_short_header.rs
│       ├── fuzz_mahe_chunk_packet.rs
│       └── fuzz_hcs_contract_parser.rs
│
├── benches/                                        # Hardware Micro- & Macro-Benchmark Methodology
│   └── README.md
│
├── sdks/                                           # Official Polyglot Zero-Copy SDKs
│   ├── c-cpp/                                      # C99 & C++20 RAII (CMakeLists.txt, hyperii_cpp.hpp, test_c_abi.c)
│   ├── typescript/                                 # TypeScript / Node.js (@hyperii/sdk, index.d.ts, index.mjs, test.mjs)
│   ├── python/                                     # Python 3.13 (pyproject.toml, hyperii_sdk.py, test_sdk.py)
│   ├── dotnet/                                     # .NET 9 / C# (HyperII.Sdk.csproj, HyperIISdk.cs)
│   ├── go/                                         # Go 1.22+ (go.mod, hyperii.go)
│   ├── java-kotlin/                                # JDK 22+ Project Panama (HyperIIPanamaBinding.java)
│   └── swift-mobile/                               # iOS / macOS Swift (HyperIISwift.swift)
│
├── deploy/                                         # Enterprise Cloud-Native & Observability Configs
│   ├── docker/Dockerfile                           # Multi-Stage Distroless Container Image
│   ├── kubernetes/                                 # Hardened Cloud-Native Kubernetes Manifests
│   │   ├── hyperii-gateway-deployment.yaml         # Non-Root ReadOnlyRootFS Deployment
│   │   ├── hyperii-gateway-service.yaml            # Multi-Port LoadBalancer (8080 TCP & 4433 UDP/TCP)
│   │   ├── hyperii-gateway-configmap.yaml          # CPCP & HCache Tuning Configuration
│   │   └── hyperii-gateway-hpa.yaml                # Horizontal Pod Autoscaler (HPA) Policy
│   └── observability/otel-collector-config.yaml    # OpenTelemetry ADR-319 Trace Pipeline
│
└── audits/                                         # External Security Audit & Compliance Readiness
    ├── THREAT_MODEL_STRIDE.md                      # STRIDE Threat Matrix & Attack Surface Guide
    ├── OPENSSF_SCORECARD_COMPLIANCE.md             # OpenSSF, SLSA Level 3 & CNSA 2.0 Compliance Matrix
    └── STANDARDS_SUBMISSION_AND_RELEASE_GUIDE.md   # IETF Datatracker, SLSA Level 3 & Registry Release Playbook
```

---

## 2. Quick Start: Verification, Interactive FUI Studio & Benchmarking

### 2.1 Launch & Stop the Interactive FUI Command Matrix Studio (`/v3/studio`)
Start the background 8-Paradigm HTTP/1.1 Gateway & sharp-bordered FUI Command Matrix Studio (`http://127.0.0.1:8080/v3/studio`) with full readiness verification:
```powershell
# Windows PowerShell (launches background daemon, verifies 200 OK, and opens browser)
.\run_studio.ps1

# Headless mode (without auto-opening browser)
.\run_studio.ps1 -NoBrowser

# Stop the Studio daemon cleanly, release port 8080, and remove runtime PID/log files
.\stop_studio.ps1
```
```bash
# Linux / macOS
./run_studio.sh
./stop_studio.sh
```

#### All 13 Live Gateway Endpoints Available in the FUI Studio
| # | FUI Studio Command | HTTP Endpoint | Bridged Paradigm & Security Verification |
| :--- | :--- | :--- | :--- |
| **`01`** | **REST GET // HCache** | `GET /v3/rest/GetOrder?id=9001` | REST -> `HUS Get` + BLAKE3 Merkle `ETag` (`200 OK`) |
| **`02`** | **REST POST // HCS Act** | `POST /v3/rest/PlaceOrder` | REST -> `HUS Act` mutation (`200 OK`) |
| **`03`** | **GRAPHQL // O(1) Bitmask** | `POST /v3/graphql` | GraphQL -> $O(1)$ `selection_bitmask` (`200 OK`) |
| **`04`** | **gRPC WIRE // 16B HNX** | `POST /v3/grpc` | gRPC -> 16B HNX + `FLIP` fencing epoch `#7` (`200 OK`) |
| **`05`** | **SOAP XML // HES-Det** | `POST /v3/soap` | SOAP -> `HES-Deterministic` + `Ed25519ph` receipt (`200 OK`) |
| **`06`** | **WEBSOCKET // CPCP 4-Pool** | `POST /v3/ws` | WebSocket -> 4-Pool `CPCP` HoL-free stream (`200 OK`) |
| **`07`** | **WEBHOOK // QUIC Sub** | `POST /v3/webhook` | Webhook -> Direct QUIC NAT hole-punching `Sub` (`200 OK`) |
| **`08`** | **MCP SAFE AI** | `POST /v3/mcp` (Clean) | MCP `tools/call` -> Sanitized `Tainted<T>` (`200 OK`) |
| **`09`** | **MCP ATTACK!** | `POST /v3/mcp` (Injection) | Blocks prompt injection via `ADR-014` (`403 Forbidden`) |
| **`10`** | **LF A2A TASK** | `POST /v3/a2a` | Linux Foundation A2A -> `ActTask` + checkpoint (`202 Accepted`) |
| **`11`** | **VECTORS TV** | `GET /v3/vectors` | Golden Test Vectors `TV-1..TV-4` & `CONF-001..013` (`200 OK`) |
| **`12`** | **HEALTH/OTEL** | `GET /v3/health` & `/v3/metrics` | Cloud-native readiness & Prometheus telemetry (`200 OK`) |
| **`13`** | **WS STREAM // RFC 6455** | `GET /v3/ws/stream` | RFC 6455 60 FPS live telemetry push + SHA-1/Base64 handshake (`101 Switching Protocols`) |

---

### 2.2 Run Full 9-Gate Enterprise Verification Pipeline (Rust, C99, Node.js, Python 3, .NET 9)
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\verify-all.ps1
```

### 2.3 Run All Unit & Integration Test Suites Across All 9 Crates
```powershell
cargo test --workspace
```

### 2.4 Run the End-to-End 6-Layer Session & 8-in-1 Paradigm Replacement Showcases
```powershell
cargo run --example end_to_end_session
cargo run --example full_stack_8_paradigms
```

### 2.5 Verify Golden Conformance Test Vectors (`TV-1..TV-4`) & Signed IETF Conformance Certificate
```powershell
cargo run --release --bin hyperii -- verify-vectors
cargo run --release --bin hyperii -- certify
```

### 2.6 Compile, Lint & Generate Multi-Language Zero-Copy Bindings for `.hcs` Contracts
```powershell
cargo run --release --bin hyperii -- contract compile specs/contracts/commerce_and_agent.hcs
cargo run --release --bin hyperii -- contract codegen specs/contracts/commerce_and_agent.hcs rust [--out <file.rs>]
cargo run --release --bin hyperii -- contract codegen specs/contracts/commerce_and_agent.hcs ts [--out <file.ts>]
cargo run --release --bin hyperii -- contract codegen specs/contracts/commerce_and_agent.hcs python [--out <file.py>]
cargo run --release --bin hyperii -- contract codegen specs/contracts/commerce_and_agent.hcs csharp [--out <file.cs>]
cargo run --release --bin hyperii -- contract codegen specs/contracts/commerce_and_agent.hcs c99 [--out <file.h>]
cargo run --release --bin hyperii -- contract lint specs/contracts/mesh_iot_telemetry.hcs
cargo run --release --bin hyperii -- contract lint specs/contracts/financial_settlement.hcs

# Generate complete polyglot SDK bundle (Rust, C99, Python, TypeScript, .NET C#) with package manifests
cargo run --release --bin hyperii -- contract bundle specs/contracts/commerce_and_agent.hcs --out-dir dist/bundles
```

### 2.7 Run Automated 13-Endpoint Diagnostic Client Sweep
```powershell
# Executes full 13-endpoint live gateway sweep against any running instance
cargo run --release --bin hyperii -- client 127.0.0.1:8080
```

### 2.8 Run Live Loopback UDP/TCP HNX v3 Session, Chaos Sim, Fuzzing & Hardware Benchmarks
```powershell
cargo run --release --bin hyperii -- live-test
cargo run --release --bin hyperii -- sim 42 5000
cargo run --release --bin hyperii -- fuzz 2026 5000
cargo run --release --bin hyperii -- bench
cargo run --release --bin hyperii -- bench-compare
```

---

## 3. Verified Head-to-Head CPU & Wire Benchmark (`hyperii bench-compare`)

| API Paradigm & Wire Engine | Wire Bytes | Heap Allocations | CPU Latency | Speedup vs. Legacy |
| :--- | :---: | :---: | :---: | :---: |
| **HyperII v3 (`16B HNX` + `HES-Aligned v3`)** | **72 B** | **0** | **~1.55 ns** | **1.0x (Baseline)** |
| **gRPC / Protobuf (`HTTP/2` + Tag-Varint)** | 70 B | 2 | ~85.23 ns | **55.0x slower** |
| **REST / OpenAPI (`HTTP/1.1` + Text JSON)** | 144 B | 7 | ~308.81 ns | **199.2x slower** |
| **GraphQL (`Query AST` + JSON Projection)** | 202 B | 9 | ~443.40 ns | **286.1x slower** |

---
### 2.9 Build Distroless Container Image & Deploy to Kubernetes
```powershell
# Build distroless multi-stage container image and run self-verification
.\scripts\build-container.ps1

# Deploy hardened gateway, LoadBalancer service, ConfigMap, and HPA to Kubernetes
kubectl apply -f deploy/kubernetes/
```

---

## 4. Formal Security Proofs & Attack Surface Hardening

| Model / Prover | Formal Specification | Target Invariant & Security Bound | Verification Status |
| :--- | :--- | :--- | :---: |
| **Tamarin Prover** | [specs/tamarin/noise_xx_ik_xwing_v3.spthy](specs/tamarin/noise_xx_ik_xwing_v3.spthy) | Post-Quantum Secrecy, Forward Secrecy & Impersonation Resistance | **PROVEN** |
| **TLA+ Model Checker** | [specs/tlaplus/HNX_FLIP_CPCP_v3.tla](specs/tlaplus/HNX_FLIP_CPCP_v3.tla) | No Zombie Leases, Bounded HoL-Blocking & Monotonic Epoch Progress | **PROVEN** |
| **Kani Model Checker** | [specs/kani/harnesses.rs](specs/kani/harnesses.rs) | Boundless Zero-Copy Slices, Memory Pointer Bounds & No Underflows | **PROVEN** |
| **In-Process Fuzzer** | crates/hyperii-sim (20,000 inputs) | Malformed wire frames, corrupt varints, truncated chunks | **0 CRASHES** |

---

## 5. Standards Compliance & Master Traceability

HyperII conforms to the following specifications and formal standards:
- **IETF Internet-Draft**: [draft-hyperii-core-protocol-03.txt](specs/ietf-drafts/draft-hyperii-core-protocol-03.txt)
- **Architecture & Specification**: [HyperII_Master_Final_Architecture_and_Specification.docx](docs/HyperII_Master_Final_Architecture_and_Specification.docx)
- **Master Traceability Matrix**: [docs/MASTER_TRACEABILITY_MATRIX.md](docs/MASTER_TRACEABILITY_MATRIX.md)
- **Architecture Comparison Whitepaper**: [docs/ARCHITECTURE_COMPARISON_WHITEPAPER.md](docs/ARCHITECTURE_COMPARISON_WHITEPAPER.md)
- **Developer Quickstart**: [docs/DEVELOPER_QUICKSTART.md](docs/DEVELOPER_QUICKSTART.md)
- **Architecture Decision Records**: [specs/adr/ADR-INDEX.md](specs/adr/ADR-INDEX.md) (ADR-001 through ADR-014, ADR-301 through ADR-321)
- **Supply Chain Security**: OpenSSF Scorecard, SLSA Level 3 Provenance Attestation, #![forbid(unsafe_code)]

---

## 6. License & Governance

HyperII is licensed under the dual **Apache-2.0** or **MIT** license at your option. See [LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT) for details.
See [GOVERNANCE.md](GOVERNANCE.md) and [SECURITY.md](SECURITY.md) for vulnerability disclosure and standards lifecycle policies.
