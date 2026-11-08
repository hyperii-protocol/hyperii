# HyperII v3.0 (`v3.0.0-FINAL`) — Master Architectural & Audit Traceability Matrix

> **Audit Status:** 100% Complete across all Implementation, Polyglot SDK, Conformance & Interactive Studio Stages (`v3.0.0-FINAL`)  
> **Normative Spec:** [`docs/HyperII_Master_Final_Architecture_and_Specification.docx`](./HyperII_Master_Final_Architecture_and_Specification.docx) & [`specs/ietf-drafts/draft-hyperii-core-protocol-03.txt`](../specs/ietf-drafts/draft-hyperii-core-protocol-03.txt)

---

## 1. Specification Chapter-to-Crate Traceability Matrix

| Spec Chapter | Architectural Layer | Governing ADRs | Implementation Crate / File | Automated Conformance Gate |
| :--- | :--- | :--- | :--- | :--- |
| **Ch. 1–2** | Architecture & Core Design Principles | `ADR-001` | [`Cargo.toml`](../Cargo.toml), [`specs/adr/ADR-INDEX.md`](../specs/adr/ADR-INDEX.md) | Gate `[1/9]`–`[3/9]` |
| **Ch. 3–4** | `HGEI v3` (32B), `Tree-KES`, 172B `FROST` KEL & 9-Domain Separation | `ADR-002`, `ADR-302`, `ADR-304` | [`crates/hyperii-crypto/src/lib.rs`](../crates/hyperii-crypto/src/lib.rs) | `TV-1`, `CONF-001..003` |
| **Ch. 5** | `HTS` Handshake, `X-Wing` PQ Combiner, `MAHE` Bao Chunks & `VM-GenID` | `ADR-301`, `ADR-303` | [`crates/hyperii-crypto/src/lib.rs`](../crates/hyperii-crypto/src/lib.rs) | `CONF-004..005` |
| **Ch. 6** | `HNX v3` 16B Short Header, 32B AEAD, `CPCP`, `FLIP`, `DualClock`, `HCache` | `ADR-005`, `ADR-012`, `ADR-309..311`, `ADR-320..321` | [`crates/hyperii-hnx/src/lib.rs`](../crates/hyperii-hnx/src/lib.rs) | `TV-2`, `CONF-006..009` |
| **Ch. 7** | `HDS` / `HNR`, BLE 5.4 `PAwR`, RFC 5780 Matrix, 1 KiB `DRR` & `GP-GFR` | `ADR-305..308` | [`crates/hyperii-hds-hnr/src/lib.rs`](../crates/hyperii-hds-hnr/src/lib.rs) | `CONF-010` |
| **Ch. 8** | `HES-Compact`, `HES-Aligned v3`, `HesArenaVerifier` & 64B `SoA` | `ADR-315..317` | [`crates/hyperii-hes/src/lib.rs`](../crates/hyperii-hes/src/lib.rs) | `TV-3`, `CONF-011` |
| **Ch. 9** | `HCS v3` Compiler/Codegen, `BADP` 1-RTT DAG, `Tainted<T>` & `HITL` | `ADR-014`, `ADR-318` | [`crates/hyperii-hcs/src/lib.rs`](../crates/hyperii-hcs/src/lib.rs) | `CONF-012..013`, Gate `[6/9]` |
| **Ch. 10** | Normative C-ABI (`hyperii_v3.h`), `LockFreeSlabPool` & Poison Latch | `ADR-312..314` | [`crates/hyperii-ffi/src/lib.rs`](../crates/hyperii-ffi/src/lib.rs) | Gate `[8/9]` & `[9/9]` |
| **Ch. 11** | `HCAP v3`, `CCBF` Revocation, Keyed BLAKE3 Trace Forking & 8-Protocol Bridge | `ADR-319` | [`crates/hyperii-bridge/src/lib.rs`](../crates/hyperii-bridge/src/lib.rs), [`studio_fui.html`](../crates/hyperii-bridge/src/studio_fui.html) | `TV-4`, Gate `[4/9]` & `[7/9]` |
| **Ch. 12–13** | Tamarin, TLA+, Kani, Seeded Chaos Sim & In-Process Fuzzer | All ADRs | [`crates/hyperii-sim/src/lib.rs`](../crates/hyperii-sim/src/lib.rs), [`specs/`](../specs) | Gate `[7/9]` |
| **Ch. 14** | `eBPF` / `XDP` Hardware Offload & Kernel-Bypass Steering (Stage 29 & 34) | `ADR-004`, `ADR-005`, `ADR-309` | [`crates/hyperii-xdp/src/bpf_elf.rs`](../crates/hyperii-xdp/src/bpf_elf.rs), [`hnx_xdp_kern.c`](../crates/hyperii-xdp/bpf/hnx_xdp_kern.c), [`hnx_xdp_filter.o`](../crates/hyperii-xdp/bpf/hnx_xdp_filter.o) | `CONF-014`, `hyperii xdp verify-elf`, `hyperii xdp bench`, Gate `[7/9]` |
| **Ch. 15** | Sphinx/Onion Layered Routing, Blind Relays & `HDS-P2P` Kademlia DHT (Stage 30) | `ADR-305`, `ADR-308` | [`crates/hyperii-hds-hnr/src/lib.rs`](../crates/hyperii-hds-hnr/src/lib.rs) | `CONF-015`, `hyperii relay`, Gate `[7/9]` |
| **Ch. 16** | WebAssembly In-Browser Micro-Kernel & Edge Agent Sandbox (Stage 31) | `ADR-014`, `ADR-315` | [`crates/hyperii-wasm/src/lib.rs`](../crates/hyperii-wasm/src/lib.rs) | `CONF-016`, `hyperii wasm`, Gate `[4/9]` & `[7/9]` |
| **Ch. 17** | Autonomous A2A Swarm Engine, BADP DAG & Verifiable Tool Receipts (Stage 32) | `ADR-014`, `ADR-318` | [`crates/hyperii-hcs/src/lib.rs`](../crates/hyperii-hcs/src/lib.rs) | `CONF-017`, `hyperii a2a`, Gate `[7/9]` |
| **Ch. 18** | CI-Bound TLA+ Trace Equivalence & Formal State Machine Proof (Stage 33) | `ADR-310`, `ADR-311` | [`crates/hyperii-sim/src/formal.rs`](../crates/hyperii-sim/src/formal.rs), [`specs/tlaplus/HNX_FLIP_CPCP_v3.tla`](../specs/tlaplus/HNX_FLIP_CPCP_v3.tla) | `CONF-018`, `hyperii formal`, Gate `[7/9]` |
| **Ch. 19** | Interactive 3D Topology & Hardware Ring Matrix (Stage 35) | `ADR-004`, `ADR-305`, `ADR-308` | [`crates/hyperii-bridge/src/lib.rs`](../crates/hyperii-bridge/src/lib.rs), [`studio_fui.html`](../crates/hyperii-bridge/src/studio_fui.html) | `/v3/telemetry/xdp`, Mode Switcher `[GLOBE/AF_XDP/OHR/LANDMARK]`, Gate `[4/9]` & `[7/9]` |
| **Ch. 20** | Byzantine-Tolerant Autonomous Agent Swarm Consensus / FROST-BFT (Stage 36) | `ADR-302`, `ADR-310`, `ADR-318` | [`crates/hyperii-hcs/src/consensus.rs`](../crates/hyperii-hcs/src/consensus.rs) | `CONF-017`, `hyperii bft`, Gate `[4/9]` & `[7/9]` |
| **Ch. 21** | Zero-Knowledge Confidential Tool Execution & ZK-Receipts (Stage 37) | `ADR-318`, `ADR-323` | [`crates/hyperii-hcs/src/zk_receipt.rs`](../crates/hyperii-hcs/src/zk_receipt.rs) | `CONF-019`, `hyperii zk`, Gate `[4/9]` & `[7/9]` |
| **Ch. 22** | Multi-Cloud Edge Mesh Federation & Geo-Anycast Routing (Stage 38) | `ADR-324` | [`crates/hyperii-hds-hnr/src/federation.rs`](../crates/hyperii-hds-hnr/src/federation.rs) | `CONF-020`, `hyperii mesh`, Gate `[4/9]` & `[7/9]` |
| **Ch. 23** | Hardware Enclave & TPM 2.0 Remote Attestation (Stage 39) | `ADR-325` | [`crates/hyperii-crypto/src/enclave.rs`](../crates/hyperii-crypto/src/enclave.rs) | `CONF-021`, `hyperii enclave`, Gate `[4/9]` & `[7/9]` |
| **Ch. 24** | 100 Mpps Line-Rate Stress Gate & Batch Hardware NIC Bypass (Stage 40) | `ADR-326` | [`crates/hyperii-xdp/src/stress.rs`](../crates/hyperii-xdp/src/stress.rs) | `CONF-022`, `hyperii xdp stress`, Gate `[4/9]` & `[7/9]` |
| **Ch. 25** | Autonomous Swarm MPC Key Sharding & Ephemeral Delegated Identity (Stage 41) | `ADR-327` | [`crates/hyperii-hcs/src/mpc.rs`](../crates/hyperii-hcs/src/mpc.rs) | `CONF-023`, `hyperii mpc`, Gate `[4/9]` & `[7/9]` |
| **Ch. 26** | Formal Kani Model-Checking Expansion & Vectorized Batch Invariants (Stage 42) | `ADR-328` | [`specs/kani/harnesses.rs`](../specs/kani/harnesses.rs), [`crates/hyperii-sim/src/symbolic.rs`](../crates/hyperii-sim/src/symbolic.rs) | `CONF-024`, `hyperii kani`, Gate `[4/9]` & `[7/9]` |
| **Ch. 27** | Multi-Region Anycast Edge Mesh Geo-Distributed Consensus (Stage 43) | `ADR-329` | [`crates/hyperii-hds-hnr/src/geo_consensus.rs`](../crates/hyperii-hds-hnr/src/geo_consensus.rs) | `CONF-025`, `hyperii geo-bft`, Gate `[4/9]` & `[7/9]` |
| **Ch. 28** | Hardware-Accelerated Post-Quantum Lattice Zero-Knowledge Verifier (Stage 44) | `ADR-330` | [`crates/hyperii-crypto/src/lattice_zk.rs`](../crates/hyperii-crypto/src/lattice_zk.rs) | `CONF-026`, `hyperii pq-zk`, Gate `[4/9]` & `[7/9]` |
| **Ch. 29** | Streaming Sub-Cent Micro-Payment Channels & HTLCs (Stage 45) | `ADR-331` | [`crates/hyperii-hcs/src/micropayment.rs`](../crates/hyperii-hcs/src/micropayment.rs) | `CONF-027`, `hyperii pay`, Gate `[4/9]` & `[7/9]` |
| **Ch. 30** | Autonomous Multi-Agent Dispute Resolution & FROST Arbitrated Escrow (Stage 46) | `ADR-332` | [`crates/hyperii-hcs/src/escrow.rs`](../crates/hyperii-hcs/src/escrow.rs) | `CONF-028`, `hyperii escrow`, Gate `[4/9]` & `[7/9]` |
| **Ch. 31** | Zero-Copy Cross-Protocol Transcoder & Hardware Proxy Acceleration (Stage 47) | `ADR-333` | [`crates/hyperii-bridge/src/transcode.rs`](../crates/hyperii-bridge/src/transcode.rs) | `CONF-029`, `hyperii transcode`, Gate `[4/9]` & `[7/9]` |
| **Ch. 32** | Quantum-Resilient Distributed State Archives & Merkle-Bao Cold Storage Pinning (Stage 48) | `ADR-334` | [`crates/hyperii-hds-hnr/src/archive.rs`](../crates/hyperii-hds-hnr/src/archive.rs) | `CONF-030`, `hyperii archive`, Gate `[4/9]` & `[7/9]` |
| **Ch. 33** | Predictive Topology Auto-Tuning & Autonomous Byzantine Route Eviction (Stage 49) | `ADR-335` | [`crates/hyperii-hds-hnr/src/topology_forecast.rs`](../crates/hyperii-hds-hnr/src/topology_forecast.rs) | `CONF-031`, `hyperii forecast`, Gate `[4/9]` & `[7/9]` |
| **Ch. 34** | Planetary-Scale Autonomous Agent Mesh Simulation & Global Chaos Invariants (Stage 50) | `ADR-336` | [`crates/hyperii-sim/src/planetary_mesh.rs`](../crates/hyperii-sim/src/planetary_mesh.rs) | `CONF-032`, `hyperii sim-mesh`, Gate `[4/9]` & `[7/9]` |
| **Ch. 35** | Local-First Convergent State Replication & Delta-CRDT Synchronization Engine (Stage 51) | `ADR-337` | [`crates/hyperii-hcs/src/sync_crdt.rs`](../crates/hyperii-hcs/src/sync_crdt.rs) | `CONF-033`, `hyperii sync`, Gate `[4/9]` & `[7/9]` |
| **Ch. 36** | Delay-Tolerant Networking Bundle Protocol & Sleepy-Node Custody Storage (Stage 52) | `ADR-338` | [`crates/hyperii-hds-hnr/src/dtn_bundle.rs`](../crates/hyperii-hds-hnr/src/dtn_bundle.rs) | `CONF-034`, `hyperii dtn`, Gate `[4/9]` & `[7/9]` |
| **Ch. 37** | Cryptographic Privacy Profile, Blinded Discovery & Constant-Rate Traffic-Shaping Engine (Stage 53) | `ADR-339` | [`crates/hyperii-crypto/src/privacy.rs`](../crates/hyperii-crypto/src/privacy.rs) | `CONF-035`, `hyperii privacy`, Gate `[4/9]` & `[7/9]` |
| **Ch. 38** | Policy-Aware, Path-Aware Routing & Sovereign Jurisdiction Residency Enforcement (Stage 54) | `ADR-340` | [`crates/hyperii-hds-hnr/src/path_policy.rs`](../crates/hyperii-hds-hnr/src/path_policy.rs) | `CONF-036`, `hyperii path`, Gate `[4/9]` & `[7/9]` |
| **Ch. 39** | Multipath Transport & Seamless Mobility Migration Engine (Stage 55) | `ADR-341` | [`crates/hyperii-hnx/src/multipath.rs`](../crates/hyperii-hnx/src/multipath.rs) | `CONF-037`, `hyperii multipath`, Gate `[4/9]` & `[7/9]` |
| **Ch. 40** | Verifiable Contract Registry, Append-Only Transparency Log & Schema Evolution Engine (Stage 56) | `ADR-342` | [`crates/hyperii-hcs/src/registry.rs`](../crates/hyperii-hcs/src/registry.rs) | `CONF-038`, `hyperii registry`, Gate `[4/9]` & `[7/9]` |
| **Ch. 41** | Normative Conformance Profiles & Negotiated Substrate Dialects (Stage 57) | `ADR-343` | [`crates/hyperii-hnx/src/profiles.rs`](../crates/hyperii-hnx/src/profiles.rs) | `CONF-039`, `hyperii profile`, Gate `[4/9]` & `[7/9]` |
| **Ch. 42** | Cryptographic Agility Operations, Downgrade Defense & GREASE (Stage 58) | `ADR-344` | [`crates/hyperii-crypto/src/agility.rs`](../crates/hyperii-crypto/src/agility.rs) | `CONF-040`, `hyperii agility`, Gate `[4/9]` & `[7/9]` |
| **Ch. 43** | Resource Governance, Multi-Tenant Quotas & Verifiable Metering Engine (Stage 59) | `ADR-345` | [`crates/hyperii-hcs/src/governance.rs`](../crates/hyperii-hcs/src/governance.rs) | `CONF-041`, `hyperii quota`, Gate `[4/9]` & `[7/9]` |
| **Ch. 44** | Human-Meaningful Naming, Petname Systems & Trust UX Verification Protocol (Stage 60) | `ADR-346` | [`crates/hyperii-crypto/src/naming.rs`](../crates/hyperii-crypto/src/naming.rs) | `CONF-042`, `hyperii name`, Gate `[4/9]` & `[7/9]` |
| **Ch. 45** | WebAssembly Component Model SDK, WIT Interfaces & Sandboxed Contract Policy Plugins (Stage 61) | `ADR-347` | [`crates/hyperii-wasm/src/plugin.rs`](../crates/hyperii-wasm/src/plugin.rs) | `CONF-043`, `hyperii wasm-plugin`, Gate `[4/9]` & `[7/9]` |
| **Ch. 46** | First-Class Intermediary Operations, Auditable Routing Envelopes & Deep Packet Observability (Stage 62) | `ADR-348` | [`crates/hyperii-bridge/src/intermediary.rs`](../crates/hyperii-bridge/src/intermediary.rs) | `CONF-044`, `hyperii intermediary`, Gate `[4/9]` & `[7/9]` |
| **Ch. 47** | Deterministic Network Time Protocol (DNTP), Monotonic Epoch Fencing & Nano-Jitter Synchronization (Stage 63) | `ADR-349` | [`crates/hyperii-hnx/src/dntp.rs`](../crates/hyperii-hnx/src/dntp.rs) | `CONF-045`, `hyperii dntp`, Gate `[4/9]` & `[7/9]` |
| **Ch. 48** | Formal Verification Model-Checking Expansion, TLA+ State Machine Proofs & Automated Invariant Generators (Stage 64) | `ADR-350` | [`crates/hyperii-sim/src/formal_proof.rs`](../crates/hyperii-sim/src/formal_proof.rs) | `CONF-046`, `hyperii formal-proof`, Gate `[4/9]` & `[7/9]` |
| **Ch. 49** | Pluggable Congestion Control Engine (BBRv3, L4S/Prague, CUBIC & Gradient2 Concurrency Control) (Stage 65) | `ADR-351` | [`crates/hyperii-hnx/src/congestion.rs`](../crates/hyperii-hnx/src/congestion.rs) | `CONF-047`, `hyperii congestion`, Gate `[4/9]` & `[7/9]` |
| **Ch. 50** | LEO Satellite Inter-Satellite Link (ISL) Routing, Ephemeris Prediction & Space-Ground Mesh Handover (Stage 66) | `ADR-352` | [`crates/hyperii-hds-hnr/src/orbital.rs`](../crates/hyperii-hds-hnr/src/orbital.rs) | `CONF-048`, `hyperii orbit`, Gate `[4/9]` & `[7/9]` |
| **Ch. 51** | Privacy-Preserving Distributed Tracing (HMAC-Trace-Forking), Lock-Free Ring-Buffer Telemetry ('hlog') & Real-Time OpenTelemetry Exporter (Stage 67) | `ADR-322`, `ADR-015` | [`crates/hyperii-bridge/src/telemetry.rs`](../crates/hyperii-bridge/src/telemetry.rs) | `CONF-049`, `hyperii trace`, Gate `[4/9]` & `[7/9]` |
| **Ch. 52** | High-Throughput Substrate Bindings (Shared-Memory 0x0B HNX/IPC-Shm, AF_XDP Zero-Copy Ring & Post-Partition Herd Suppression) (Stage 68) | `ADR-001`, `ADR-321` | [`crates/hyperii-hnx/src/substrate.rs`](../crates/hyperii-hnx/src/substrate.rs) | `CONF-050`, `hyperii substrate`, Gate `[4/9]` & `[7/9]` |
| **Ch. 53** | Zero-Trust Encrypted Blind Edge Caching ('HCache') & Multicast Delta Aggregation (Stage 69) | `ADR-012`, `ADR-321` | [`crates/hyperii-hnx/src/hcache.rs`](../crates/hyperii-hnx/src/hcache.rs) | `CONF-051`, `hyperii hcache slice`, Gate `[4/9]` & `[7/9]` |
| **Ch. 54** | Post-Quantum Digital Signature Agility ('ML-DSA' / FIPS 204) & Dual-Track Hybrid Attestation (Stage 70) | `ADR-004`, `ADR-302`, `ADR-344` | [`crates/hyperii-crypto/src/pqc_sig.rs`](../crates/hyperii-crypto/src/pqc_sig.rs) | `CONF-052`, `hyperii pqc attest`, Gate `[4/9]` & `[7/9]` |
| **Ch. 55** | Bluetooth 5.4 PAwR Slotted Sub-Events & Credit-Based L2CAP Connection-Oriented Channels (Stage 71) | `ADR-306`, `CRITICAL-306` | [`crates/hyperii-hds-hnr/src/ble_pawr.rs`](../crates/hyperii-hds-hnr/src/ble_pawr.rs) | `CONF-053`, `hyperii ble pawr`, Gate `[4/9]` & `[7/9]` |
| **Ch. 56** | 2-Hop Oblivious Relaying ('OHR' — Privacy Tier 3) & 1 KiB DRR Preemption (Stage 72) | `ADR-308`, `HIGH-308` | [`crates/hyperii-hnx/src/oblivious_relay.rs`](../crates/hyperii-hnx/src/oblivious_relay.rs) | `CONF-054`, `hyperii oblivious route`, Gate `[4/9]` & `[7/9]` |

---

## 2. Polyglot SDK Verification Matrix

| Language / Runtime | SDK Directory | Zero-Copy Mechanism | Verification Command |
| :--- | :--- | :--- | :--- |
| **Rust (Core & CLI)** | [`crates/`](../crates) | `HesStructView` + `HesArenaVerifier` (`1.55 ns/op`) | `cargo test --workspace --locked` |
| **C99 / C++20** | [`sdks/c-cpp/`](../sdks/c-cpp) | `hyperii_arc_buf_t*` + C++20 `std::span` RAII | `.\target\release\test_c_abi.exe` |
| **TypeScript / Node.js** | [`sdks/typescript/`](../sdks/typescript) | `DataView` over `Uint8Array` + 3-arg N-API finalizer | `node sdks/typescript/test.mjs` |
| **Python 3.11+** | [`sdks/python/`](../sdks/python) | `ctypes` + `memoryview` over `hyperii_ffi.dll` | `python sdks/python/test_sdk.py` |
| **.NET 9 / C#** | [`sdks/dotnet/`](../sdks/dotnet) | `LibraryImport` + `SafeHandle` + `ReadOnlySpan<byte>` | `dotnet run --project sdks/dotnet/HyperII.Sdk.csproj` |
| **Go 1.22+** | [`sdks/go/`](../sdks/go) | `cgo` + `unsafe.Slice` + `runtime.SetFinalizer` | [`sdks/go/hyperii.go`](../sdks/go/hyperii.go) |
| **Java 22+ / Kotlin** | [`sdks/java-kotlin/`](../sdks/java-kotlin) | Project Panama `MemorySegment` + `Arena` | [`sdks/java-kotlin/HyperIIPanamaBinding.java`](../sdks/java-kotlin/HyperIIPanamaBinding.java) |
| **Swift (iOS / macOS)** | [`sdks/swift-mobile/`](../sdks/swift-mobile) | `UnsafeRawBufferPointer` + `Data(bytesNoCopy:)` | [`sdks/swift-mobile/HyperIISwift.swift`](../sdks/swift-mobile/HyperIISwift.swift) |

---

## 3. Interactive FUI Studio & Operational Scripts Matrix

| Component / Script | File Path | Purpose & Verification |
| :--- | :--- | :--- |
| **FUI Command Matrix Web UI** | [`crates/hyperii-bridge/src/studio_fui.html`](../crates/hyperii-bridge/src/studio_fui.html) | Sharp 0px-radius tactical FUI with 3D wireframe globe, waveform oscilloscope, 13 live endpoints, 60 FPS RFC 6455 WebSocket streaming, and HNX 16B hex inspector |
| **Studio Startup Orchestrator** | [`run_studio.ps1`](../run_studio.ps1) / [`run_studio.sh`](../run_studio.sh) | 5-stage pre-flight check, release build, background daemon launch (`target/studio.pid`), `/v3/health` + `/v3/studio` + `/v3/metrics` readiness check |
| **Studio Shutdown Orchestrator** | [`stop_studio.ps1`](../stop_studio.ps1) / [`stop_studio.sh`](../stop_studio.sh) | 4-stage PID/port discovery, clean process termination, TCP socket release verification, and runtime log/PID cleanup |
| **Full Enterprise Conformance Gate** | [`scripts/verify-all.ps1`](../scripts/verify-all.ps1) / [`scripts/verify-all.sh`](../scripts/verify-all.sh) | Executes all 9 verification gates (`fmt`, `clippy`, `cargo-deny`, 345 tests, `verify-vectors`, 54-gate `certify`, `contract codegen & bundle`, `sim`, `fuzz`, `bench-compare`, `xdp` [bench & stress], `relay`, `wasm`, `a2a`, `bft`, `zk`, `mesh`, `enclave`, `mpc`, `formal`, `kani`, `geo-bft`, `pq-zk`, `pay`, `escrow`, `transcode`, `archive`, `forecast`, `sim-mesh`, `sync`, `dtn`, `privacy`, `path`, `multipath`, `registry`, `profile`, `agility`, `quota`, `name`, `wasm-plugin`, `intermediary`, `dntp`, `formal-proof`, `congestion`, `orbit`, `trace`, `substrate`, `hcache`, `pqc`, `ble`, `oblivious`, 13-endpoint sweep, container gate, C99, JS, Python, .NET 9) |
| **Container & Kubernetes Pipeline** | [`deploy/docker/Dockerfile`](../deploy/docker/Dockerfile), [`deploy/kubernetes/`](../deploy/kubernetes/) | Multi-stage distroless image (`gcr.io/distroless/cc-debian12:nonroot`), hardened non-root K8s deployment (`readOnlyRootFilesystem: true`), LoadBalancer service, ConfigMap & HPA |
