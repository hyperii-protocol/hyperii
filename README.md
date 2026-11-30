# HyperII v3.0 (`v3.0.0-FINAL`) — Unified Identity-First Communication Architecture

> **Status:** Production Thin-Waist Reference Implementation & Normative Specification (`v3.0.0-FINAL`)  
> **IETF Standards Track:** [`specs/ietf-drafts/draft-hyperii-core-protocol-03.txt`](specs/ietf-drafts/draft-hyperii-core-protocol-03.txt)  
> **Cryptographic Suite:** `X-Wing` (`X25519` + FIPS 203 `ML-KEM-768`), `Ed25519`, `ChaCha20-Poly1305`, `AES-256-GCM`, `BLAKE3`, `Bech32m`, `Tree-KES`  
> **Memory Safety:** `#![forbid(unsafe_code)]` across 9 core Rust crates; `#![deny(unsafe_code)]` in `hyperii-wasm` (`wasm-bindgen` glue only); isolated C-ABI boundary in `hyperii-ffi`  
> **Licensing:** Dual-licensed under Apache-2.0 and MIT

---

## 1. Overview

**HyperII v3.0** is an identity-first, post-quantum hybrid, zero-copy communication protocol and binary wire substrate designed to unify request/response RPC, streaming, pub/sub, event delivery, and AI agent tool execution behind one cryptographically verified wire format and `.hcs` contract language.

### Core Architectural Properties

1. **Self-Certifying 256-Bit Identity (`HgeiV3`, `ADR-002`):** Pure 32-byte binary identity derived from canonical Key Event Log (KEL) inception bytes via domain-separated `BLAKE3`, rendered in text as BIP-350 Bech32m (`hgei1...`). Survives key rotation without changing identity.
2. **Post-Quantum Hybrid Handshake (`X-Wing` + `MAHE`, `ADR-301`):** Combines `X25519` and FIPS 203 `ML-KEM-768` via the `x-wing` crate (`1,216 B` public key, `1,120 B` ciphertext, `32 B` shared secret) with 1 KiB `MAHE` Bao Merkle chunks verified in $O(1)$ prior to reassembly allocation.
3. **Zero-Copy Wire Codec (`HES-Aligned v3`, `ADR-315`–`317`):** 64-bit `presence_mask` struct views (`HesStructView`), monotonic forward-only pointer verification (`HesArenaVerifier`) that prevents DAG pointer-aliasing bombs, and 64-byte cache-line aligned Structure-of-Arrays (`SoA`) columns.
4. **Compact Multiplexed Transport (`HNX v3`, `ADR-005`, `ADR-309`–`311`):** 16-byte short header (`HnxShortHeaderV3`) + 16-byte RFC 8439 `ChaCha20-Poly1305` AEAD tag (`32 B` wire overhead), per-path 64-packet sliding anti-replay window, 4-pool Class-Partitioned Credit Pools (`P0Control`, `P1RealtimeRpc`, `P2Interactive`, `P3Bulk`), and `FLIP` monotonic lease fencing.
5. **AI Safety at the Protocol Layer (`ADR-014`, `ADR-318`–`319`):** Wire-level `Tainted<T>` untrusted-input provenance tracking, FIDO2/hardware Human-in-the-Loop (`HITL`) co-signature gates, `BADP` 1-RTT acyclic dataflow pipelining with fail-fast tombstones, and holder-of-key `HCapTokenV3` capabilities with `CCBF` revocation.
6. **In-Browser WebAssembly Runtime (`hyperii-wasm`):** Compiles directly to `wasm32-unknown-unknown` via `wasm-bindgen`, exposing `HyperIISession` with real `X-Wing` handshakes, `HES` framing, `ChaCha20-Poly1305` sealing/opening, replay enforcement, `CPCP`, and `FLIP`.

---

## 2. Workspace Architecture (11 Crates)

| Crate | Layer | Safety | Responsibilities |
| :--- | :--- | :--- | :--- |
| [`crates/hyperii-crypto`](crates/hyperii-crypto) | L0 Identity & Crypto | `#![forbid(unsafe_code)]` | `HgeiV3`, Bech32m, `DomainContext` (`Ed25519`), `X25519`, `X-Wing` (`ML-KEM-768`), `ChaCha20-Poly1305`, `AES-256-GCM`, `BLAKE3`, `Tree-KES`, `MAHE`, `VM-GenID`, `HCapTokenV3`/`CCBF`, `enclave`, `lattice_zk`, `pqc_sig`, `privacy`, `agility`, `naming` |
| [`crates/hyperii-hes`](crates/hyperii-hes) | L1 Wire Codec | `#![forbid(unsafe_code)]` | `HES-Aligned v3` (`HesStructView`, `HesArenaVerifier`), Compact/Projection/Text profiles, 64B-aligned `SoA` verifier |
| [`crates/hyperii-hnx`](crates/hyperii-hnx) | L2 Transport | `#![forbid(unsafe_code)]` | 16B `HnxShortHeaderV3`, RFC 8439 AEAD packet sealing/opening, `HnxLiveEndpoint` (UDP/TCP), `CPCP`, `FLIP`, `DualClockEnvelope`, `multipath`, `congestion`, `dntp`, `hcache`, `oblivious_relay`, `profiles`, `substrate`, `blind_sync_walkthrough` |
| [`crates/hyperii-hds-hnr`](crates/hyperii-hds-hnr) | L3 Discovery & Routing | `#![forbid(unsafe_code)]` | RFC 5780 9-case NAT matrix, `GP-GFR` void recovery, 1 KiB `DrrRelayScheduler`, Sphinx 256B onion routing, `ble_pawr`, `dtn_bundle`, `federation`, `geo_consensus`, `iot_lifecycle`, `path_policy`, `topology_forecast`, `archive` |
| [`crates/hyperii-hcs`](crates/hyperii-hcs) | L4 Contracts & Agents | `#![forbid(unsafe_code)]` | `.hcs` EBNF parser, linter, 5-language codegen (Rust/TS/Python/C#/C99), `BADP` DAG executor, `Tainted<T>`, `HITL`, `federated_agent`, `governance`, `mpc`, `registry`, `sync_crdt` |
| [`crates/hyperii-ffi`](crates/hyperii-ffi) | L5 C-ABI & Slab Pool | Audited `unsafe` C-ABI | `include/hyperii_v3.h`, `UnsafeCell` lock-free `Arc` slab pool (`hyperii_arc_buf_t`), 3-arg N-API finalizer, `catch_unwind` poison latch (`ADR-312`–`314`) |
| [`crates/hyperii-bridge`](crates/hyperii-bridge) | L6 Gateway & Studio | `#![forbid(unsafe_code)]` | Concurrent HTTP/1.1 & RFC 6455 WebSocket transcoding gateway, Tactical FUI Studio (`/v3/studio`), `transcode`, `intermediary`, `telemetry`, `cloud_orchestration` |
| [`crates/hyperii-sim`](crates/hyperii-sim) | L7 Chaos & Verification | `#![forbid(unsafe_code)]` | Seeded deterministic chaos simulator, in-process fuzzer, `formal`, `formal_proof`, `symbolic`, `planetary_soak`, `adversarial_audit`, `production_release` |
| [`crates/hyperii-xdp`](crates/hyperii-xdp) | L2.5 eBPF/XDP Offload | `#![forbid(unsafe_code)]` | Embedded eBPF ELF verifier (`EM_BPF`), `XdpFilterEngine` DCID ring steering, `XskSocketQueue`, line-rate stress harness |
| [`crates/hyperii-wasm`](crates/hyperii-wasm) | Browser / Edge WASM | `#![deny(unsafe_code)]` | `cdylib` + `rlib` `wasm-bindgen` bindings (`HyperIISession`), `WasmHgei`, `WasmContractValidator`, `WasmHesDecoder`, `WasmTaintedGuard`, sandboxed `plugin` runtime |
| [`crates/hyperii-cli`](crates/hyperii-cli) | Unified CLI | `#![forbid(unsafe_code)]` | Modular CLI (`cli.rs` + `commands/{certify,sim,studio,bridge,call,contract,xdp}.rs`) and runnable examples (`end_to_end_session`, `full_stack_8_paradigms`) |

---

## 3. Audited Cryptographic Dependencies (`Cargo.lock`)

All cryptographic operations in `hyperii-crypto` use pinned crates from `crates.io` (zero hand-rolled cryptographic math):

- `blake3` — Hashing, keyed MAC, KDF, and domain-separated Merkle trees
- `ed25519-dalek` — RFC 8032 Ed25519 strict signature verification (`DomainContext`)
- `x25519-dalek` — RFC 7748 X25519 Elliptic Curve Diffie-Hellman
- `x-wing` (`ml-kem` + `x25519-dalek`) — Hybrid Post-Quantum KEM (`X25519` + FIPS 203 `ML-KEM-768`; see [`SECURITY.md`](SECURITY.md) regarding pending independent PQ crate audit)
- `chacha20poly1305` & `aes-gcm` — RFC 8439 `ChaCha20-Poly1305` and NIST SP 800-38D `AES-256-GCM` AEAD
- `zeroize` (`ZeroizeOnDrop`) & `subtle` (`ConstantTimeEq`) — Secret erasure and timing-safe comparisons
- `bech32` — BIP-350 `hgei1...` encoding and checksum verification
- `rand_core` & `getrandom` (`wasm_js`) — OS and WebCrypto CSPRNG across native and `wasm32` targets

---

## 4. Polyglot SDKs & Deployment Assets

- **C99 / C++ (`sdks/c-cpp/`):** Header [`crates/hyperii-ffi/include/hyperii_v3.h`](crates/hyperii-ffi/include/hyperii_v3.h) + C99 ABI test harness (`test_c_abi.c`).
- **TypeScript / Node.js (`sdks/typescript/`):** Zero-copy buffer bindings and test suite (`test.mjs`).
- **Python 3 (`sdks/python/`):** `ctypes` native bindings and test suite (`test_sdk.py`).
- **.NET / C# (`sdks/dotnet/`):** `SafeHandle` zero-copy SDK (`HyperII.Sdk.csproj`).
- **WebAssembly (`crates/hyperii-wasm/`):** Browser & edge runtime compiling to `wasm32-unknown-unknown`.
- **Contracts (`specs/contracts/`):** Reference `.hcs` contracts (`commerce_and_agent.hcs`, `mesh_iot_telemetry.hcs`, `financial_settlement.hcs`).
- **Containers & K8s (`deploy/`):** Multi-stage distroless OCI `Dockerfile`, hardened Kubernetes manifests, and OpenTelemetry pipeline configs.

---

## 5. Quickstart & Verification Commands

### Build, Lint & Test
```bash
# Strict static analysis (0 warnings)
cargo clippy --workspace --all-targets -- -D warnings

# Full workspace unit & integration test suite (all 11 crates)
cargo test --workspace --all-targets

# Verify browser WebAssembly target compilation (wasm32-unknown-unknown)
cargo check -p hyperii-wasm --target wasm32-unknown-unknown
```

### Normative Conformance, End-to-End Sockets & Chaos Simulator
```bash
# Run all 57 IETF draft-hyperii-core-protocol-03 conformance gates (CONF-001..CONF-057)
cargo run --release --bin hyperii -- certify

# Run 7-layer live OS UDP loopback session (X-Wing + MAHE + HNX AEAD + HES + FLIP + BADP + HITL)
cargo run --release --example end_to_end_session

# Run deterministic chaos simulator (bit-identical per seed)
cargo run --release --bin hyperii -- sim 42 5000

# Launch the interactive Tactical FUI Studio & HTTP/WS Bridge Gateway
cargo run --release --bin hyperii -- studio 127.0.0.1:8080
```

### Full 9-Gate Enterprise Verification Suite
- **Windows (PowerShell):** `powershell -ExecutionPolicy Bypass -File scripts/verify-all.ps1`
- **Linux / macOS (Bash):** `./scripts/verify-all.sh`

---

## 6. Security, Audits & Governance

- **Security Policy & Crypto Audit Posture:** [`SECURITY.md`](SECURITY.md)
- **Threat Model (STRIDE & ADR-301..322):** [`audits/THREAT_MODEL_STRIDE.md`](audits/THREAT_MODEL_STRIDE.md)
- **Forensic Audit & Verification Reports:** [`audits/PHASE1_FORENSIC_AUDIT.md`](audits/PHASE1_FORENSIC_AUDIT.md), [`audits/FINAL_VERIFICATION_REPORT.md`](audits/FINAL_VERIFICATION_REPORT.md)
- **Architecture Decision Records:** [`specs/adr/ADR-INDEX.md`](specs/adr/ADR-INDEX.md)
- **Changelog:** [`CHANGELOG.md`](CHANGELOG.md)
- **Historical Archive:** Prior 400-stage exploratory research history is preserved on git branch `archive/pre-v3-final-audit`.
