# Changelog

All notable changes to the HyperII Protocol Specification and Reference Implementation are documented in this file.
This project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [3.0.0-FINAL] - 2026-11-03

### Added
- **Unified 9-Crate `#![forbid(unsafe_code)]` Rust Workspace:** `hyperii-crypto`, `hyperii-hes`, `hyperii-hnx`, `hyperii-hds-hnr`, `hyperii-hcs`, `hyperii-ffi`, `hyperii-bridge`, `hyperii-sim`, and `hyperii-cli`.
- **Cryptographic Identity & Post-Quantum Handshake (`hyperii-crypto`):** Pure 256-bit (32B) `HgeiV3` (`ADR-002`), 9-context BLAKE3 KDF (`ADR-301`), `Tree-KES` Forward-Secure Signing (`ADR-302`), 172B `KelStateCheckpoint` (`ADR-304`), `X-Wing` + `MAHE` Per-Chunk `Bao` Merkle Proof (`ADR-003`), Hardware `VM-GenID` Ratchet (`ADR-303`), `HCAP` + `CCBF` (`ADR-013`), and Keyed BLAKE3 Trace Forking (`ADR-319`).
- **Zero-Copy Poly-Modal Wire Codec (`hyperii-hes`):** `HesArenaVerifier` $O(1)$ monotonic forward-only cursor (`ADR-315`), `HesStructView` 64-bit `presence_mask` (`ADR-316`), and 64B cache-line aligned SoA `verify_soa_column` (`ADR-317`).
- **Unified Transport & Multiplexing (`hyperii-hnx`):** 16B `HnxShortHeaderV3` (+ 16B AEAD tag = 32B total overhead, `ADR-005`), Per-Path Packet Number Spaces (`Path_ID: u8`, `ADR-309`), 4-Pool `CPCP` (`P0..P3`, `ADR-311`), `FLIP` monotonic lease fencing (`ADR-310`), Dual-Clock Envelope (`remaining_budget_us` + `causal_hlc`, `ADR-320`), and `HCache` (`ADR-012`).
- **Proximity & Mesh Routing (`hyperii-hds-hnr`):** BLE 5.4 `PAwR` slot assignment (`ADR-306`), RFC 5780 NAT strategy matrix (`ADR-307`), 1 KiB `DrrRelayScheduler` (`ADR-308`), and `GP-GFR` routing with 64-bit `EdgeBloomTrail` (`ADR-305`).
- **Contract Compiler & AI Safety (`hyperii-hcs`):** `BADP` topological DAG verifier (`ADR-318`), `Tainted<T>` prompt-injection guard + dual-signature `HITL` gate (`ADR-014`).
- **Universal C-ABI (`hyperii-ffi`):** Global `LockFreeSlabPool`, decoupled `hyperii_arc_buf_t`, 1-arg `hyperii_arc_buf_release`, and 3-arg `hyperii_arc_buf_napi_finalizer` (`ADR-312`).
- **Polyglot SDKs, Formal Proofs & Fuzzing Suite:** C99/C++20, TypeScript/Node.js, Python 3.13, .NET 9, Go, Java Panama, Swift, Tamarin Prover, TLA+, Kani, and `libFuzzer` targets.
