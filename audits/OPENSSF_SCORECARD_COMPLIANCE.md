# OpenSSF Best Practices, SLSA Level 3 & CNSA 2.0 Compliance Matrix

| Compliance Framework | Requirement | HyperII v3.0 Implementation Artifact | Status |
| :--- | :--- | :--- | :--- |
| **Memory Safety (CISA / NSA Guidelines)** | Eliminate memory-unsafe code in network parsers and cryptographic state machines | `#![forbid(unsafe_code)]` enforced in `hyperii-crypto`, `hyperii-hes`, `hyperii-hnx`, `hyperii-hds-hnr`, `hyperii-hcs`, `hyperii-bridge`, `hyperii-sim`, `hyperii-xdp`, `hyperii-wasm`, and `hyperii-cli` | **Verified** |
| **CNSA 2.0 / NIST Post-Quantum Readiness** | Hybrid Post-Quantum Key Encapsulation protecting against Harvest-Now-Decrypt-Later | `X-Wing` (`ML-KEM` Module-LWE + RFC 7748 `X25519`) hybrid KEM (`hyperii_crypto::XWingKeyPair`), RFC 8439 `ChaCha20-Poly1305` AEAD, + `MAHE` per-chunk `Bao` verification | **Verified** |
| **Formal Verification & BFT Consensus** | Machine-checked symbolic security, state-machine proofs & Byzantine consensus | Tamarin (`specs/tamarin/noise_xx_ik_xwing_v3.spthy`), TLA+ (`specs/tlaplus/HNX_FLIP_CPCP_v3.tla`), Kani (`specs/kani/harnesses.rs`), and FROST-BFT (`hyperii bft`) | **Verified** |
| **Supply-Chain Integrity (SLSA v1.0)** | Zero external network crate dependencies in core + `cargo-deny` + GitHub Artifact Attestation | `deny.toml`, `rust-toolchain.toml`, `.github/workflows/release-slsa.yml` | **Verified** |
| **Deterministic Chaos Testing** | Reproducible seeded simulation of network faults, rollbacks, and forged packets | `crates/hyperii-sim` (`hyperii sim 42 5000`) | **Verified** |
