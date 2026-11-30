# Security Policy & Coordinated Vulnerability Disclosure (CVD)

## 1. Supported Versions

| Version | Status | Cryptographic Suite | Memory Safety Guarantee |
| :--- | :--- | :--- | :--- |
| **`3.0.x` (`v3.0.0-FINAL`)** | **Supported (Normative)** | `X-Wing` (`ML-KEM-768` + `X25519`), `ChaCha20-Poly1305` (RFC 8439), `Ed25519`, `Tree-KES`, `BLAKE3` | `#![forbid(unsafe_code)]` across all 10 protocol & CLI crates |
| `2.0.x` | Deprecated (Draft) | Pre-unification draft | Superseded by `3.0.0` |
| `1.0.x` | Unsupported | Initial research prototype | Superseded by `3.0.0` |

## 2. Memory Safety & Cryptographic Boundary Invariants

1. **Zero Unsafe Code in Protocol Core:** All protocol parsers, cryptographic engines, wire codecs, mesh routers, hardware offload filters, WASM micro-kernels, and contract compilers (`hyperii-crypto`, `hyperii-hes`, `hyperii-hnx`, `hyperii-hds-hnr`, `hyperii-hcs`, `hyperii-bridge`, `hyperii-sim`, `hyperii-xdp`, `hyperii-wasm`, `hyperii-cli`) enforce `#![forbid(unsafe_code)]` at the crate root.
2. **Isolated C-ABI Boundary:** Only `hyperii-ffi` contains `unsafe` blocks, strictly restricted to `#[repr(C)]` pointer validation, `UnsafeCell` lock-free slab slots (`ADR-312`), transactional poison-latch guards (`ADR-313`), and `std::panic::catch_unwind` FFI boundary protection.
3. **Domain-Separated Key Derivation:** Every cryptographic hash, MAC, signature, and KDF invocation in HyperII v3.0 uses an explicit ASCII domain-separation context string (`ADR-301`).
4. **Monotonic Wire Verification:** All `HES-Aligned v3` zero-copy payloads are validated in $O(1)$ per field via `HesArenaVerifier` (`ADR-315`), preventing overlapping pointer DAG CPU amplification.

## 3. Reporting a Vulnerability

Please **DO NOT** open a public GitHub issue for suspected security vulnerabilities in cryptographic handshakes (`MAHE` / `Tree-KES`), wire framing (`HNX` / `HES`), or `hyperii-ffi` memory management.

- **Disclosure Channel:** Report privately via GitHub Security Advisories (`Security -> Report a vulnerability`) or encrypted email to the HyperII Security Response Team.
- **Acknowledgement SLA:** Within **24 hours**.
- **Triage & Reproduction SLA:** Within **72 hours** (including a deterministic reproduction test case in `hyperii-sim` or `fuzz/`).
- **Patch & CVE Issuance SLA:** Within **14 days** for Critical/High severity issues.
