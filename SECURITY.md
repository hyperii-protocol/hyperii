# Security Policy & Coordinated Vulnerability Disclosure (CVD)

## 1. Supported Versions

| Version | Status | Cryptographic Suite | Memory Safety Guarantee |
| :--- | :--- | :--- | :--- |
| **`3.0.x` (`3.0.0-rc.1` / `v3.0.0`)** | **Supported (Normative)** | `X-Wing` (`ML-KEM-768` + `X25519`), `ChaCha20-Poly1305` (RFC 8439), `Ed25519`, `Tree-KES`, `BLAKE3` | `#![forbid(unsafe_code)]` across protocol, facade, and CLI crates |
| `2.0.x` | Deprecated (Draft) | Pre-unification draft | Superseded by `3.0.0` |
| `1.0.x` | Unsupported | Initial research prototype | Superseded by `3.0.0` |

## 2. Cryptographic Dependencies & Audit Posture

`hyperii-crypto` delegates all cryptographic primitives to vetted Rust crates pinned in `Cargo.lock` (zero hand-rolled cryptographic primitives):

| Primitive | Crate | Audit Status |
| :--- | :--- | :--- |
| Hashing, MAC & KDF (`BLAKE3`) | `blake3` | Publicly audited reference implementation |
| Asymmetric Signatures (`Ed25519`) | `ed25519-dalek` (`curve25519-dalek`) | Independently audited (Quarkslab) |
| Classical Key Agreement (`X25519`) | `x25519-dalek` (`curve25519-dalek`) | Independently audited (Quarkslab) |
| AEAD Encryption (`ChaCha20-Poly1305`, `AES-256-GCM`) | `chacha20poly1305`, `aes-gcm` (RustCrypto) | Independently audited (NCC Group) |
| Constant-Time & Secret Zeroization | `subtle`, `zeroize` (`ZeroizeOnDrop`) | Independently audited / RustCrypto standard |
| Bech32m (`BIP-350` `hgei1...`) | `bech32` (rust-bitcoin) | Production standard |
| Hybrid Post-Quantum KEM (`X-Wing` = `X25519` + FIPS 203 `ML-KEM-768`) | `x-wing` (`ml-kem`, RustCrypto) | **Independent third-party audit pending** — `x-wing` and `ml-kem` are RustCrypto post-quantum crates whose independent security audit is still pending; hybrid construction with audited `x25519-dalek` preserves classical 128-bit IND-CCA2 security even if a bug is discovered in `ml-kem`. |

## 3. Memory Safety & Cryptographic Boundary Invariants

1. **Zero Unsafe Code in Protocol Core:** All protocol parsers, cryptographic engines, wire codecs, mesh routers, hardware offload filters, WASM micro-kernels, and contract compilers (`hyperii-crypto`, `hyperii-hes`, `hyperii-hnx`, `hyperii-hds-hnr`, `hyperii-hcs`, `hyperii-bridge`, `hyperii-sim`, `hyperii-xdp`, `hyperii-wasm`, `hyperii-cli`) enforce `#![forbid(unsafe_code)]` at the crate root.
2. **Isolated C-ABI Boundary:** Only `hyperii-ffi` contains `unsafe` blocks, strictly restricted to `#[repr(C)]` pointer validation, `UnsafeCell` lock-free slab slots (`ADR-312`), transactional poison-latch guards (`ADR-313`), and `std::panic::catch_unwind` FFI boundary protection.
3. **Domain-Separated Key Derivation:** Every cryptographic hash, MAC, signature, and KDF invocation in HyperII v3.0 uses an explicit ASCII domain-separation context string (`ADR-301`, `ADR-304`).
4. **Monotonic Wire Verification:** All `HES-Aligned v3` zero-copy payloads are validated in $O(1)$ per field via `HesArenaVerifier` (`ADR-315`), preventing overlapping pointer DAG CPU amplification.

## 4. Reporting a Vulnerability

Please **DO NOT** open a public GitHub issue for suspected security vulnerabilities in cryptographic handshakes (`MAHE` / `Tree-KES`), wire framing (`HNX` / `HES`), or `hyperii-ffi` memory management.

- **Disclosure Channel:** Report privately via GitHub Private Vulnerability Reporting (`https://github.com/hyperii-protocol/hyperii/security/advisories/new` -> `Security -> Report a vulnerability`). Do not open public issues or pull requests for unpatched vulnerabilities.
- **Acknowledgement SLA:** Within **24 hours**.
- **Triage & Reproduction SLA:** Within **72 hours** (including a deterministic reproduction test case in `hyperii-sim` or `fuzz/`).
- **Patch & CVE Issuance SLA:** Within **14 days** for Critical/High severity issues.
