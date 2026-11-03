# Contributing to HyperII v3.0

Thank you for contributing to the **HyperII Unified Identity-First Communication Architecture**. Because HyperII is designed as a mission-critical protocol and API substrate, all contributions must adhere to strict formal, cryptographic, and engineering standards.

## 1. Developer Certificate of Origin (DCO 1.1)

Every commit must include a `Signed-off-by` trailer (`git commit -s`) certifying that you have the right to submit the contribution under the project's dual `Apache-2.0 OR MIT` license.

## 2. Engineering & Safety Gates

Before submitting a Pull Request, verify that all of the following pass locally:

1. **`#![forbid(unsafe_code)]` Enforcement:** No `unsafe` code is permitted in any crate outside `crates/hyperii-ffi`.
2. **Zero Compiler Warnings:** `cargo test --workspace` must pass with `-D warnings`.
3. **Golden Vector Conformance:** `cargo run --release --bin hyperii -- verify-vectors` must pass `TV-1..TV-4` byte-for-byte.
4. **Deterministic Chaos Simulation:** `cargo run --release --bin hyperii -- sim 42 5000` must complete with `All Safety Invariants Held: true`.
5. **Polyglot C-ABI Verification:** Run the C99 (`sdks/c-cpp/test_c_abi.c`), TypeScript (`sdks/typescript/test.mjs`), and Python 3.13 (`sdks/python/test_sdk.py`) test suites whenever `hyperii-ffi` or wire headers are touched.

## 3. Architectural Decision Records (ADR Process)

Any change to the wire format (`HES` / `HNX`), cryptographic key schedule (`HGEI` / `Tree-KES` / `MAHE`), or C-ABI header (`include/hyperii_v3.h`) requires:
- A new or updated ADR entry in `specs/adr/ADR-INDEX.md`.
- Updates to the formal Tamarin (`specs/tamarin/`) or TLA+ (`specs/tlaplus/`) model if state transitions or security properties are modified.
- A corresponding Golden Conformance Test Vector in `specs/wire-vectors/golden_vectors_v3.json`.
