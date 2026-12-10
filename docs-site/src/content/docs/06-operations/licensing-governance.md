---
title: Licensing & Governance
description: Dual Apache-2.0 OR MIT open-source licensing and contribution governance for HyperII v3.0.
---

## Dual License (`Apache-2.0 OR MIT`)

All HyperII Rust crates (`hyperii` and its workspace member crates), the `@hyperii/client` WebAssembly/TypeScript SDK, container definitions, and documentation are dual-licensed under your choice of:

- **Apache License, Version 2.0** (`LICENSE-APACHE`)
- **MIT License** (`LICENSE-MIT`)

This dual-license model matches the standard Rust ecosystem convention, offering explicit patent grants under Apache-2.0 alongside maximal permissive compatibility under MIT.

## Contribution Standard

All contributions to `hyperii-protocol/hyperii` are intentionally submitted for inclusion under the dual `Apache-2.0 OR MIT` license without additional terms or conditions, per Clause 5 of the Apache-2.0 license.

### Pull Request Quality Gates

Before merging to `main`, every change must pass:
1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets --all-features -- -D warnings`
3. `cargo test --workspace --release --locked`
4. `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features`
5. `@hyperii/client` WASM + TypeScript build and test suite
6. `docs-site` Astro Starlight clean production build
7. Zero `unsafe` code added to protocol crates (`#![forbid(unsafe_code)]`)
