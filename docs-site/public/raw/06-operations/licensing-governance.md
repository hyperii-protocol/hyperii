---
source_url: "https://hyperii.pages.dev/06-operations/licensing-governance/"
markdown_url: "https://hyperii.pages.dev/raw/06-operations/licensing-governance.md"
title: "Licensing & Governance"
section: "Operations & Governance"
version: "3.0.0"
description: "Dual Apache-2.0 OR MIT open-source licensing, OpenSSF governance model, contribution rules, and version maintenance policy for HyperII v3.0.0."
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

## Repository Governance Documents

- [`CONTRIBUTING.md`](https://github.com/hyperii-protocol/hyperii/blob/main/CONTRIBUTING.md) — Environment setup, Conventional Commits, and pre-PR gates
- [`GOVERNANCE.md`](https://github.com/hyperii-protocol/hyperii/blob/main/GOVERNANCE.md) — Maintainer governance, RFC process, and SemVer stability contract
- [`MAINTAINERS.md`](https://github.com/hyperii-protocol/hyperii/blob/main/MAINTAINERS.md) — Core maintainers and subsystem ownership
- [`ROADMAP.md`](https://github.com/hyperii-protocol/hyperii/blob/main/ROADMAP.md) — Post-GA LTS maintenance and `v3.x` horizon
- [`CODE_OF_CONDUCT.md`](https://github.com/hyperii-protocol/hyperii/blob/main/CODE_OF_CONDUCT.md) — Contributor Covenant v2.1
- [`SUPPORT.md`](https://github.com/hyperii-protocol/hyperii/blob/main/SUPPORT.md) — Support channels and issue routing
- [`CITATION.cff`](https://github.com/hyperii-protocol/hyperii/blob/main/CITATION.cff) — Academic and industry citation metadata
