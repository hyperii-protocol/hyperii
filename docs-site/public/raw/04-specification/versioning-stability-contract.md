---
source_url: "https://hyperii.pages.dev/04-specification/versioning-stability-contract/"
markdown_url: "https://hyperii.pages.dev/raw/04-specification/versioning-stability-contract.md"
title: "Versioning & Stability Contract"
section: "Protocol Specification"
version: "3.0.0"
description: "Semantic Versioning, wire-compatibility policy, MSRV guarantee, and release provenance standards for HyperII crates, npm packages, and OCI images."
---

HyperII adheres strictly to **Semantic Versioning 2.0.0** synchronized across all release artifacts.

## Synchronized Multi-Artifact Versioning

Every Git release tag `vX.Y.Z` (or prerelease `vX.Y.Z-rc.N`) enforces **exact version parity** in CI across:

1. All 12 Rust crates in `[workspace.package]` (`hyperii`, `hyperii-crypto`, `hyperii-hes`, `hyperii-hnx`, `hyperii-hds-hnr`, `hyperii-hcs`, `hyperii-ffi`, `hyperii-bridge`, `hyperii-wasm`, `hyperii-sim`, `hyperii-cli`, `hyperii-xdp`)
2. The browser WASM & TypeScript SDK (`@hyperii/client`)
3. The distroless OCI container image (`ghcr.io/hyperii-protocol/hyperii-server:vX.Y.Z`)

If any manifest disagrees with the Git tag, `.github/workflows/release.yml` aborts before publishing any artifact.

## Wire Compatibility & Deprecation Policy

- **Major (`3.x` -> `4.x`):** Permitted to introduce incompatible wire header versions or mandatory cryptographic suite transitions.
- **Minor (`3.0` -> `3.1`):** Strictly additive opcodes, optional contract fields, and backward-compatible feature flags.
- **Patch (`3.0.0` -> `3.0.1`):** Security fixes, performance optimizations, and bug fixes with zero breaking API or wire changes.
- **Pre-releases (`X.Y.Z-rc.N`):** Published to npm under the `next` dist-tag and marked as GitHub Pre-releases while final OIDC & external-consumer soak checks complete.

## Minimum Supported Rust Version (MSRV)

- **Verified MSRV:** **Rust `1.93`** (enforced via `rust-version = "1.93"` in `Cargo.toml` and verified with `cargo clippy --workspace --all-targets --all-features -- -D warnings`).
- Bumping MSRV is treated as a deliberate minor-version change documented in `CHANGELOG.md`.

## Zero-Trust Supply-Chain Provenance

All post-bootstrap releases are published exclusively via **GitHub Actions OIDC Trusted Publishing** (zero long-lived `crates.io` or `npm` tokens stored in secrets) with **npm SLSA provenance attestations** and GitHub `release` environment approval gates.
