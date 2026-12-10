# Changelog

All notable changes to the HyperII v3.0 Protocol Specification and Reference Implementation are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Documentation & OpenSSF Governance
- Upgraded root `README.md`, `crates/hyperii/README.md`, and `packages/client/README.md` with live `v3.0.0` GA badges, architecture diagrams, unpinned quickstarts, 12-crate registry table, and SLSA Level 3 provenance verification commands.
- Added international OpenSSF / CNCF governance suite (`CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `GOVERNANCE.md`, `MAINTAINERS.md`, `SECURITY.md`, `SUPPORT.md`, `ROADMAP.md`, `CITATION.cff`).
- Added structured GitHub Issue Forms (`.github/ISSUE_TEMPLATE/`), upgraded `.github/PULL_REQUEST_TEMPLATE.md`, configured `.github/CODEOWNERS`, and enabled weekly grouped `.github/dependabot.yml` across Cargo, npm, GitHub Actions, and Docker.

## [3.0.0] - 2026-12-10

### Official General Availability (GA) Release
- **Multi-Artifact `3.0.0` GA Promotion:** Promoted all 12 Rust crates (`cargo add hyperii`), the Browser WASM & TypeScript SDK (`npm install @hyperii/client` under `latest` with SLSA Build Level 3 provenance), the universal 4-preset starter scaffolder (`hyperii init` & `npx @hyperii/client init`), the OCI server container (`ghcr.io/hyperii-protocol/hyperii-server:v3.0.0` and `:latest`), and the enterprise documentation portal (`https://hyperii.pages.dev/`) to official `3.0.0` GA.
- **Line-Rate XDP Hot-Path Consolidation (`crates/hyperii-xdp`):** Consolidated `XdpFilterEngine` routing state behind a single read-mostly `RwLock` with fast integer hashing and direct queue indexing (`75.41 Mpps`), and amortized per-queue ring locking and atomic counters across 64-packet bursts in `XdpBatchEngine` (`76.12 Mpps` / `13.14 ns/pkt`), passing 6/6 cross-platform conformance & polyglot SDK gates across Ubuntu, Windows, and macOS.
- **Zero-Trust OIDC Trusted Publishing End-to-End:** Verified 100% keyless OIDC Trusted Publishing across all 12 `crates.io` crates and `@hyperii/client` on `npmjs.com` (SLSA Provenance v1 + Rekor transparency log), zero static registry tokens, and Node 24 actions across all GitHub Actions workflows.

## [3.0.0-rc.4] - 2026-12-10

### Complete CI & Zero-Trust OIDC Hardening
- **All Workflows Upgraded to Node 24 Actions (`.github/workflows/*.yml`):** Upgraded `actions/checkout@v4` -> `actions/checkout@v6` across all 5 workflows, eliminating all Node 20 deprecation warnings.
- **Active `crates.io` Propagation Polling & npm OIDC Hardening (`.github/workflows/release.yml`):** Added 120s active API polling between published crates in `publish-crates`; added npm `>= 11.5.1` guard, blank-token `.npmrc` cleanup, and explicit `--registry https://registry.npmjs.org` in `publish-npm`.
- **Legacy CI & Supply-Chain Fixes:** Updated yanked `pin-project-lite 0.2.18 -> 0.2.19` in `Cargo.lock` (resolving `security-audit.yml` `cargo-deny` advisory failure), switched `ci-conformance.yml` to `--release --locked` (resolving Windows debug latency benchmark timeouts), and removed unused `[workspace.package].documentation` in `Cargo.toml` (zero Cargo manifest warnings).

## [3.0.0-rc.3] - 2026-12-10

### Zero-Warning OIDC Release Hardening
- **npm OIDC Trusted Publishing Fix (`.github/workflows/release.yml`):** Removed redundant `registry-url` from `actions/setup-node@v6` in `publish-npm` so no blank `_authToken=${NODE_AUTH_TOKEN}` entry blocks npm 11 native OIDC token exchange and SLSA provenance publication.
- **Clean CLI `bin` Normalization (`packages/client/package.json`):** Normalized `"bin"` paths to `"dist/cli.js"` (zero `npm warn publish` corrections, preserving both `hyperii-init` and `hyperii-client` executables).
- **Zero-Warning Crate Packaging (`Cargo.toml`):** Pointed `[workspace.package].homepage` to `https://hyperii.pages.dev` (eliminating `cargo::redundant_homepage` warnings across all 12 crates).

## [3.0.0-rc.2] - 2026-12-10

### Universal Starter Template Scaffolder, Enterprise Docs UI & OIDC Verification
- **Opt-In Universal Project Scaffolder (`hyperii init` & `npx @hyperii/client init`):** Added a self-contained, heavily-commented 4-preset starter template (`web-app`, `api-service`, `tool-cli`, `ai-agent`) embedded offline in `hyperii-cli` and mirrored byte-for-byte in `@hyperii/client` (enforced by Vitest parity tests), with `--dry-run`, atomic overwrite protection (`--force`), `TEMPLATE_NOTICE.md`, `hyperii.template.json`, and project-level `AGENTS.md` — zero `postinstall` or `build.rs` install-time mutations.
- **Enterprise Documentation Portal Overhaul (`docs-site/`):** Upgraded the Astro Starlight documentation site (`https://hyperii.pages.dev/`) with a 1:1 dual-theme Dark/Light design system (`80/80` matched CSS tokens), plain-English executive landing page, interactive `InstallBar`, 5-Layer Defense Explorer, `ErrorExplorer`, developer/AI utility toolbar, reading progress indicator, and `Universal Starter Template` guide.
- **Zero-Trust OIDC Release Pipeline (`3.0.0-rc.2`):** Synchronized all 12 Rust crates, `@hyperii/client`, and OCI container defaults for end-to-end GitHub Actions OIDC Trusted Publishing and npm SLSA Build Level 3 provenance verification.

## [3.0.0-rc.1] - 2026-12-10

### Release Packaging, Unified Facade Crate & Browser SDK Bootstrap
- **Unified `hyperii` Rust Facade Crate (`crates/hyperii`):** Added idiomatic top-level `hyperii` crate (`cargo add hyperii`) re-exporting `crypto`, `hes`, `hnx`, and optional feature-gated subsystems (`default = ["client", "server", "ai-safety"]`, `xdp`, `sim`, `full`) with zero unsafe code (`#![forbid(unsafe_code)]`).
- **Standardized `crates.io` Workspace Metadata (`Cargo.toml`, `crates/*/Cargo.toml`):** Standardized `[workspace.package]` metadata targeting `https://github.com/hyperii-protocol/hyperii`, verified MSRV `rust-version = "1.93"`, dual `Apache-2.0 OR MIT` licensing, strict exact internal version pins (`=3.0.0-rc.1`), and clean tarball exclusions.
- **Browser WASM + TypeScript SDK (`packages/client`, `@hyperii/client`):** Added modern ESM + TypeScript client wrapping `hyperii-wasm` (`wasm-bindgen` bundler target) with strict tarball whitelisting and SLSA provenance repository metadata.
- **Zero-Trust OIDC CI/Release & Documentation Infrastructure:** Added GitHub Actions CI and OIDC Trusted Publishing release workflows (`crates.io`, `npm`, `ghcr.io`) plus Astro Starlight enterprise documentation (`docs-site/`) and AI-agent coding guides (`AGENTS.md`, `llms.txt`).

## [3.0.0-FINAL] - 2026-11-30

### Real Audited Cryptographic Crates, Browser WASM & Forensic Thin-Waist Audit
- **Real Vetted Cryptographic Crates (`crates/hyperii-crypto`, `Cargo.toml`, `Cargo.lock`):** Replaced all hand-rolled cryptographic math in `hyperii-crypto` with pinned crates from `crates.io` (`blake3`, `ed25519-dalek`, `x25519-dalek`, `x-wing` (`ml-kem` FIPS 203 ML-KEM-768 + X25519), `chacha20poly1305`, `aes-gcm`, `zeroize`, `subtle`, `bech32`, `rand_core`, and `getrandom` with `wasm_js`).
- **Real Browser WebAssembly Bindings (`crates/hyperii-wasm`):** Exposed `#[wasm_bindgen] HyperIISession` with real `X-Wing` hybrid handshake, `HES-Aligned v3` binary framing, RFC 8439 `ChaCha20-Poly1305` AEAD sealing/opening with 64-packet anti-replay window, 4-pool `CPCP` priority tagging, and `FLIP` idempotency fencing.
- **Normative Conformance & Forensic Audit:** Verified `57/57` conformance checks (`CONF-001`..`CONF-057`), Golden Vectors `TV-1`..`TV-4`, deterministic chaos invariants, and C-ABI `catch_unwind` isolation.

[Unreleased]: https://github.com/hyperii-protocol/hyperii/compare/v3.0.0...HEAD
[3.0.0]: https://github.com/hyperii-protocol/hyperii/compare/v3.0.0-rc.4...v3.0.0
[3.0.0-rc.4]: https://github.com/hyperii-protocol/hyperii/compare/v3.0.0-rc.3...v3.0.0-rc.4
[3.0.0-rc.3]: https://github.com/hyperii-protocol/hyperii/compare/v3.0.0-rc.2...v3.0.0-rc.3
[3.0.0-rc.2]: https://github.com/hyperii-protocol/hyperii/releases/tag/v3.0.0-rc.2
[3.0.0-rc.1]: https://github.com/hyperii-protocol/hyperii/commits/main
[3.0.0-FINAL]: https://github.com/hyperii-protocol/hyperii/releases/tag/v3.0.0-FINAL
