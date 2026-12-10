# HyperII v3.0 — AI Coding Agent Instructions (`AGENTS.md`)

This repository (`hyperii-protocol/hyperii`) contains the **HyperII v3.0** Unified Identity-First, Post-Quantum, Capability-Secured Binary Communication Architecture:
- **Rust Workspace (12 crates, MSRV `1.93`, dual `Apache-2.0 OR MIT`):** unified facade crate `crates/hyperii` (`cargo add hyperii`) plus core protocol, crypto, framing, routing, contract, FFI, WASM, bridge, simulation, XDP, and CLI crates.
- **Browser WASM & TypeScript SDK:** `packages/client` (`@hyperii/client`).
- **Enterprise Documentation Site:** `docs-site/` (Astro Starlight, deployed to Cloudflare Pages).

## Non-Negotiable Engineering Invariants

1. **Priority Order:** `#1 Stability -> #2 Quality -> #3 Uniqueness`.
2. **Memory Safety (`#![forbid(unsafe_code)]`):** Never introduce `unsafe` code into protocol crates (`hyperii`, `hyperii-crypto`, `hyperii-hes`, `hyperii-hnx`, `hyperii-hds-hnr`, `hyperii-hcs`, `hyperii-bridge`, `hyperii-sim`, `hyperii-wasm`, `hyperii-cli`). `unsafe` is strictly confined to `hyperii-ffi` and `hyperii-xdp`.
3. **Never Weaken the Five-Layer Defense Model:**
   - **Layer 1:** X-Wing (`ML-KEM-768 + X25519`) + `ChaCha20-Poly1305` AEAD (`32 B` total overhead: `16 B` header + `16 B` Poly1305 tag) -> `AEAD_TAG_FAIL`.
   - **Layer 2:** 64-packet anti-replay window (`REPLAY_DROPPED`) + BLAKE3 FLIP fenced lease idempotency (`FLIP_DEDUPLICATED`).
   - **Layer 3:** HES-Aligned v3 zero-copy framing + 4-Tier CPCP (`P0`..`P3`).
   - **Layer 4:** `HgeiV3` holder-of-key `HCapTokenV3` (`HCAP_HOLDER_MISMATCH`) + offline WASM attenuation + `512 B` CCBF revocation (`HCAP_REVOKED_CCBF`).
   - **Layer 5:** Wire `Tainted<T>` provenance barrier (`0x05`) + parameter-committed Ed25519 Human Enclave (`0x04`).
4. **Zero Secret Handling:** Never read, print, hardcode, or commit `.env` files, `*.key`/`*.pem` private keys, `crates.io` tokens, or `npm` tokens. Official releases use GitHub Actions OIDC Trusted Publishing exclusively (`.github/workflows/release.yml`).
5. **Exact Multi-Artifact Version Parity:** Keep `[workspace.package].version`, all internal `version = "=X.Y.Z"` crate pins, `crates/hyperii/src/lib.rs`, and `packages/client/package.json` strictly identical.

## Topological Rust Publish Order (12 Crates)

1. `hyperii-hes`
2. `hyperii-crypto`
3. `hyperii-hnx`
4. `hyperii-xdp`
5. `hyperii-hds-hnr`
6. `hyperii-hcs`
7. `hyperii-ffi`
8. `hyperii-bridge`
9. `hyperii-wasm`
10. `hyperii-sim`
11. `hyperii-cli`
12. `hyperii`

## Universal Project Scaffolder (Opt-In Only)

- Rust CLI: `hyperii init [dir] [--preset web-app|api-service|tool-cli|ai-agent] [--dry-run] [--force]` (embedded from `crates/hyperii-cli/templates/universal/`).
- npm SDK CLI: `npx @hyperii/client init [dir] [--preset ...]` or `npx hyperii-init ...` (packaged from `packages/client/templates/universal/`).
- Keep `crates/hyperii-cli/templates/universal/` and `packages/client/templates/universal/` 100% byte-identical (enforced by `packages/client/tests/scaffold.test.ts`). Never add `postinstall` or `build.rs` file mutations.

## Mandatory Verification Commands

```bash
# Rust workspace (zero warnings, zero broken rustdoc links)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --release --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features

# Browser WASM & TypeScript SDK (@hyperii/client)
cargo build --release --target wasm32-unknown-unknown -p hyperii-wasm --locked
wasm-bindgen --target bundler --out-dir packages/client/wasm target/wasm32-unknown-unknown/release/hyperii_wasm.wasm
cd packages/client && npm ci && npm run build && npm test && npm pack --dry-run

# Astro Starlight Documentation Site
cd docs-site && npm ci && npm run build
```

## Machine-Readable Documentation Index

See `docs-site/public/llms.txt` (published at `/llms.txt`) for the complete Diátaxis index of architecture, quickstarts, guides, wire specifications, error codes, runbooks, and agent recipes.
