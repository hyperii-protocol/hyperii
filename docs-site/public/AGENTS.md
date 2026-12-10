# HyperII v3.0 — AI Coding Agent Instructions (`AGENTS.md`)

Repository: `https://github.com/hyperii-protocol/hyperii`
License: Dual `Apache-2.0 OR MIT`
Rust Facade Crate: `hyperii` (`cargo add hyperii`, MSRV `1.93`)
Browser WASM & TypeScript SDK: `@hyperii/client` (`npm install @hyperii/client`)
Container Image: `ghcr.io/hyperii-protocol/hyperii-server`

## Non-Negotiable Engineering Invariants

1. Enforce `#![forbid(unsafe_code)]` across all protocol crates (`unsafe` is restricted strictly to `hyperii-ffi` and `hyperii-xdp`).
2. Never bypass or weaken HyperII's Five-Layer Defense Model:
   - Layer 1: X-Wing (`ML-KEM-768 + X25519`) + `ChaCha20-Poly1305` AEAD (`16 B` header + `16 B` tag = `32 B` overhead) -> `AEAD_TAG_FAIL`.
   - Layer 2: 64-packet anti-replay window (`REPLAY_DROPPED`) + BLAKE3 FLIP lease fencing (`FLIP_DEDUPLICATED`).
   - Layer 3: HES-Aligned v3 zero-copy framing + 4-Tier CPCP priority lanes (`P0`..`P3`).
   - Layer 4: `HgeiV3` holder-of-key `HCapTokenV3` (`HCAP_HOLDER_MISMATCH`) + offline WASM attenuation + `512 B` CCBF revocation (`HCAP_REVOKED_CCBF`).
   - Layer 5: Wire `Tainted<T>` barrier (`0x05`) + parameter-committed Ed25519 Human Enclave (`0x04`).
3. Never hardcode, print, or commit secrets, private keys, or registry tokens. Releases use GitHub Actions OIDC Trusted Publishing exclusively.
4. Keep version numbers strictly synchronized across `Cargo.toml`, internal `=X.Y.Z` crate pins, `crates/hyperii/src/lib.rs`, and `packages/client/package.json`.

## Opt-In Project Scaffolding

- Rust: `hyperii init [dir] --preset web-app|api-service|tool-cli|ai-agent [--dry-run] [--force]`
- JS / TypeScript: `npx @hyperii/client init [dir] --preset web-app|api-service|tool-cli|ai-agent [--dry-run] [--force]`
- Never add `postinstall` or `build.rs` mutations; keep `[HYPERII-CORE]` wire-safety sections intact when customizing scaffolded repos.

## Verification Gates

- Rust: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --release --locked`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features`.
- TypeScript / WASM: `cd packages/client && npm ci && npm run build && npm test && npm pack --dry-run`.
- Docs: `cd docs-site && npm ci && npm run build`.

See `/llms.txt` for the complete documentation index.
