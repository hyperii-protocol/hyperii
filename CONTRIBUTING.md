# Contributing to HyperII

Thank you for your interest in contributing to **HyperII v3.0** (`hyperii-protocol/hyperii`). HyperII is a security-critical, post-quantum, zero-copy communication protocol and multi-language SDK; every change is evaluated against our strict engineering priority order:

**`#1 Stability -> #2 Quality -> #3 Uniqueness`**

---

## 1. Local Development Environment

### Required Toolchains
- **Rust:** Stable toolchain meeting verified MSRV **`1.93`** (`rust-toolchain.toml`), plus `rustfmt`, `clippy`, and target `wasm32-unknown-unknown`:
  ```bash
  rustup component add rustfmt clippy
  rustup target add wasm32-unknown-unknown
  ```
- **Node.js & npm:** **Node.js `24`** (or `>= 20.0.0`) with npm `>= 11.5.1` for `@hyperii/client` and `docs-site/`.
- **`wasm-bindgen-cli`:** Must match the exact `wasm-bindgen` version pinned in `Cargo.lock` when rebuilding browser WASM bindings.

---

## 2. Non-Negotiable Engineering Rules

1. **Memory Safety (`#![forbid(unsafe_code)]`):** Never introduce `unsafe` code into protocol crates (`hyperii`, `hyperii-hes`, `hyperii-crypto`, `hyperii-hnx`, `hyperii-hds-hnr`, `hyperii-hcs`, `hyperii-bridge`, `hyperii-sim`, `hyperii-cli`, `hyperii-xdp`). `unsafe` is strictly isolated to the C-ABI boundary (`hyperii-ffi`) and generated `wasm-bindgen` glue (`hyperii-wasm`).
2. **Preserve the Five-Layer Defense Model:** Never weaken X-Wing + RFC 8439 ChaCha20-Poly1305 AEAD (`AEAD_TAG_FAIL`), the 64-packet anti-replay window (`REPLAY_DROPPED`), BLAKE3 FLIP fencing (`FLIP_DEDUPLICATED`), `HgeiV3` holder-of-key `HCapTokenV3` (`HCAP_HOLDER_MISMATCH`), `512 B` CCBF revocation (`HCAP_REVOKED_CCBF`), wire `Tainted<T>` (`0x05`), or parameter-committed Ed25519 Human Enclave gates (`0x04`).
3. **Wire & SemVer Compatibility:** Wire headers (`16 B` HNX Short Header, `32 B` `HgeiV3`, `HES-Aligned v3`), error codes, and C-ABI v3 are frozen for the `3.x` series. Breaking wire or `.hcs` schema changes require an approved RFC/ADR before implementation (see [`GOVERNANCE.md`](GOVERNANCE.md)).
4. **Universal Template Parity:** If you modify starter template files, keep `crates/hyperii-cli/templates/universal/` and `packages/client/templates/universal/` 100% byte-identical (verified automatically by `packages/client/tests/scaffold.test.ts`). Never add `postinstall` or `build.rs` install-time file mutations.
5. **Zero Secret Handling:** Never commit `.env` files, private keys (`*.key`, `*.pem`), or registry tokens.

---

## 3. Mandatory Pre-PR Verification Gate

Run these commands locally before opening a Pull Request:

```bash
# 1. Rust formatting, strict Clippy, release test suite, and rustdoc
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --release --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked

# 2. Golden Conformance Vectors (TV-1..TV-4) & Deterministic Chaos Simulation
cargo run --release --bin hyperii --locked -- verify-vectors
cargo run --release --bin hyperii --locked -- sim 42 5000

# 3. Browser WASM & @hyperii/client SDK (including Rust <-> npm template parity)
cargo build --release --target wasm32-unknown-unknown -p hyperii-wasm --locked
wasm-bindgen --target bundler --out-dir packages/client/wasm target/wasm32-unknown-unknown/release/hyperii_wasm.wasm
cd packages/client && npm ci && npm run build && npm test && npm pack --dry-run

# 4. Astro Starlight Documentation Site
cd ../docs-site && npm ci && npm run build
```

When touching `crates/hyperii-ffi` or wire headers, also run the polyglot SDK suites (`node sdks/typescript/test.mjs` and `python3 sdks/python/test_sdk.py`).

---

## 4. Commit Conventions & Pull Request Lifecycle

- **Conventional Commits:** Prefix commit messages with `feat:`, `fix:`, `perf:`, `docs:`, `refactor:`, `test:`, `chore:`, or `security:` (e.g., `fix(hnx): reject stale FLIP lease epoch`).
- **Developer Certificate of Origin (DCO 1.1):** Sign off commits with `git commit -s` (`Signed-off-by: Name <email>`) certifying your contribution is submitted under the dual `Apache-2.0 OR MIT` license.
- **PR Checklist:** Fill out `.github/PULL_REQUEST_TEMPLATE.md` completely, link the motivating issue or RFC, and update `CHANGELOG.md` under `[Unreleased]` for user-visible changes.
- **Security Issues:** **Never** open a public issue or PR for a suspected vulnerability. Follow [`SECURITY.md`](SECURITY.md) for Private Vulnerability Reporting.

---

## 5. Code of Conduct

All contributors and maintainers must adhere to the [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) (Contributor Covenant v2.1).
