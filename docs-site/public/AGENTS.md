# HyperII v3.1.0 GA — AI Coding Agent Instructions (`AGENTS.md`)

- **Repository:** `https://github.com/hyperii-protocol/hyperii`
- **Documentation Portal:** `https://hyperii.pages.dev/`
- **Release / Wire Compatibility:** `v3.1.0` GA (100% wire-compatible with HyperII v3.0 Protocol)
- **License:** Dual `Apache-2.0 OR MIT`
- **Rust Facade Crate:** `hyperii` (`cargo add hyperii`, 12 crates, MSRV `1.93`)
- **Browser WASM & TypeScript SDK:** `@hyperii/client` (`npm install @hyperii/client`, SLSA Level 3)
- **Windows Smart Installer (`.exe`, `asInvoker`):** `https://github.com/hyperii-protocol/hyperii/releases/download/v3.1.0/HyperII-Setup-v3.1.0-win-x64.exe`
- **Container Image:** `ghcr.io/hyperii-protocol/hyperii-server:v3.1.0`

## AI Agent Documentation Exploration Protocol (CORS Enabled)

1. **Official Cross-Agent Skill (`agentskills.io/v1`, 14 files):** Load `https://hyperii.pages.dev/skills/hyperii/SKILL.md` (or download the web-chat uploadable ZIP at `https://hyperii.pages.dev/skills/hyperii-skill.zip`), or install via `npx skills add hyperii-protocol/hyperii` / `hyperii skill install --target all` / `npx @hyperii/client skill install --target all` (supports `auto`, `agents`, `claude`, `cursor`, `codex`, `agy`, `gemini`, `windsurf`, `copilot`, `openclaw`, `all`, and `--global`).
2. **Structured Discovery:** Fetch `https://hyperii.pages.dev/ai-manifest.json` to discover all pages (`htmlUrl`, `markdownUrl`, `headings`), official downloads, quick install commands, skill URLs, and the `errorCodeIndex` (`0x04`, `0x05`, `AEAD_TAG_FAIL`, `FLIP_DEDUPLICATED`, `REPLAY_DROPPED`, `HCAP_HOLDER_MISMATCH`, `HCAP_REVOKED_CCBF`).
3. **Low-Token Per-Page Context:** Fetch clean Markdown directly from `https://hyperii.pages.dev/raw/<slug>.md` (also advertised on every HTML page via `<link rel="alternate" type="text/markdown">`).
4. **Full Corpus / Router:** Use `https://hyperii.pages.dev/llms.txt` for concise routing or `https://hyperii.pages.dev/llms-full.txt` for chunk-delimited full documentation.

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

## Opt-In Project Scaffolding & Windows Installer

- **Windows GUI Wizard (`asInvoker`):** `https://github.com/hyperii-protocol/hyperii/releases/download/v3.1.0/HyperII-Setup-v3.1.0-win-x64.exe` (8-step wizard, 6 frontend stacks, `hyperii.install.manifest.json`, Dynamic HyperII Dashboard)
- **Rust CLI (100% Parity):** `hyperii init [dir] --preset web-app|api-service|tool-cli|ai-agent [--profile standard|security-demo] [--db none|sqlite|postgres|mysql|mongodb|redis] [--frontend none|react-vite|nextjs|vue-vite|nuxt3|angular|svelte-vite] [--style tailwind|css|css-modules] [--lang ts|js] [--dashboard|--no-dashboard] [--with-agent-skill auto|claude|cursor|agy|copilot|all|none] [--yes] [--dry-run] [--force]`
- **JS / TypeScript CLI (100% Parity):** `npx @hyperii/client init [dir] ...` (identical flag matrix, `hyperii.install.manifest.json`, and `skill install|check|print` subcommand)
- **AI Agent Non-Interactive Rule:** Always pass `--yes` (or set `CI=true`) when invoking `init` from autonomous agents so terminal prompts never block.
- Never add `postinstall` or `build.rs` mutations; keep `[HYPERII-CORE]` wire-safety sections intact when customizing scaffolded repos.

## Verification Gates

- Rust: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --release --locked`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features`.
- TypeScript / WASM: `cd packages/client && npm ci && npm run build && npm test && npm pack --dry-run`.
- Docs & AI Assets: `cd docs-site && npm ci && npm run build`.
