# Governance & Standards-Track Lifecycle

**HyperII** (`hyperii-protocol/hyperii`) follows an open, meritocratic, specification-driven governance model aligned with **OpenSSF**, **CNCF**, **Rust Foundation**, and **Apache** best practices.

---

## 1. Roles & Decision Making

| Role | Responsibilities | Selection |
| :--- | :--- | :--- |
| **Project Lead** | Final architectural authority on normative wire specs, security releases, protected `release` environment approval, and maintainer onboarding | Founding lead (see [`MAINTAINERS.md`](MAINTAINERS.md)) |
| **Core Maintainers** | Review and merge PRs, triage issues, shepherd RFCs, and uphold `#![forbid(unsafe_code)]`, CI, and release quality gates | Nominated by existing maintainers after sustained high-quality contributions |
| **Contributors** | Submit issues, RFCs, code, tests, fuzz harnesses, benchmarks, and documentation improvements | Open to all under [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) |

Day-to-day technical decisions use **lazy consensus** on Pull Requests and Issues after all CI and conformance gates pass. Architectural or breaking decisions require explicit approval through the RFC / ADR process below.

---

## 2. RFC & ADR Process (Normative Protocol Changes)

Any change that modifies:
- Wire framing (`16 B` HNX Short Header, `32 B` `HgeiV3`, `HES-Aligned v3`),
- Cryptographic primitives or key schedules (`X-Wing`, `ChaCha20-Poly1305`, `HCapTokenV3`, `512 B` `CCBF`, `Tree-KES`),
- Layer 5 AI-safety contracts (`Tainted<T>` `0x05`, Human Enclave `0x04`, `.hcs` grammar), or
- The polyglot C-ABI (`include/hyperii_v3.h`, `HYPERII_ABI_VERSION = 3`)

MUST follow this lifecycle:
1. Open a **Feature / Protocol RFC** using `.github/ISSUE_TEMPLATE/feature_rfc.yml`.
2. Record the approved specification decision as an ADR entry in `specs/adr/ADR-INDEX.md`.
3. Add or update normative Golden Conformance Test Vectors (`specs/wire-vectors/golden_vectors_v3.json`) and formal verification models (`specs/tamarin/`, `specs/tlaplus/`, `specs/kani/`) where state transitions or security properties change.
4. Pass all cross-platform CI, supply-chain (`cargo-deny`), and deterministic chaos suites before merge.

---

## 3. Release, SemVer & Deprecation Policy

- **Semantic Versioning 2.0.0:** Strict version parity is enforced across all 12 Rust crates (`Cargo.toml` + exact `=X.Y.Z` pins), `crates/hyperii/src/lib.rs`, `@hyperii/client`, and `ghcr.io/hyperii-protocol/hyperii-server`.
- **Wire & ABI Stability (`3.x`):** Wire framing v3, deterministic error codes (`0x04`, `0x05`, `AEAD_TAG_FAIL`, `REPLAY_DROPPED`, `FLIP_DEDUPLICATED`, `HCAP_HOLDER_MISMATCH`, `HCAP_REVOKED_CCBF`), and C-ABI v3 are frozen for the `3.x` release line.
- **MSRV Policy:** Minimum Supported Rust Version is **`1.93`**. MSRV bumps occur only in minor releases (`3.x.0`) with an explicit `CHANGELOG.md` notice.
- **Deprecation Policy:** Public APIs are marked `#[deprecated]` for at least one minor release cycle before removal in a future major release (`4.0.0`).
- **Keyless OIDC Release Gate:** Every official release tag (`vX.Y.Z`) requires all verification gates (`fmt`, `clippy -D warnings`, release tests, `rustdoc -D warnings`, WASM/`@hyperii/client` build + parity tests, Astro docs build) and protected `release` environment review before keyless OIDC publishing to `crates.io`, `npmjs.com` (with SLSA Build Level 3 provenance), and `ghcr.io`.

---

## 4. Maintainer Onboarding & Emeritus Status

- **Onboarding:** Contributors demonstrating sustained, high-quality reviews, tests, or protocol work may be nominated by a Core Maintainer and added to [`MAINTAINERS.md`](MAINTAINERS.md) and `.github/CODEOWNERS` by consensus.
- **Emeritus:** Maintainers who step back from active review for an extended period may transition gracefully to Emeritus status (retaining attribution and returning to active status upon request) while revoking inactive write/release permissions per OpenSSF least-privilege practice.
