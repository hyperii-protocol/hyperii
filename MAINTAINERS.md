# Maintainers

This file lists the active maintainers of **HyperII** (`hyperii-protocol/hyperii`) and their subsystem ownership areas, matching `.github/CODEOWNERS`.

## Active Core Maintainers

| Name | GitHub Handle | Role | Subsystem Ownership |
| :--- | :--- | :--- | :--- |
| **K. G. L. Sandanimne** | [`@NimnaOfficial`](https://github.com/NimnaOfficial) | Project Lead & Core Maintainer | Protocol Specification, Rust Workspace (`crates/*`), Browser WASM & TypeScript SDK (`packages/client`), CI / Zero-Trust OIDC Releases (`.github/`), Containers (`deploy/`), Docs Portal (`docs-site/`) |

## Subsystem Ownership Map

- **Core Protocol & Cryptography (`/crates/hyperii-crypto`, `/crates/hyperii-hes`, `/crates/hyperii-hnx`, `/crates/hyperii-hds-hnr`, `/crates/hyperii-hcs`, `/crates/hyperii`):** `@NimnaOfficial`
- **Hardware Offload & FFI (`/crates/hyperii-xdp`, `/crates/hyperii-ffi`, `/sdks/`):** `@NimnaOfficial`
- **Browser WASM & npm SDK (`/crates/hyperii-wasm`, `/packages/client`):** `@NimnaOfficial`
- **CLI, Scaffolder & Bridge (`/crates/hyperii-cli`, `/crates/hyperii-bridge`, `/crates/hyperii-sim`):** `@NimnaOfficial`
- **Supply Chain, OIDC Releases & Docs (`/.github/`, `/deploy/`, `/docs-site/`):** `@NimnaOfficial`

## Becoming a Maintainer

HyperII welcomes long-term co-maintainers across Rust, cryptography, WebAssembly/TypeScript, formal verification, and documentation. See [`GOVERNANCE.md`](GOVERNANCE.md) for the nomination and onboarding process.
