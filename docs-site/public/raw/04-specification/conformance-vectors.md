---
source_url: "https://hyperii.pages.dev/04-specification/conformance-vectors/"
markdown_url: "https://hyperii.pages.dev/raw/04-specification/conformance-vectors.md"
title: "Golden Conformance Vectors"
section: "Protocol Specification"
version: "3.1.0"
description: "Normative test vectors (TV-1 through TV-4) and the 57-point HyperII v3.0 certification suite for verifying interoperability across Rust, WASM, C, Python, and TypeScript."
---

Interoperability across independent implementations is anchored by deterministic **Golden Conformance Vectors (`TV-1`..`TV-4`)** and the **57-point protocol certification matrix (`CONF-001`..`CONF-057`)** built directly into `hyperii-cli`.

## Running the Conformance Suite

```bash
# Verify deterministic cryptographic & wire vectors
hyperii verify-vectors

# Execute the full 57-point protocol conformance audit
hyperii certify

# Run seeded deterministic chaos simulation (5,000 adversarial events)
hyperii sim 42 5000
```

## Golden Vector Coverage

| Vector | Normative Coverage |
| :--- | :--- |
| **`TV-1`** | `HgeiV3` deterministic BLAKE3 derivation & Bech32m encoding |
| **`TV-2`** | HES-Aligned v3 zero-copy binary framing & 32-byte compact AEAD envelope |
| **`TV-3`** | `HCapTokenV3` root issuance, offline monotonic attenuation, and `512 B` CCBF revocation |
| **`TV-4`** | Layer 5 `Tainted<T>` barrier (`0x05`) & parameter-committed Ed25519 HITL commitment (`0x04`) |

## Workspace Verification Baseline

Every release tag is gated in CI by:
- **`386` release workspace tests** (`0 failed`, `0 ignored`) across all 12 Rust crates
- **`57/57` protocol conformance checks** (`hyperii certify`)
- **`12/12` adversarial security suites** covering AEAD tamper, replay, FLIP retry storms, stolen-token replay, CCBF revoke, taint bypass, and TOCTOU swaps
- **Cross-platform CI** across Linux, Windows, and macOS plus browser WASM tests in `@hyperii/client`
