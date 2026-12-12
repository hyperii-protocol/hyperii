---
source_url: "https://hyperii.pages.dev/02-quickstarts/rust-server/"
markdown_url: "https://hyperii.pages.dev/raw/02-quickstarts/rust-server.md"
title: "Rust Server Quickstart"
section: "Installation & Quickstarts"
version: "3.0.0"
description: "Install the unified hyperii Rust crate and execute a verified five-layer protocol check in under five minutes."
---

> **Plain-English Summary**
**What you'll build:** In under five minutes, you will add the official `hyperii` Rust crate (`3.0.0` GA), generate a self-certifying endpoint identity, prove that duplicate retries coalesce cleanly, and verify that untrusted AI input is blocked automatically.

*See all installation methods (including Windows `.exe`, CLI `PATH`, and troubleshooting) in the [Installation Guide](/02-quickstarts/installation/), or install Rust `>= 1.93` from scratch in [Complete Environment Setup](/02-quickstarts/environment-setup/).*

The unified **`hyperii`** facade crate re-exports the core HyperII v3.0 subsystems behind clean Cargo feature flags with `#![forbid(unsafe_code)]` enforced across all protocol logic.

## Prerequisites

- **Rust `1.93` or newer** (verified MSRV)
- Cargo (`cargo --version`)

## 1. Add the `hyperii` Crate

```bash
cargo add hyperii
```

Or add it directly to `Cargo.toml`:

```toml
[dependencies]
hyperii = "3.0.0"
```

### Feature Flags

| Feature | Included by Default | Exposed Subsystems |
| :--- | :---: | :--- |
| `client` | Yes | Post-quantum X-Wing handshake, AEAD framing, `HgeiV3`, `HCapTokenV3`, FLIP |
| `server` | Yes | `hyperii::bridge` gateway, reverse adapter, and protocol orchestration |
| `ai-safety` | Yes | `hyperii::hcs` contracts, `Tainted<T>` provenance, Ed25519 HITL Enclave |
| `routing` | No | `hyperii::routing` (`hyperii-hds-hnr` identity-first routing & DTN) |
| `xdp` | No | `hyperii::xdp` kernel-bypass transport helpers |
| `sim` | No | `hyperii::sim` deterministic seeded chaos simulation |
| `full` | No | Enables all features above |

## 2. Minimal End-to-End Verification Example

```rust
use hyperii::crypto::HgeiV3;
use hyperii::hcs::taint::Tainted;
use hyperii::hnx::flip::{FlipDecision, FlipGatekeeper};

fn main() {
    println!("HyperII Protocol Version: {}", hyperii::PROTOCOL_VERSION);

    // 1. Self-certifying endpoint identity (HgeiV3)
    let id = HgeiV3::from_public_keys(
        b"transport-pk-material",
        b"handshake-pk-material",
        "api.example.internal",
    );
    println!("Endpoint HGEI: {}", id.to_bech32m());

    // 2. Layer 2: FLIP fenced idempotency deduplication
    let mut flip = FlipGatekeeper::new();
    let payload_digest = *blake3::hash(b"create_post:order-42").as_bytes();
    let d1 = flip.check_and_fence(1, &payload_digest, 1_000, 60_000);
    let d2 = flip.check_and_fence(1, &payload_digest, 1_005, 60_000);
    assert!(matches!(d1, FlipDecision::ExecuteFirstTime { .. }));
    assert!(matches!(d2, FlipDecision::CoalesceInFlightLease { .. }));

    // 3. Layer 5: Contract taint barrier (0x05 on unsanitized sink)
    let untrusted = Tainted::new_untrusted("user-supplied triage text".to_string());
    assert!(untrusted.into_trusted_sink(None).is_err());
}
```

## 3. Run Conformance & Golden Vectors via CLI

If you also install `hyperii-cli`, you can run all golden test vectors and conformance checks locally:

```bash
cargo install hyperii-cli
hyperii verify-vectors
hyperii certify
```

Expected verification output:

```text
TV-1..TV-4 Golden Conformance Vectors: PASS
CONF-001..CONF-057 Conformance Suite: 57/57 PASS
```

> **Common Pitfalls & Troubleshooting**
- **MSRV compile errors:** Run `rustc --version` and confirm you are on **Rust `1.93` or newer** (`rustup update stable`).
- **Unexpected `0x05` or `0x04` rejections when testing Layer 5:** Review the exact triage steps in [Error Catalog: 0x05](/05-errors/0x05-ai-taint/) and [0x04](/05-errors/0x04-human-enclave/).

Next, wire up a browser client in the [Browser WASM & TypeScript Client Quickstart](/02-quickstarts/browser-wasm-client/).
