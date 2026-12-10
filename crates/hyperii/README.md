# `hyperii`

[![Crates.io](https://img.shields.io/crates/v/hyperii?style=flat-square&logo=rust)](https://crates.io/crates/hyperii)
[![docs.rs](https://img.shields.io/docsrs/hyperii/3.0.0?style=flat-square&logo=docs.rs)](https://docs.rs/hyperii)
[![License](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue?style=flat-square)](https://github.com/hyperii-protocol/hyperii/blob/main/LICENSE-APACHE)
[![Docs](https://img.shields.io/badge/docs-hyperii.pages.dev-0f172a?style=flat-square)](https://hyperii.pages.dev/)

Unified Rust facade crate for **HyperII v3.0** — an identity-first, post-quantum hybrid (`X-Wing`: `ML-KEM-768` + `X25519`), zero-copy (`HES-Aligned v3`), capability-secured (`HCapTokenV3` + `512 B` `CCBF`), and AI-safe (`Tainted<T>` + Human Enclave) binary communication architecture.

- **Memory Safety:** `#![forbid(unsafe_code)]` enforced across all core protocol crates (MSRV `1.93`).
- **Zero-Trust Releases:** Published exclusively via GitHub Actions OIDC Trusted Publishing.
- **Enterprise Docs:** [`https://hyperii.pages.dev/`](https://hyperii.pages.dev/) · [`llms.txt`](https://hyperii.pages.dev/llms.txt)

## Installation

```bash
cargo add hyperii
```

Or scaffold a complete, heavily commented starter project via the opt-in CLI:

```bash
cargo install hyperii-cli
hyperii init my-app --preset api-service
```

## Quickstart

```rust
use hyperii::prelude::*;
use hyperii::hcs::taint::Tainted;
use hyperii::hnx::flip::{FlipDecision, FlipGatekeeper};

fn main() {
    // Layer 4: Self-certifying endpoint identity (HgeiV3)
    let identity = HgeiV3::from_inception_bytes(b"service.example/inception/v3");
    assert!(identity.to_bech32m().starts_with("hgei1"));

    // Layer 2: BLAKE3 FLIP fenced lease idempotency
    let mut flip = FlipGatekeeper::new();
    let digest = *blake3::hash(b"op:transfer:order-42").as_bytes();
    assert!(matches!(
        flip.check_and_fence(1, &digest, 1_000, 60_000),
        FlipDecision::ExecuteFirstTime { .. }
    ));
    assert!(matches!(
        flip.check_and_fence(1, &digest, 1_005, 60_000),
        FlipDecision::CoalesceInFlightLease { .. }
    ));

    // Layer 5: Wire Tainted<T> provenance barrier (rejects unsanitized sink with 0x05)
    let untrusted = Tainted::new_untrusted("untrusted external input".to_string());
    assert!(untrusted.into_trusted_sink(None).is_err());
}
```

## Cargo Feature Flags

| Feature | Enabled by Default | Subsystems Exposed |
| :--- | :---: | :--- |
| `client` | Yes | `HgeiV3`, X-Wing KEM, RFC 8439 AEAD, HES-Aligned v3, CPCP/FLIP transport, and routing |
| `server` | Yes | Bidirectional REST/GraphQL/gRPC/WS/MCP/A2A bridge gateway (`hyperii-bridge`) |
| `ai-safety` | Yes | `.hcs` contract parser/linter, `Tainted<T>` (`0x05`), Ed25519 Human Enclave (`0x04`) (`hyperii-hcs`) |
| `routing` | Via `client`/`server` | Identity-first discovery, blind onion relay, DTN custody (`hyperii-hds-hnr`) |
| `xdp` | No | Optional eBPF/XDP line-rate ingress filter & multi-queue RSS batching (`hyperii-xdp`) |
| `sim` | No | Deterministic seeded chaos simulation & formal trace validation (`hyperii-sim`) |
| `full` | No | Enables all optional subsystems above |

## Security & License

- **Security Policy & Private Disclosure:** [`SECURITY.md`](https://github.com/hyperii-protocol/hyperii/blob/main/SECURITY.md)
- **License:** Dual-licensed under **Apache-2.0** or **MIT**, at your option.
