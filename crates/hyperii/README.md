# `hyperii`

Unified Rust facade crate for **HyperII v3.0** — an identity-first, post-quantum hybrid (`X-Wing`: ML-KEM-768 + X25519), zero-copy (`HES-Aligned v3`), capability-secured (`HCapTokenV3` + 512-byte `CCBF`), and AI-safe (`Tainted<T>` + Human Enclave) binary application transport.

## Quickstart

```bash
cargo add hyperii
```

```rust
use hyperii::prelude::*;

let identity = HgeiV3::from_inception_bytes(b"service.example/inception/v3");
assert!(identity.to_bech32m().starts_with("hgei1"));
```

## Cargo Features

| Feature | Default | Description |
| :--- | :---: | :--- |
| `client` | Yes | Client identity, X-Wing KEM, AEAD framing, CPCP/FLIP transport, and discovery/routing |
| `server` | Yes | Adds bidirectional legacy protocol gateway & bridge engine (`hyperii-bridge`) |
| `ai-safety` | Yes | Adds `.hcs` contract parser/linter, `Tainted<T>` provenance barrier, and HITL governance (`hyperii-hcs`) |
| `routing` | Via `client`/`server` | Discovery locators, NAT matrix, and mesh routing (`hyperii-hds-hnr`) |
| `xdp` | No | Kernel-bypass eBPF/XDP offload primitives (`hyperii-xdp`) |
| `sim` | No | Deterministic simulation and chaos runner (`hyperii-sim`) |
| `full` | No | Enables every optional subsystem |

## License

Dual-licensed under **Apache-2.0** or **MIT** at your option.
