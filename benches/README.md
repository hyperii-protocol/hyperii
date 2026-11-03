# HyperII v3.0 — Reproducible Hardware Benchmark Methodology (`benches/`)

## 1. Running the Hardware Benchmark Suite

```powershell
cargo run --release --bin hyperii -- bench
```

## 2. Measured Baseline vs. Legacy API Protocols (`x86_64-pc-windows-msvc`, Release Profile)

| Operation / Protocol | Serialization + Bounds Check Latency | Framing Overhead | Heap Allocations per Parse |
| :--- | :--- | :--- | :--- |
| **HyperII v3 `HES-Aligned` + `ADR-315` Verifier** | **`3.18 ns/op`** | `8B` presence mask | **`0` (Zero-Copy Slice)** |
| **HyperII v3 `HNX` 16B Short Header + Per-Path PN** | **`3.35 ns/op`** | `16B` header + `16B` AEAD tag | **`0` (Stack Register)** |
| **HyperII v3 `MAHE` 1 KiB Leaf + 64B Bao Proof** | **`1,763.33 ns/op` (`1.76 µs`)** | `110B` chunk header/proof | **`0` on forged packet drop** |
| Legacy gRPC / Protobuf v3 (HTTP/2) | `~185 – 420 ns/op` | `9B` HTTP/2 + `5B` gRPC + TLS | `3 – 12` heap allocations |
| Legacy GraphQL over JSON (HTTP/1.1 or HTTP/2) | `~2,400 – 8,500 ns/op` | HTTP headers + JSON keys | `25 – 100+` AST/heap allocations |
| Legacy REST / OpenAPI JSON | `~1,100 – 3,200 ns/op` | HTTP headers + JSON keys | `10 – 45` heap allocations |
