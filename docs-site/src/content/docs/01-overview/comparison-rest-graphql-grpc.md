---
title: Comparison — REST, GraphQL, gRPC & HyperII v3.0
description: Architectural and verified benchmark comparison between HyperII v3.0 and legacy REST, GraphQL, and gRPC stacks.
---

HyperII v3.0 was evaluated head-to-head against an identical full-stack editorial platform (**StandardDispatch**) sharing the exact same React 19 UI and PostgreSQL 18 `JSONB` database (`2,012` seeded stories) under identical **`1.0 vCPU / 512 MiB`** Docker resource caps.

## Architectural Capability Matrix

| Capability | REST / JSON + JWT | GraphQL + OAuth2 | gRPC / Protobuf | **HyperII v3.0** |
| :--- | :--- | :--- | :--- | :--- |
| **Post-Quantum Wire Secrecy** | External TLS only | External TLS only | External TLS only | **Built-in X-Wing + ChaCha20-Poly1305** |
| **Payload Format & Parse Speed** | JSON (`334.40 ns/op`) | JSON + AST (`>400 ns`) | Protobuf (`86.38 ns/op`) | **HES-Aligned v3 (`1.55 ns/op`)** |
| **Token Theft Resistance** | Bearer (stealable) | Bearer (stealable) | Bearer / mTLS | **Holder-of-Key `HCapTokenV3` (`HgeiV3`)** |
| **Offline Permission Attenuation** | Not supported | Not supported | Not supported | **Native WASM Delegation** |
| **Instant Revocation Footprint** | DB/Redis lookup | DB/Redis lookup | CRL / Introspection | **`512 B` CCBF (`74.31 µs/op`)** |
| **Retry Storm Deduplication** | Manual per endpoint | Manual per mutation | Manual interceptor | **Built-in BLAKE3 FLIP Lease** |
| **Priority Lane Isolation** | None (HTTP HoL) | None | HTTP/2 stream weights | **Strict 4-Tier CPCP (`P0`..`P3`)** |
| **AI Prompt Injection / TOCTOU** | Regex / LLM guard | Regex / LLM guard | External middleware | **Wire `Tainted<T>` (`0x05`) + Enclave (`0x04`)** |

## Verified Symmetric Load Benchmark (`1.0 vCPU / 512 MiB`)

Measured using symmetric 40-VU `k6` load testing and OpenTelemetry `docker_stats` telemetry against both containerized stacks on identical hardware:

| Metric | Legacy Baseline (Node 22 + Express + WS) | **HyperII v3.0 (Rust + WASM)** | Verified Improvement |
| :--- | :---: | :---: | :---: |
| **Sustained Throughput (40 VUs)** | `715.27 req/s` | **`2,875.90 req/s`** | **`4.02×` higher capacity** |
| **p95 Response Latency** | `79.02 ms` | **`15.79 ms`** | **`5.00×` faster tail latency** |
| **Median (p50) Latency** | `35.50 ms` | **`1.60 ms`** | **`22.2×` lower typical wait** |
| **Peak RAM Under Heavy Load** | `53.67 MiB` (`10.5%` of 512M) | **`25.50 MiB`** (`5.0%` of 512M) | **`2.10×` smaller memory footprint** |
| **RAM After 50 MiB Bulk Export** | `34.53 MiB` | **`2.254 MiB`** | **`15.32×` lower streaming RAM** |
| **Container CPU Throttling** | Occasional spikes | **`0 ms/s`** | **Zero throttling under load** |
| **Wire Serialization Microbenchmark** | `334.40 ns/op` (JSON) | **`1.55 ns/op` (HES-Aligned)** | **`215×` faster framing** |

## Transparent Engineering Tradeoffs

Enterprise architecture decisions depend on matching the tool to the workload:

- **Where HyperII Excels:** Authenticated first-party web apps, high-throughput internal RPCs, financial or transactional write paths vulnerable to retry storms, mobile/edge links, and AI-agent backends executing privileged tool calls.
- **Where Traditional REST Still Wins:** Public, unauthenticated read-only feeds relying on shared CDN edge caching (`Cache-Control`), third-party webhook ingestion where you cannot control the caller, or trivial prototypes where human-readable JSON curl debugging outweighs performance and cryptographic guarantees.
- **Pragmatic Incremental Adoption:** You do not need a big-bang rewrite. Keep public REST endpoints where they shine and wrap authenticated mutations behind a single transport boundary using the [Incremental Adapter Migration Guide](/03-guides/adapter-migration/).
