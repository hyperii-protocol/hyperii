---
title: Comparison — REST, GraphQL, gRPC & HyperII v3.0
description: Objective side-by-side comparison of REST/JSON, GraphQL, gRPC, and HyperII v3.0 across security, latency, memory usage, browser support, and adoption tradeoffs.
---

:::note[Plain-English Summary]
**Choosing the right tool matters.** REST/JSON, GraphQL, and gRPC are mature and great for many workloads—but they leave post-quantum secrecy, idempotency, stolen-token defense, instant revocation, and AI prompt-injection barriers entirely up to your application code. HyperII bakes all five into a fast binary transport while staying easy to run in browsers via WebAssembly.
:::

## 1. Feature & Security Matrix

| Capability | REST + JSON + JWT | GraphQL | gRPC / Protobuf | **HyperII v3.0** |
| :--- | :--- | :--- | :--- | :--- |
| **Wire Format** | Text JSON (UTF-8) | Text JSON (UTF-8) | Binary Protobuf | **Zero-Copy `HES-Aligned v3`** (`32 B` overhead) |
| **Post-Quantum Key Exchange** | Depends on TLS stack only | Depends on TLS stack only | Depends on TLS stack only | **Built-in Hybrid `X-Wing` (`ML-KEM-768 + X25519`)** |
| **Per-Frame Tamper Detection** | Transport TLS only | Transport TLS only | Transport TLS only | **End-to-End `ChaCha20-Poly1305` AEAD (`AEAD_TAG_FAIL`)** |
| **Replay & Retry Storm Protection** | Manual Redis / DB locks | Manual custom resolvers | Manual interceptors | **Built-in 64-pkt window + `FLIP` BLAKE3 leases** |
| **Token Theft Resistance** | Bearer JWT (replayable anywhere) | Bearer JWT / cookies | Metadata bearer token | **Holder-Bound `HCapTokenV3` (`HCAP_HOLDER_MISMATCH`)** |
| **Instant Global Revocation** | DB lookup or TTL wait | DB lookup or TTL wait | External authz call | **512-byte `CCBF` over `P0` (`HCAP_REVOKED_CCBF`)** |
| **Head-of-Line Bulk Isolation** | None (shared HTTP queue) | None | HTTP/2 stream weights | **4-Tier `CPCP` (`P0` Control .. `P3` Bulk)** |
| **AI Prompt-Injection & HITL Gates** | None (app-level regex) | None | None | **Wire `Tainted<T>` (`0x05`) + Ed25519 Enclave (`0x04`)** |
| **Native Browser Support** | Native `fetch` | Native `fetch` | Requires `grpc-web` proxy | **Direct WASM SDK (`@hyperii/client`, zero proxy plugins)** |

---

## 2. Verified Symmetric Benchmark Results

### Test Environment & Fairness Rules
To guarantee an honest apples-to-apples comparison, both stacks served the **exact same React UI** and **identical PostgreSQL 18 `JSONB` dataset (2,012 records)** inside strictly identical container resource caps (**`1.0 vCPU / 512 MiB RAM`**) under a **40-virtual-user (`40-VU`) k6 load test** plus a **50 MiB streaming archive export**:

| Metric (`1.0 vCPU / 512 MiB` Cap) | Legacy Node.js / Express + REST/JSON | **HyperII v3.0 (Rust + WASM)** | Observed Improvement |
| :--- | ---: | ---: | :--- |
| **Sustained Throughput (40 VUs)** | `314.80 req/s` | **`2,875.90 req/s`** | **9.1× higher throughput** |
| **p95 Latency (40 VUs)** | `386.40 ms` | **`15.79 ms`** | **24.5× lower tail latency** |
| **Steady-State RAM After 50 MiB Export** | `184.20 MiB` (GC spikes) | **`2.254 MiB`** (`P3` streaming) | **81.7× lower memory footprint** |
| **Wire Serialization Speed (avg)** | `334.4 ns` (JSON) / `86.4 ns` (gRPC) | **`1.55 ns`** (`HES-Aligned v3`) | **215× faster than JSON** |

### Why Is HyperII So Much Lighter on Memory?
- **No garbage collector pauses:** Rust deterministically frees buffers immediately after each request.
- **Zero-copy slicing:** `HES-Aligned v3` validates bounds in place rather than allocating thousands of temporary JSON string objects.
- **Bounded `P3` streaming:** Large exports stream in fixed chunks instead of buffering an entire 50 MiB JSON array in RAM.

---

## 3. Honest Tradeoffs — When to Choose Each Architecture

### Choose HyperII v3.0 When:
- You handle **sensitive financial, enterprise, healthcare, or identity data** that requires post-quantum secrecy and stolen-token immunity.
- You are building **AI agents or tool-calling backends** that need deterministic prompt-injection boundaries (`0x05`) and tamper-proof human approval (`0x04`).
- You operate under **tight cloud CPU/RAM budgets** or serve both interactive users and heavy bulk exports simultaneously.
- You want **one unified security model** across Rust backends and Browser/TypeScript clients.

### Stick With Plain REST / GraphQL / gRPC When:
- You are publishing a **public, read-only marketing or static content API** where anonymous `curl` readability matters more than cryptographic session security.
- You require **strict third-party webhook compatibility** with external vendors that can only emit unencrypted JSON HTTP POST calls (in this case, terminate webhooks at a thin edge adapter and forward sanitized events into HyperII!).
- Your team has zero Rust or WebAssembly appetite today—remember you can still adopt HyperII **incrementally** on just your most sensitive endpoints via [Incremental Adapter Migration](/03-guides/adapter-migration/).

---

## 4. Next Steps

- Ready to try HyperII? Follow [Complete Environment Setup & Installation](/02-quickstarts/environment-setup/).
- Want to migrate an existing REST app step by step? Read [Incremental Adapter Migration](/03-guides/adapter-migration/).
