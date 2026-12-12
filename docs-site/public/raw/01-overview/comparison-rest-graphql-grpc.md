---
source_url: "https://hyperii.pages.dev/01-overview/comparison-rest-graphql-grpc/"
markdown_url: "https://hyperii.pages.dev/raw/01-overview/comparison-rest-graphql-grpc.md"
title: "Comparison — REST, GraphQL, gRPC & HyperII v3.0"
section: "Overview & Architecture"
version: "3.0.0"
description: "Objective side-by-side comparison of REST/JSON, GraphQL, gRPC, Cap'n Proto/FlatBuffers, and HyperII v3.0 across security, latency, memory usage, browser support, and adoption tradeoffs."
---

> **Plain-English Summary**
**Choosing the right tool matters.** REST/JSON, GraphQL, gRPC, and Cap'n Proto/FlatBuffers are mature and excellent for their intended niches—but none of them unify post-quantum wire secrecy, fenced idempotency, holder-bound capabilities, 512-byte instant revocation, and wire-level AI safety. HyperII enforces all five natively while shipping a zero-plugin browser WebAssembly SDK.

## 1. Feature & Security Matrix

| Capability | REST + JSON + JWT | GraphQL | gRPC / Protobuf | Cap'n Proto / FlatBuffers | **HyperII v3.0** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Wire Format** | Text JSON (UTF-8) | Text JSON (UTF-8) | Binary Protobuf (heap decode) | Zero-copy binary structs | **Zero-Copy `HES-Aligned v3`** (`32 B` overhead) |
| **Post-Quantum Key Exchange** | Depends on TLS proxy only | Depends on TLS proxy only | Depends on TLS proxy only | None (serialization only) | **Built-in Hybrid `X-Wing` (`ML-KEM-768 + X25519`)** |
| **Per-Frame Tamper Detection** | Transport TLS only | Transport TLS only | Transport TLS only | None (requires external TLS) | **End-to-End `ChaCha20-Poly1305` AEAD (`AEAD_TAG_FAIL`)** |
| **Replay & Retry Storm Protection** | Manual Redis / DB locks | Manual custom resolvers | Manual interceptors | None | **Built-in 64-pkt window + `FLIP` BLAKE3 leases** |
| **Token Theft Resistance** | Bearer JWT (replayable anywhere) | Bearer JWT / cookies | Metadata bearer token | None | **Holder-Bound `HCapTokenV3` (`HCAP_HOLDER_MISMATCH`)** |
| **Instant Global Revocation** | DB lookup or TTL wait | DB lookup or TTL wait | External authz call | None | **512-byte `CCBF` over `P0` (`HCAP_REVOKED_CCBF`)** |
| **Head-of-Line Bulk Isolation** | None (shared HTTP queue) | None | HTTP/2 stream weights | Transport-dependent | **4-Tier `CPCP` (`P0` Control .. `P3` Bulk)** |
| **AI Prompt-Injection & HITL Gates** | None (app-level regex) | None | None | None | **Wire `Tainted<T>` (`0x05`) + Ed25519 Enclave (`0x04`)** |
| **Native Browser Support** | Native `fetch` | Native `fetch` | Requires `grpc-web` proxy | JS/TS codec only (no PQ transport) | **Direct WASM SDK (`@hyperii/client`, zero proxy plugins)** |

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
- **No garbage collector pauses:** Rust deterministically frees buffers immediately after each frame completes.
- **Zero-copy slicing:** `HES-Aligned v3` validates offsets in place rather than allocating thousands of temporary JSON string objects.
- **Bounded `P3` streaming:** Large exports stream in fixed chunks instead of buffering an entire 50 MiB JSON array in RAM.

---

## 3. When to Choose HyperII Native vs. Adapter Bridge Migration

Not every system starts from scratch. Choose the adoption strategy that fits your team's constraints:

| Scenario | Recommended Strategy | Why |
| :--- | :--- | :--- |
| **Greenfield full-stack web app, fintech/healthcare API, or AI agent platform** | **HyperII Native** (`Windows .exe` Smart Installer or `npx @hyperii/client init`) | Clean `.hcs` contracts, zero legacy JWT debt, all 5 defense layers active from Day 1. |
| **Existing React / Next.js / Vue app backed by Express, Spring Boot, or Django** | **Incremental Adapter Bridge** (`hyperii-bridge` + `@hyperii/client`) | Keep 100% of your UI components and PostgreSQL/SQL schemas untouched; migrate high-value mutations and AI endpoints one route at a time. |
| **Public read-only marketing API or external third-party JSON webhooks** | **Thin Edge REST Adapter → HyperII Internal** | External vendors send standard HTTP JSON webhooks to your edge adapter, which wraps payloads in `Tainted<T>` and forwards them over HyperII internally. |

---

## 4. Next Steps

- **Install HyperII in minutes:** Follow the [Installation Guide (Windows .exe, CLI, Rust, npm & Docker)](/02-quickstarts/installation/).
- **Migrate an existing REST app step by step:** Read [Incremental Adapter Migration](/03-guides/adapter-migration/).
