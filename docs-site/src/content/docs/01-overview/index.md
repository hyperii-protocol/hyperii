---
title: Introduction to HyperII v3.0
description: Overview of the HyperII v3.0 identity-first, post-quantum, capability-secured binary application communication architecture.
---

:::note[Plain-English Summary]
**What you'll learn:** Why traditional web APIs struggle with quantum-era privacy, duplicate retries, stolen login tokens, and unsafe AI automation — and how HyperII v3.0 solves all five in one fast binary protocol without forcing a UI or database rewrite.
:::

**HyperII v3.0** is an identity-first, post-quantum, capability-secured binary communication protocol and modular software stack engineered in memory-safe Rust (`#![forbid(unsafe_code)]` across protocol crates, MSRV `1.93`) with a native WebAssembly browser client (`@hyperii/client`).

Unlike conventional HTTP/JSON stacks that bolt transport encryption, bearer authentication, idempotency keys, streaming backpressure, and AI safety onto separate middleware layers, HyperII enforces all five guarantees deterministically inside a single compact binary wire envelope.

## Why HyperII Exists

Modern web and microservice APIs fail predictably under five classes of pressure:

1. **Harvest-Now, Decrypt-Later & Proxy Exposure:** Classical TLS terminates at edge proxies and load balancers, leaving application JSON payloads exposed in plaintext to intermediary inspection and future quantum cryptanalysis.
2. **Duplicate Retries & Replay Amplification:** Unstable mobile links and malicious replay bursts cause non-idempotent write endpoints (`POST`) to double-commit records unless bespoke database deduplication tables are hand-coded per route.
3. **Serialization Overhead & Head-of-Line Blocking:** Textual JSON parsing allocates heavily on the heap (`~334.4 ns/op`), while unprioritized bulk transfers starve interactive requests under constrained CPU/RAM quotas.
4. **Stealable Bearer Tokens & Slow Revocation:** Stateless JWTs can be replayed from any attacker host until expiry, while centralized revocation lookups add latency to every request.
5. **AI Agent Prompt Injection & TOCTOU Attacks:** String-level prompt filters fail against benign-looking indirect prompt injections, and unanchored approval flows allow attackers to swap destructive target IDs after human sign-off.

## Core Design Principles

- **Identity-First, CA-Free Trust (`HgeiV3`):** Every endpoint derives a self-certifying cryptographic identity bound directly to its public keys — eliminating fragile certificate authority hierarchies inside application sessions.
- **Hybrid Post-Quantum Confidentiality:** Every session handshakes using **X-Wing (ML-KEM-768 + X25519)** and seals frames end-to-end with **ChaCha20-Poly1305 AEAD** (`32 bytes` total wire overhead: `16-byte` compact header + `16-byte` Poly1305 tag).
- **Zero-Copy Binary Efficiency (`HES-Aligned v3`):** Aligned binary framing parses in **`1.55 ns/op`** with zero heap allocations, achieving **`2,875.90 req/s`** and **`15.79 ms` p95 latency** under a strict `1.0 vCPU / 512 MiB` container ceiling.
- **Cryptographic Capability & AI Governance:** Holder-of-key **`HCapTokenV3`** delegation, **`512-byte` CCBF** instant revocation, protocol-level **`Tainted<T>`** barriers (`0x05`), and parameter-committed Ed25519 **Human Enclave** approvals (`0x04`).

## Where to Go Next

- Explore the [Five-Layer Defense Model](/01-overview/five-layer-defense/)
- Review empirical numbers in [Comparison: REST, GraphQL & gRPC](/01-overview/comparison-rest-graphql-grpc/)
- Launch your first server in the [Rust Server Quickstart](/02-quickstarts/rust-server/)
- Connect a browser app using [Browser WASM & TypeScript Client](/02-quickstarts/browser-wasm-client/)
