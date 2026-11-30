# HyperII v3.0 (`v3.0.0-FINAL`) — Architectural Comparison & Verification Whitepaper

> **Normative Reference:** Companion engineering brief to [`HyperII_Master_Final_Architecture_and_Specification.docx`](./HyperII_Master_Final_Architecture_and_Specification.docx) and [`specs/ietf-drafts/draft-hyperii-core-protocol-03.txt`](../specs/ietf-drafts/draft-hyperii-core-protocol-03.txt).

---

## 1. Executive Summary: Why HyperII v3.0 Exists

Every previous API paradigm was designed in a different decade to solve **one isolated problem**:
- **SOAP (1998):** Enterprise transactions & audit receipts, but bloated XML (`10x` wire overhead).
- **REST (2000):** Simple HTTP CRUD & CDN caching, but over-fetching, text JSON parsing CPU tax, and no streaming.
- **WebSockets (2011):** Bidirectional TCP pipe, but zero schema safety, zero flow-control isolation, and TCP Head-of-Line blocking.
- **GraphQL (2015):** Client field selection, but recursive AST DoS vulnerabilities, N+1 database queries, and broken HTTP caching.
- **gRPC / Protobuf (2015):** Fast binary RPC, but requires heap deserialization (`Decode()`), breaks in browsers without an Envoy proxy, and cannot traverse peer-to-peer NATs or BLE meshes.
- **Webhooks (2007+):** Event push, but requires public internet callback URLs and suffers from un-fenced duplicate retry storms.
- **MCP & A2A (2024–2025):** AI tool calling & agent delegation, but bolted onto stateful JSON-RPC/SSE with no wire-level prompt-injection taint tracking or cryptographic capability attenuation.

When modern companies build a real product using a **"Hybrid API System"** (REST + GraphQL + gRPC + WebSocket + MCP), they pay the **5-Daemon Translation Tax**: 5 schema languages, 4–5 serializations per request across internal gateways, and stripped security context at every proxy boundary.

**HyperII v3.0 (`v3.0.0-FINAL`)** replaces all 8 paradigms and the 5-daemon hybrid stack with **one single-pass, zero-copy, cryptographically self-certifying protocol**.

---

## 2. Head-to-Head Matrix: HyperII v3.0 vs. All 8 Legacy API Types

| API Paradigm | Legacy Weakness | How HyperII v3.0 Solves It Natively | Governing ADR |
| :--- | :--- | :--- | :--- |
| **1. REST / OpenAPI** | Verbose JSON text parsing; requires TLS termination at untrusted CDNs to cache. | `get` / `act` + **`HCacheManifest`** (signed BLAKE3 payload root verified by blind edge relays without private keys). | `ADR-012` |
| **2. GraphQL** | Recursive query AST parsing DoS; N+1 resolver waterfalls; breaks edge caching. | **O(1) Bitmask Field Projection** (`selection_bitmask` on `HES-Compact`) + **`BADP` 1-RTT Acyclic Pipelining** (`0 <= src_slot < cur_slot < 8`). | `ADR-318` |
| **3. gRPC / Protobuf** | Heap allocation per message; requires HTTP/2 proxy for browsers; no P2P/mesh routing. | **16-Byte `HnxShortHeaderV3`** (`32B` total AEAD wire overhead) + **`HES-Aligned v3` O(1) Zero-Copy Views** (`~3.4 ns`, `0` heap allocations). | `ADR-005`, `ADR-315` |
| **4. SOAP / WS-Security** | Massive XML envelopes and slow canonicalization (`XML-C14N`). | **`HES-Deterministic`** bijective binary encoding + **`DomainContext::HrsOpReceipt`** Ed25519ph non-repudiable receipts + **`FLIP`** fencing. | `ADR-304`, `ADR-310` |
| **5. WebSocket** | TCP Head-of-Line blocking; bulk file transfers starve real-time control frames. | **4-Pool `ClassCreditPools` (`CPCP`)** (`P0Control`, `P1RealtimeRpc`, `P2Streaming`, `P3Bulk`) + **1 KiB `DRR` Relay Preemption (`< 1 us`)**. | `ADR-308`, `ADR-311` |
| **6. Webhooks** | Requires public IP/DNS callback server; retry storms cause double-charging. | NAT-traversing **`signal`** subscriptions (**RFC 5780 Matrix**, `ADR-307`) + **`FlipGatekeeper`** monotonic lease fencing (`ADR-310`). | `ADR-307`, `ADR-310` |
| **7. MCP (AI Tools)** | JSON-RPC over SSE; vulnerable to indirect prompt injection & unauthorized tool execution. | Wire-level **`Tainted<T>`** provenance firewall (blocks unsanitized inputs at compile/wire time) + **FIDO2 `HITL` Enclave Co-Signatures**. | `ADR-014` |
| **8. A2A (Agent-to-Agent)** | Relies on DNS/CA PKI; bearer tokens cannot be safely narrowed offline by sub-agents. | **Pure 256-bit `HgeiV3` (`hgei1...`)** + **`HCapTokenV3`** offline monotonic capability attenuation + **`CCBF`** real-time revocation. | `ADR-002`, `ADR-319` |

---

## 3. Formal Verification & Security Assurance Pillar Summary

HyperII v3.0 does not ask adopters for "blind trust in an author"—it provides **machine-verifiable mathematical proof**:

1. **Memory Safety (`#![forbid(unsafe_code)]`):** Enforced by the Rust compiler across all 9 pure-Rust protocol, cryptographic, wire, routing, compiler, bridge, XDP, simulator, and CLI crates (plus `#![deny(unsafe_code)]` in `hyperii-wasm` for `wasm-bindgen` macro glue only, and an isolated, `catch_unwind`-guarded C-ABI boundary in `hyperii-ffi` — 11 workspace crates total).
2. **Symbolic Cryptographic Proof ([`specs/tamarin/noise_xx_ik_xwing_v3.spthy`](../specs/tamarin/noise_xx_ik_xwing_v3.spthy)):** Proves post-quantum hybrid session key secrecy, forward secrecy (`Tree-KES`), and identity hiding.
3. **Distributed State-Machine Proof ([`specs/tlaplus/HNX_FLIP_CPCP_v3.tla`](../specs/tlaplus/HNX_FLIP_CPCP_v3.tla)):** Proves `Safety_NoZombieSideEffects`, `Safety_NoDoubleExecution`, and `Liveness_P0P1NeverStarvedByP3`.
4. **Bounded Model Checking ([`specs/kani/harnesses.rs`](../specs/kani/harnesses.rs)):** Proves zero arithmetic overflow or out-of-bounds slice access in `HesArenaVerifier` and `HnxShortHeaderV3::reconstruct_full_pn`.
5. **Reproducible Hardware Benchmarks:** Run `cargo run --release --bin hyperii -- bench-compare` on any machine to verify `~3–5 ns` zero-copy operation latency (`0` heap allocations).
