---
title: Introduction to HyperII v3.0
description: Plain-English and technical overview of HyperII v3.0 — an identity-first, post-quantum, capability-secured, AI-safe binary communication architecture.
---

:::note[Plain-English Summary]
**In one sentence:** HyperII v3.0 is a fast, modern replacement for fragile REST/JSON/JWT plumbing that builds **quantum-safe encryption**, **duplicate-request protection**, **instant access revocation**, and **AI safety guardrails** directly into the network wire—so application developers do not have to bolt them on by hand.
:::

## 1. Why Modern Applications Need a New Protocol

### The Real-World Analogy (Non-Technical View)
Think of sending sensitive business instructions through traditional web APIs (REST + JSON + JWT) like mailing a paper form in an ordinary envelope with a photocopiable employee badge taped to the front:
- **Anyone who steals the badge (JWT)** can impersonate that user from another computer until the badge expires hours later.
- **If a mail carrier retries delivery during a bad network signal**, the receiving office can accidentally charge a customer twice unless every team builds custom deduplication code.
- **If a future quantum computer decrypts recorded traffic**, private data archived years ago becomes readable ("harvest now, decrypt later").
- **If an AI assistant reads an untrusted customer message**, a hidden prompt injection can trick the AI into deleting records unless strict provenance boundaries exist.

**HyperII v3.0** solves all four problems automatically at the protocol layer—before your business logic ever executes a single line of code.

### The Engineering Reality (Technical View)
Conventional stacks scatter security across middleware, API gateways, Redis locks, token blacklists, and ad-hoc prompt filters. When a single endpoint forgets a check, the entire system breaks. HyperII consolidates five orthogonal guarantees into a single **`#![forbid(unsafe_code)]` Rust core** compiled identically for **native servers** and **browser WebAssembly (`@hyperii/client`)**:

| Pillar | Traditional REST / JSON / JWT | HyperII v3.0 Wire Architecture |
| :--- | :--- | :--- |
| **Endpoint Identity** | IP addresses, cookies, or bearer strings | Self-certifying 256-bit **`HgeiV3`** (`hgei1...`) bound to cryptographic keys |
| **Wire Secrecy** | Classical TLS only (vulnerable to future quantum harvesting) | Hybrid **`X-Wing` (`ML-KEM-768 + X25519`)** + **`ChaCha20-Poly1305`** AEAD (`32 B` overhead) |
| **Retry Safety** | Manual Redis idempotency middleware per route | Built-in **Layer 2 `FLIP`** BLAKE3 content-locked lease fencing (`FLIP_DEDUPLICATED`) |
| **Authorization** | Stealable bearer JWTs + database blacklist queries | Holder-bound **`HCapTokenV3`** + offline WASM attenuation + **512-byte `CCBF`** revocation |
| **AI Agent Safety** | Fragile regex / prompt-engineering filters | Wire-level **`Tainted<T>` (`0x05`)** quarantine + Ed25519 **Human Enclave (`0x04`)** |

---

## 2. How a Request Travels Through HyperII

<div class="h2-flow-box">
Browser (@hyperii/client WASM) or Rust Client
   │
   ├─ 1. Establish X-Wing (ML-KEM-768 + X25519) Post-Quantum Session
   ├─ 2. Pack binary HES-Aligned v3 payload + CPCP lane (P0..P3) + FLIP lease key
   ├─ 3. Seal frame with ChaCha20-Poly1305 AEAD (16B header + 16B Poly1305 tag)
   ▼
HyperII Rust Server (crates/hyperii)
   ├─ Layer 1: Verify AEAD tag (tamper → AEAD_TAG_FAIL)
   ├─ Layer 2: Check 64-pkt anti-replay window (REPLAY_DROPPED) & FLIP lease (FLIP_DEDUPLICATED)
   ├─ Layer 3: Zero-copy HES bounds check & CPCP priority dispatch
   ├─ Layer 4: Verify HgeiV3 holder binding (HCAP_HOLDER_MISMATCH) & 512B CCBF (HCAP_REVOKED_CCBF)
   ├─ Layer 5: Enforce Tainted&lt;T&gt; provenance (0x05) & Human Enclave Ed25519 signature (0x04)
   ▼
Your Business Logic & Database (PostgreSQL, SQLite, etc.) — receives only verified, safe inputs
</div>

### What Happens When Something Goes Wrong?
Every rejection in HyperII is **deterministic, explicit, and constant-time**—no vague `500 Internal Server Error` stack traces or silent data corruption. Each layer emits a dedicated, documented error signal in the [Error Reference Explorer](/05-errors/).

---

## 3. Core Architectural Principles

### Priority Order: Stability → Quality → Uniqueness
HyperII's engineering standard prioritizes **#1 Stability** (predictable wire contracts, strict SemVer, zero panics on untrusted bytes), **#2 Quality** (zero compiler/clippy/rustdoc warnings, 389+ release tests, SLSA Level 3 provenance), and **#3 Uniqueness** (post-quantum + capability + AI-safety unification).

### Compile-Time Memory Safety (`#![forbid(unsafe_code)]`)
All protocol crates—cryptography, framing, transport, routing, contracts, bridge, simulation, and CLI—forbid `unsafe` Rust at the compiler level. `unsafe` is strictly isolated to the C-ABI FFI bridge (`hyperii-ffi`).

### Zero Lock-In & Gradual Adoption
You do **not** have to rewrite your frontend UI or migrate your database schema to adopt HyperII:
- Keep **React, Next.js, Vue, Svelte, or plain TypeScript** in the browser—swap only the network transport adapter via `@hyperii/client`.
- Keep **PostgreSQL, MySQL, SQLite, or MongoDB** on the backend.
- Terminate standard **TLS 1.3** on **Nginx or Cloudflare** in front of HyperII servers cleanly.

---

## 4. What Ships in HyperII v3.0.0 GA

| Artifact | Registry / Distribution | Primary Use |
| :--- | :--- | :--- |
| **`hyperii`** *(+ 11 modular sub-crates)* | `crates.io` (`cargo add hyperii`) | Rust servers, microservices, CLI tools, custom gateways |
| **`@hyperii/client`** | `npmjs.com` (`npm install @hyperii/client`) | Browser WASM + TypeScript & Node.js 20+ ESM clients |
| **`hyperii init` / `npx @hyperii/client init`** | Built into Rust CLI & npm SDK | Opt-in 4-preset universal starter scaffolder (`web-app`, `api-service`, `tool-cli`, `ai-agent`) |
| **`ghcr.io/hyperii-protocol/hyperii-server:v3.0.0`** | GitHub Container Registry | Hardened distroless non-root OCI gateway image |
| **`hyperii-ffi`** (`hyperii_v3.h`) | `crates.io` / native `cdylib` | Zero-copy C-ABI bridge for C99, Python, Node.js, and future JVM Panama bindings |

---

## 5. Recommended Reading Paths

- **New to Rust, Node.js, or Docker?** Start with [Complete Environment Setup & Installation](/02-quickstarts/environment-setup/).
- **Want to understand the security architecture deeply?** Continue to [Five-Layer Defense Model](/01-overview/five-layer-defense/).
- **Evaluating HyperII against REST, GraphQL, or gRPC?** Read [Comparison: REST, GraphQL & gRPC](/01-overview/comparison-rest-graphql-grpc/).
- **Have quick questions?** Browse the [Frequently Asked Questions (FAQ)](/01-overview/faq/) and [Protocol & Security Glossary](/01-overview/glossary/).
