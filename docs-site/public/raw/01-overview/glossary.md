---
source_url: "https://hyperii.pages.dev/01-overview/glossary/"
markdown_url: "https://hyperii.pages.dev/raw/01-overview/glossary.md"
title: "Protocol & Security Glossary"
section: "Overview & Architecture"
version: "3.0.0"
description: "Authoritative definitions for HyperII v3.0 terms including X-Wing, ML-KEM-768, AEAD, FLIP, HES-Aligned v3, HCapTokenV3, CCBF, 0x04, 0x05, Windows Smart Installer, Dynamic Dashboard, ai-manifest.json, and SLSA Level 3."
---

> **How to Use This Glossary**
A single reference dictionary for every cryptographic, transport, capability, AI-safety, installer, and AI-discovery term used across the **HyperII v3.0.0 GA** ecosystem.

## Layer 1 — Identity & Post-Quantum Cryptography

### `HgeiV3` (HyperII Genesis Endpoint Identity)
A self-certifying 256-bit (`32-byte`) endpoint identifier derived deterministically from a node's inception public keys and encoded in human-readable **Bech32m** (`hgei1...`). Because identity is bound mathematically to cryptographic keys rather than DNS or mutable database IDs, capabilities and handshake transcripts cannot be spoofed across nodes. See [Golden Conformance Vectors](/04-specification/conformance-vectors/).

### `X-Wing` (Hybrid Post-Quantum KEM)
A hybrid Key Encapsulation Mechanism combining **NIST ML-KEM-768** (post-quantum lattice-based cryptography) with **X25519** (classical elliptic-curve Diffie-Hellman). X-Wing defends against *"harvest now, decrypt later"* interception while preserving full classical security guarantees. See [X-Wing & AEAD Handshake](/04-specification/xwing-aead-handshake/).

### `ML-KEM-768`
The NIST FIPS 203 standardized Module-Lattice Key Encapsulation Mechanism (formerly CRYSTALS-Kyber-768) paired with X25519 inside HyperII's Layer 1 hybrid handshake.

### `ChaCha20-Poly1305 AEAD`
RFC 8439 Authenticated Encryption with Associated Data used to seal every HyperII v3.0 wire frame. Each frame carries a `16-byte` compact header and a `16-byte` Poly1305 authentication tag (`32 bytes` total overhead). Any 1-bit wire modification triggers deterministic rejection with [`AEAD_TAG_FAIL`](/05-errors/aead-tag-fail/).

---

## Layer 2 — Anti-Replay & Idempotency

### `64-Packet Anti-Replay Window`
A constant-memory sliding packet-number window checked on every opened frame. Replayed or out-of-window frames are dropped immediately with [`REPLAY_DROPPED`](/05-errors/replay-dropped/) before touching application handlers.

### `FLIP` (Fenced Lease-Idempotency Protocol)
HyperII's Layer 2 idempotency engine. Mutating frames carry a `flipKey`, monotonic `fencingToken`, and **BLAKE3** content digest. Duplicate retries from flaky mobile networks or client retry storms are coalesced automatically ([`FLIP_DEDUPLICATED`](/05-errors/flip-deduplicated/)), while zombie writes with stale fencing tokens are rejected. See [FLIP Fenced Idempotency](/03-guides/flip-idempotency/).

---

## Layer 3 — Zero-Copy Framing & Priority Scheduling

### `HES-Aligned v3`
HyperII's zero-copy, 64-byte-aligned binary wire serialization format validated by a single-pass monotonic arena verifier (`HesArenaVerifier`). Eliminates JSON parsing overhead and bounds-check vulnerabilities. See [HES-Aligned v3 Wire Format](/04-specification/wire-format/).

### `CPCP` (Class-Partitioned Credit Pools)
A 4-tier wire traffic priority scheduler separating **P0 (Control & Revocations)**, **P1 (Realtime RPC)**, **P2 (Interactive Mutations)**, and **P3 (Bulk Streams)**. Ensures a 50 MiB bulk archive export on `P3` never starves `P0` kill-switch revocations or `P2` interactive clicks.

### `HCS` (HyperII Contract Schema)
Declarative `.hcs` service contract files defining binary operations, strict field types, taint provenance rules, and human approval requirements. Validated at CI time via `hyperii contract lint`. See [HCS v3 Contracts](/03-guides/hcs-contracts/).

### `Zero-Copy`
Data processing where wire payloads are validated and read directly from aligned memory slices without intermediate heap allocations, string parsing, or redundant buffer copies.

---

## Layer 4 — Holder-Bound Capabilities & Instant Revocation

### `HCapTokenV3`
A cryptographically signed, holder-of-key capability token bound directly to the presenter's `HgeiV3` identity. Unlike bearer JWTs, presenting a stolen `HCapTokenV3` from an attacker's session fails immediately with [`HCAP_HOLDER_MISMATCH`](/05-errors/hcap-holder-mismatch/). Supports monotonic **offline WebAssembly attenuation** to mint strictly narrower child tokens for sub-agents without calling a central auth server. See [HCapTokenV3 Offline Delegation](/03-guides/hcap-offline-delegation/).

### `CCBF` (Cascading Bloom Filter)
A fixed **512-byte** constant-time revocation structure broadcast on the `P0` control lane. Every gateway checks revoked capability IDs in O(1) memory with zero database queries per request, rejecting revoked sessions with [`HCAP_REVOKED_CCBF`](/05-errors/hcap-revoked-ccbf/). See [CCBF Instant Revocation](/03-guides/ccbf-instant-revocation/).

---

## Layer 5 — Protocol-Native AI Safety

### `Tainted<T>` (`0x05`)
A wire- and type-level provenance wrapper marking untrusted external data (such as user-supplied prompts, scraped web content, or third-party tool outputs). Passing an unsanitized `Tainted<T>` value into a privileged database or command sink is blocked at the protocol boundary with error [`0x05`](/05-errors/0x05-ai-taint/). See [AI Taint & Human Enclave](/03-guides/ai-taint-and-human-enclave/).

### `Human Enclave / HITL Gate` (`0x04`)
A cryptographic Human-in-the-Loop approval gate for destructive or high-privilege AI agent actions. The human approver signs a deterministic BLAKE3 digest committing to the exact operation ID, target resource ID, and fresh 16-byte nonce using an isolated Ed25519 key. Missing approvals, expired nonces, or TOCTOU target swaps are blocked with error [`0x04`](/05-errors/0x04-human-enclave/).

---

## Developer Experience, Installer & AI Discovery

### `HyperII Smart Windows Installer` (`HyperII-Setup-v3.0.0-win-x64.exe`)
The official standalone C# WPF 8-step setup wizard for Windows 10/11 x64 (least-privilege `asInvoker` user mode — no Administrator prompt required). Automates environment pre-flight scanning, optional `winget` installs, official HyperII v3.0.0 scaffolding, optional `frontend/` creation across 6 modern web frameworks, `@hyperii/client@3.0.0` wiring, `hyperii.install.manifest.json` generation, and Dynamic Dashboard injection. See [Installation Guide](/02-quickstarts/installation/).

### `Dynamic HyperII Dashboard`
The custom Obsidian + Angled Blue × Evil Purple landing dashboard automatically injected by the Windows Smart Installer into newly provisioned `frontend/` apps (with zero external icon libraries). Displays dynamic project/stack metadata, an interactive 5-Layer Defense Explorer (`L1`–`L5`), and a 5-stage animated Wire Verification simulator, marked `// [REPLACE FREELY]` so developers can customize or replace it immediately.

### `ai-manifest.json`, `/raw/*.md` & `llms.txt`
HyperII's machine-readable AI documentation discovery layer hosted with CORS enabled on `https://hyperii.pages.dev/`:
- **`/ai-manifest.json`** — structured JSON catalog of all pages, headings, download URLs, quick commands, and error codes.
- **`/raw/<slug>.md`** — clean per-page Markdown mirrors stripped of MDX/JSX wrappers (advertised via `<link rel="alternate" type="text/markdown">` on every HTML page).
- **`/llms.txt` & `/llms-full.txt`** — concise agent router and chunk-delimited full corpus. See [Using AI Coding Agents](/07-agents/using-ai-agents/).

---

## Data Plane & Supply Chain Security

### `XDP` (eXpress Data Path / `hyperii-xdp`)
Hardware-accelerated packet ingress filtering and vectorized burst processing (`XdpFilterEngine` / `XdpBatchEngine`) designed to drop malformed floods and DoS bursts at line rate before kernel socket allocation.

### `SLSA Build Level 3` & `OIDC Trusted Publishing`
Cryptographic supply-chain provenance guarantees attached to official HyperII releases. Packages on `crates.io` and `npmjs.com` (`@hyperii/client`) are published exclusively via keyless GitHub Actions OIDC identity—with zero static API tokens—and signed attestations logged in the Sigstore Rekor transparency log. Verify locally via `npm audit signatures`. See [Security Policy & SLSA Verification](/06-operations/security-policy/).
