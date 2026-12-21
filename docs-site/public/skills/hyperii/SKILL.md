---
name: hyperii
description: >-
  Full-lifecycle engineering mastery for HyperII v3.0: architecture design (Native
  vs Hybrid REST/Spring Boot), 12-crate Rust servers (hyperii, hyperii-crypto,
  hyperii-hes, hyperii-hnx, hyperii-hcs, hyperii-bridge, hyperii-wasm, hyperii-cli),
  @hyperii/client WASM/TypeScript & React/Next/Vue/Nuxt/Angular/Svelte frontends,
  .hcs contracts & HES-Aligned v3 zero-copy framing, X-Wing+AEAD, FLIP idempotency,
  HCapTokenV3 attenuation, 512B CCBF revocation, Layer 5 AI Tainted<T> (0x05) &
  Ed25519 Human Enclave (0x04), wire error triage, Docker/GHCR ops, and CLI
  scaffolding. Do NOT trigger for plain REST/GraphQL/gRPC CRUD apps, simple public
  blogs/bookshops, or unrelated Rust/TypeScript tasks unless HyperII is requested.
license: Apache-2.0 OR MIT
compatibility: >-
  Works with any Agent Skills (agentskills.io) compatible coding agent. Optional
  verification and security audit scripts require Node.js 20+.
metadata:
  version: "3.1.0"
  protocol_version: "3.1.0"
  msrv: "1.93"
  homepage: "https://hyperii.pages.dev/"
  repository: "https://github.com/hyperii-protocol/hyperii"
  spec_standard: "agentskills.io/v1"
---

# HyperII v3.0 — Full-Lifecycle Engineering & Implementation Skill

HyperII v3.0 is a memory-safe Rust (`crates.io/crates/hyperii`, 12 crates, MSRV `1.93`, dual `Apache-2.0 OR MIT`) and browser/Node WebAssembly (`@hyperii/client`) **identity-first, post-quantum hybrid, zero-copy, capability-secured, AI-safe binary communication architecture**.

---

## 1. Architectural Suitability Gate (Choose the Right Tool First)

Evaluate workload fit honestly before writing code or scaffolding:

| Workload Profile | Recommendation | Architectural Pattern |
| :--- | :--- | :--- |
| High-trust APIs, finance/gov/healthcare backends, zero-trust RPC, multi-tenant control planes, autonomous AI-agent tool execution | **Native HyperII** | End-to-end `X-Wing`+AEAD, `FLIP` retry coalescing, holder-of-key `HCapTokenV3`/`CCBF`, and `0x05`/`0x04` AI safety across all operations. |
| Public web apps or existing REST / Spring Boot / Express platforms that also need secure mutations, live streams, or AI tool execution | **Hybrid Architecture** | Keep CDN-cached public reads on standard HTTP/REST; route authenticated writes, revocations, and AI tool calls over HyperII via `hyperii-bridge` or a dedicated HyperII sidecar. |
| Simple public blog, marketing site, brochure storefront, or basic public CRUD tutorial | **Plain REST + CDN** | Do not introduce binary protocol complexity when static HTTP/JSON already meets requirements. |

---

## 2. Progressive Task Router (Load Only What You Need)

Read **only** the specific reference module and blueprint asset matching the user's current task:

| If the user wants to... | Read Reference | Adapt Blueprint Asset |
| :--- | :--- | :--- |
| Design system architecture, choose Native vs. Hybrid vs. REST, or understand the 1+1+3 / 5-layer wire lifecycle | `references/01-architecture-and-decision-guide.md` | — |
| Build Rust servers, handlers, state, DB pools, or navigate the 12 crates & `hyperii::prelude::*` | `references/02-rust-server-and-crates-guide.md` | `assets/rust-service-pattern.rs` |
| Wire `@hyperii/client` in Browser WASM, Node.js, or React/Next/Vue/Nuxt/Angular/Svelte (SSR/bundler safe) | `references/03-client-wasm-ts-and-frontends.md` | `assets/ts-client-bridge.ts` |
| Author, lint, or evolve `.hcs` contracts and `HES-Aligned v3` zero-copy binary frames safely | `references/04-hcs-contracts-and-binary-framing.md` | `assets/starter-contract.hcs` |
| Implement `X-Wing`+AEAD, `FLIP`, `HCapTokenV3` attenuation, 512B `CCBF`, or Layer 5 `0x05` taint & `0x04` HITL enclaves | `references/05-security-hcap-ccbf-and-l5-ai-agents.md` | `assets/ai-agent-l5-guard-pattern.ts` |
| Bridge or migrate existing REST, Express, Spring Boot, Next.js API routes, or microservice stacks incrementally | `references/06-hybrid-migration-and-legacy-bridges.md` | `assets/ts-client-bridge.ts` |
| Diagnose wire errors (`0x04`, `0x05`, `AEAD_TAG_FAIL`, `FLIP_*`, `HCAP_*`), write security tests, run Docker/GHCR, or use CLI flags | `references/07-error-triage-testing-and-production.md` | — |

---

## 3. Non-Negotiable Five-Layer Engineering Invariants

Never weaken, bypass, or mock out any layer to make a build or test pass:

| Layer | Mandatory DO | Forbidden DO NOT | Wire Signal |
| :--- | :--- | :--- | :--- |
| **L1 — Wire Secrecy** | Negotiate `X-Wing` (`ML-KEM-768 + X25519`) and seal/open every frame with `ChaCha20-Poly1305` / `AES-256-GCM` (`32 B`: `16 B` header + `16 B` tag). | Never downgrade to plaintext or skip AEAD tag verification. | `AEAD_TAG_FAIL` |
| **L2 — Replay & FLIP** | Guard every mutating operation with `FlipGatekeeper::check_and_fence`, a non-zero `flip_key`, BLAKE3 payload digest, and monotonic `fencing_token`. | Never execute state mutations with `flip_key = 0` or ignore `RejectParameterMismatch` / `RejectStaleZombieFence`. | `REPLAY_DROPPED` / `FLIP_DEDUPLICATED` |
| **L3 — HES & CPCP** | Validate inbound binary arenas via `HesArenaVerifier` and keep `P0Control` reserved for handshakes, health, and revocations (`P3Bulk` for exports). | Never parse untrusted slices without bounds verification or starve `P0Control` with bulk traffic. | `HES_ALIGN_ERR` |
| **L4 — Capabilities** | Call `HCapTokenV3::verify_authenticated_invocation` (signature + holder-of-key `audience_hgei` + `target_service_hgei` + `allowed_ops` + budget + `CascadingBloomFilter::is_revoked`). | Never accept bearer tokens without holder-of-key session binding or call `verify_invocation` without verifying Ed25519 signature first. | `HCAP_HOLDER_MISMATCH` / `HCAP_REVOKED_CCBF` |
| **L5 — AI Safety** | Wrap untrusted external/LLM text in `Tainted<T>::new_untrusted`, enforce `sanitize_with`, and verify parameter-committed human approvals via `verify_ai_human_hitl_gate`. | Never bypass `Tainted<T>` via `inspect_untrusted()` into privileged sinks or allow an AI agent to self-sign `0x04` approvals. | `0x05` / `0x04` |

**Memory Safety & Secret Hygiene:**
- `#![forbid(unsafe_code)]` is mandatory across all 10 protocol crates (`hyperii`, `hyperii-crypto`, `hyperii-hes`, `hyperii-hnx`, `hyperii-hds-hnr`, `hyperii-hcs`, `hyperii-bridge`, `hyperii-sim`, `hyperii-wasm`, `hyperii-cli`). `unsafe` is strictly isolated to `hyperii-ffi` and `hyperii-xdp`.
- Never hardcode, print, or commit `.env` secrets, `*.key`/`*.pem` private keys, or registry tokens.

---

## 4. End-to-End Implementation Workflow

Follow this exact 5-step sequence when implementing any new HyperII capability or feature:

1. **Define the `.hcs` Contract:** Declare the `service <Name> v3.0` and `op <name>(op_id = N)` with explicit `lane`, `idempotency`, `capability`, and (for AI/destructive ops) `input_provenance = tainted<text>`, `taint_policy`, and `human_enclave = REQUIRED`. Validate via `hyperii contract lint contracts/app.hcs`.
2. **Implement Rust Guards & Handler:** In `backend/src/handlers.rs` (with `#![forbid(unsafe_code)]`), enforce `HCapTokenV3::verify_authenticated_invocation`, `FlipGatekeeper::check_and_fence` (on writes), `Tainted::sanitize_with` (`0x05`), and `verify_ai_human_hitl_gate` (`0x04`) **before** touching any database or external side effect.
3. **Wire `@hyperii/client` Typed Adapter:** Keep raw wire sealing inside a single transport boundary (`HyperIIClient.create`, `initiateHandshake`, `signHandshakePop`, `sealFrame`, `openFrame`, `attenuateCapabilityOffline`, `signHumanEnclaveApproval`, `dispose`). Map protocol rejections to typed `HyperIIProtocolError` codes.
4. **Run Both Bundled Deterministic Auditors (Zero Dependencies):**
   ```bash
   node .agents/skills/hyperii/scripts/verify-workspace.mjs . --json
   node .agents/skills/hyperii/scripts/audit-security-invariants.mjs . --json
   ```
5. **Verify Build, Vectors & Tests:**
   ```bash
   hyperii verify-vectors && hyperii certify
   cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test
   ```

---

## 5. Non-Interactive CLI Playbook & Live Docs Fallback

Always pass `--yes` (or set `CI=true`) in autonomous/CI shells so neither CLI blocks on TTY prompts. Both `hyperii` (Rust) and `npx @hyperii/client` (Node.js) share 100% flag parity:

```bash
# Full-stack scaffold (Rust backend + React/Vite/Tailwind TS + Dynamic Dashboard + SQLite + Skill)
hyperii init ./my-app --name my-app --preset web-app --profile security-demo \
  --db sqlite --frontend react-vite --style tailwind --lang ts --dashboard \
  --with-agent-skill auto --yes

# Equivalent zero-Rust scaffold via Node.js
npx @hyperii/client init ./my-app --name my-app --preset ai-agent \
  --db postgres --frontend vue-vite --style css --lang ts --dashboard \
  --with-agent-skill auto --yes

# Preview without writing any files
hyperii init ./preview --preset web-app --frontend nextjs --dry-run --yes

# Install, verify, or print this skill across any AI agent ecosystem
hyperii skill install --target all --dir .
hyperii skill install --target claude --global
hyperii skill check --dir .
```

**Live Machine-Readable Documentation Fallback (CORS Enabled, Zero HTML Scraping):**
- **Manifest Index (JSON):** `https://hyperii.pages.dev/ai-manifest.json`
- **Per-Page Markdown Mirrors:** `https://hyperii.pages.dev/raw/<slug>.md`
- **Concise Directory:** `https://hyperii.pages.dev/llms.txt`
- **Hosted Skill & Uploadable ZIP:** `https://hyperii.pages.dev/skills/hyperii/SKILL.md` | `https://hyperii.pages.dev/skills/hyperii-skill.zip`
