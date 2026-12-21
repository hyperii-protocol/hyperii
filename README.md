<div align="center">

# HyperII v3.1.0 GA *(HyperII v3.0 Wire Protocol)*

**Unified Identity-First, Post-Quantum, Zero-Copy, Capability-Secured, AI-Safe Binary Communication Architecture**

[![Crates.io](https://img.shields.io/crates/v/hyperii?style=flat-square&logo=rust&label=crates.io)](https://crates.io/crates/hyperii)
[![docs.rs](https://img.shields.io/docsrs/hyperii/3.1.0?style=flat-square&logo=docs.rs&label=docs.rs)](https://docs.rs/hyperii)
[![npm](https://img.shields.io/npm/v/@hyperii/client?style=flat-square&logo=npm&label=%40hyperii%2Fclient)](https://www.npmjs.com/package/@hyperii/client)
[![CI](https://img.shields.io/github/actions/workflow/status/hyperii-protocol/hyperii/ci.yml?branch=main&style=flat-square&logo=githubactions&label=CI)](https://github.com/hyperii-protocol/hyperii/actions/workflows/ci.yml)
[![Conformance](https://img.shields.io/github/actions/workflow/status/hyperii-protocol/hyperii/ci-conformance.yml?branch=main&style=flat-square&logo=githubactions&label=Conformance)](https://github.com/hyperii-protocol/hyperii/actions/workflows/ci-conformance.yml)
[![Supply Chain](https://img.shields.io/github/actions/workflow/status/hyperii-protocol/hyperii/security-audit.yml?branch=main&style=flat-square&logo=githubactions&label=Supply-Chain)](https://github.com/hyperii-protocol/hyperii/actions/workflows/security-audit.yml)
[![SLSA Level 3](https://img.shields.io/badge/SLSA-Level%203%20%7C%20Keyless%20OIDC-1f6feb?style=flat-square)](https://registry.npmjs.org/-/npm/v1/attestations/@hyperii%2fclient@3.1.0)
[![License](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue?style=flat-square)](LICENSE-APACHE)
[![Docs Portal](https://img.shields.io/badge/docs-hyperii.pages.dev-0f172a?style=flat-square)](https://hyperii.pages.dev/)

</div>

---

## Executive Overview


**HyperII v3.1.0 GA** *(100% wire-compatible with the HyperII v3.0 Protocol)* replaces fragmented REST, GraphQL, gRPC, WebSocket, and bespoke AI-agent middleware stacks with a single **five-layer, mathematically verified binary wire protocol**. Built in memory-safe Rust (`#![forbid(unsafe_code)]` across all protocol crates, MSRV `1.93`) with a compiled browser WebAssembly + TypeScript SDK (`@hyperii/client`), HyperII enforces post-quantum confidentiality, retry-storm idempotency, holder-of-key authorization, and wire-level AI prompt-injection barriers directly at the transport boundary.

> **When to Use HyperII vs. Plain REST:** Use **Native HyperII** for high-trust APIs, financial/gov/healthcare backends, zero-trust RPC, and autonomous AI-agent tool execution. Use **Hybrid Architecture** (CDN-cached REST reads + HyperII sidecar for sensitive writes & AI workflows) alongside existing Spring Boot / Express / Next.js stacks. For simple public blogs or static storefronts, stick with plain REST + CDN.

[![HyperII v3.0 Master Architecture](https://i.postimg.cc/pXLx3cPZ/Gemini-Generated-Image-6b4nfw6b4nfw6b4n.jpg)](https://postimg.cc/6TgDv022)

### Five-Layer Defense vs. Traditional REST / JSON / JWT Stacks

| Defense Layer | Traditional REST / JSON / JWT Stack | HyperII v3.0 Native Guarantee | Deterministic Signal |
| :--- | :--- | :--- | :--- |
| **Layer 1 — Quantum-Safe Wire Secrecy** | Classical TLS 1.3 (vulnerable to harvest-now, decrypt-later) + plaintext JSON payloads behind proxies | **X-Wing** hybrid KEM (`ML-KEM-768` + `X25519`) + RFC 8439 **`ChaCha20-Poly1305`** AEAD (`32 B` total overhead: `16 B` header + `16 B` Poly1305 tag) | `AEAD_TAG_FAIL` |
| **Layer 2 — Anti-Replay & Idempotency** | Stateless retries duplicate database writes unless every endpoint hand-rolls idempotency keys | **64-packet anti-replay window** + **BLAKE3 FLIP** (Fenced Lease-Idempotency Protocol) coalescing concurrent retry storms | `REPLAY_DROPPED` / `FLIP_DEDUPLICATED` |
| **Layer 3 — Zero-Copy Framing & QoS** | Heap-allocating JSON parsers + head-of-line blocking under bulk exports | **HES-Aligned v3** zero-copy framing + **4-Tier CPCP** priority lanes (`P0` Control, `P1` Interactive, `P2` Transactional, `P3` Bulk) | Bounded latency / `O(1)` heap |
| **Layer 4 — Capability Authorization** | Bearer JWTs replayable from any stolen host; slow revocation wait until TTL expiry | **`HgeiV3`** holder-of-key **`HCapTokenV3`** + offline WASM attenuation + **`512 B` CCBF** (Cascading Bloom Filter) sub-millisecond global revocation | `HCAP_HOLDER_MISMATCH` / `HCAP_REVOKED_CCBF` |
| **Layer 5 — AI Safety & Human Enclave** | Regex/prompt-filter heuristics bypassable by benign phrasing or TOCTOU parameter swaps | Contract-enforced **`Tainted<T>`** provenance barrier + parameter-committed **Ed25519 Human Enclave** (HITL) signature verification | `0x05` / `0x04` |

---

## Architecture Pipeline

```mermaid
flowchart LR
    Client["Client SDK<br/>(@hyperii/client WASM / Rust)"]
    HS["Layer 1: X-Wing KEM<br/>(ML-KEM-768 + X25519) + AEAD"]
    L2["Layer 2: 64-Pkt Anti-Replay<br/>+ BLAKE3 FLIP Lease"]
    L3["Layer 3: HES-Aligned v3<br/>+ 4-Tier CPCP Lanes"]
    L4["Layer 4: HgeiV3 PoP<br/>HCapTokenV3 + 512B CCBF"]
    L5["Layer 5: HCS Tainted&lt;T&gt; (0x05)<br/>+ Ed25519 Human Enclave (0x04)"]
    App["HCS Contract Handler<br/>& Application Storage"]
    Obs["OpenTelemetry / CCBF<br/>Revocation & Audit Log"]

    Client --> HS --> L2 --> L3 --> L4 --> L5 --> App
    L4 -.-> Obs
    L5 -.-> Obs
```

---

## 5-Minute Quickstarts (`v3.1.0` GA — 100% HyperII v3.0 Wire-Compatible)

### 0. Windows Smart Installer (`.exe` — Least-Privilege `asInvoker` Visual Setup & Custom Architect Studio)

Download and run the official standalone enterprise 8-step Windows Setup Wizard (`1040 × 700` resizable shell, **least-privilege standard user mode (`asInvoker` — zero UAC admin prompt)**, Windows 10/11 `longPathAware` + `SegmentHeap`, live disk & registry pre-flight checks). Choose **Recommended Defaults** for one-click presets + React/Next.js/Vue/Nuxt/Angular/Svelte `frontend/` + animated Dynamic HyperII Dashboard, or lock presets with **Custom Manual** to unlock the Principal-Engineer **Custom Architect Studio** (8 enterprise databases, Redis/NATS/Kafka brokers, OpenTelemetry LGTM, Kubernetes `k8s.yaml`, DevContainer, Nginx TLS 1.3, Distroless Docker, GitHub CI, and polyglot Node/Python/C99 FFI clients):

- **Official Release Page & Direct Download:** [`HyperII-Setup-v3.1.0-win-x64.exe` (v3.1.0 GA)](https://github.com/hyperii-protocol/hyperii/releases/download/v3.1.0/HyperII-Setup-v3.1.0-win-x64.exe) · [Release `v3.1.0`](https://github.com/hyperii-protocol/hyperii/releases/tag/v3.1.0) · [`.sha256` Checksum](https://github.com/hyperii-protocol/hyperii/releases/download/v3.1.0/HyperII-Setup-v3.1.0-win-x64.exe.sha256)
- **Verify Integrity & SLSA Provenance:** `Get-FileHash .\HyperII-Setup-v3.1.0-win-x64.exe -Algorithm SHA256` · `gh attestation verify .\HyperII-Setup-v3.1.0-win-x64.exe --owner hyperii-protocol`
- **Build from Source (Windows / .NET 9 SDK):** `powershell -ExecutionPolicy Bypass -File installer/windows-csharp/build-installer.ps1` (see [`installer/windows-csharp/README.md`](installer/windows-csharp/README.md))
- **Clean Uninstallation:** Zero telemetry, zero background services, zero hidden registry persistence. Delete the generated workspace folder, run `cargo uninstall hyperii-cli` if enabled, and remove `%USERPROFILE%\.cargo\bin` from User `PATH` if added.
- **Binary Integrity & Signing Readiness:** [SECURITY.md — Windows Binary Integrity & Signing Readiness](SECURITY.md#windows-binary-integrity--signing-readiness) · [Interactive Setup Command Builder (`hyperii.pages.dev/02-quickstarts/installation/`)](https://hyperii.pages.dev/02-quickstarts/installation/)

### 1. Scaffold a Full-Stack Project & Install the Official AI Agent Skill (`agentskills.io/v1`)

Both `hyperii init` (Rust) and `npx @hyperii/client init` (Node.js) share **100% flag parity** (interactive TTY survey OR non-interactive `--yes`, 6 frontend stacks, DB stubs, Dynamic Dashboard, and 14-file AI Agent Skill):

```bash
# Full-stack scaffold via Node.js (zero Rust required to scaffold)
npx @hyperii/client init my-app --preset web-app --frontend react-vite --style tailwind --dashboard --db sqlite --with-agent-skill auto --yes

# Or via the Rust CLI
cargo install hyperii-cli --locked
hyperii init my-app --preset web-app --frontend svelte-vite --style tailwind --dashboard --with-agent-skill all --yes

# Install the official 14-file HyperII AI Agent Skill (AGY, Claude Code, Cursor, Codex, Gemini, Copilot, Windsurf, OpenClaw)
npx skills add hyperii-protocol/hyperii
# Or offline via CLI: npx @hyperii/client skill install --target all --dir .
# Or download ZIP for web chats: https://hyperii.pages.dev/skills/hyperii-skill.zip
```

> Both scaffolders are strictly opt-in (zero `postinstall` or `build.rs` mutations), protect existing files unless `--force` is passed, and support `--dry-run`.

### 2. Rust Server / Library (`crates.io`)

```bash
cargo add hyperii
```

```rust
#![forbid(unsafe_code)]
use hyperii::prelude::*;

fn main() {
    let identity = HgeiV3::from_inception_bytes(b"api.example.internal/v3");
    assert!(identity.to_bech32m().starts_with("hgei1"));

    let mut flip = FlipGatekeeper::new();
    let digest = blake3_hash(b"op:create_order:42");
    assert_eq!(
        flip.check_and_fence(1, digest, 1),
        FlipDecision::ExecuteFirstTime { fencing_token: 1 }
    );
    assert_eq!(
        flip.check_and_fence(1, digest, 1),
        FlipDecision::CoalesceInFlightLease { fencing_token: 1 }
    );

    let untrusted = Tainted::new_untrusted("external agent input".to_string(), identity);
    assert_eq!(
        untrusted.into_trusted_sink(),
        Err(CanonicalErrorCategory::TaintPolicyViolation)
    );
}
```

### 3. Browser WASM & TypeScript Client (`npmjs.com`)

```bash
npm install @hyperii/client
```

```ts
import { HyperIIClient, TrafficClass } from "@hyperii/client";

const client = await HyperIIClient.create();
const server = await HyperIIClient.create();

// 1. Hybrid Post-Quantum X-Wing Handshake
const ciphertext = client.initiateHandshake(server.handshakePublicKey());
server.completeHandshake(ciphertext);

// 2. Seal & Open an Encrypted HES-Aligned Frame with FLIP Idempotency
const wire = client.sealFrame({
  trafficClass: TrafficClass.Interactive,
  flipKey: 0x1001n,
  fencingToken: 1n,
  opId: 7n,
  payload: new TextEncoder().encode(JSON.stringify({ status: "ok" })),
});

const plaintext = server.openFrame(wire);
console.log(new TextDecoder().decode(plaintext), client.hgei);
client.dispose();
server.dispose();
```

### 4. Distroless Container (`ghcr.io`)

```bash
docker pull ghcr.io/hyperii-protocol/hyperii-server:v3.1.0
docker run --rm ghcr.io/hyperii-protocol/hyperii-server:v3.1.0 verify-vectors
docker run --rm ghcr.io/hyperii-protocol/hyperii-server:v3.1.0 certify
```

---

## Workspace Crate Architecture (12 Crates)

All protocol crates enforce `#![forbid(unsafe_code)]`; `unsafe` is strictly isolated to the C-ABI boundary (`hyperii-ffi`) and optional kernel-bypass primitives (`hyperii-xdp`).

| Crate | Layer / Role | Safety Boundary | Registry & Docs |
| :--- | :--- | :--- | :--- |
| **`hyperii`** | Unified facade crate (`cargo add hyperii`) with feature flags (`client`, `server`, `ai-safety`, `routing`, `xdp`, `sim`, `full`) | `#![forbid(unsafe_code)]` | [crates.io](https://crates.io/crates/hyperii) · [docs.rs](https://docs.rs/hyperii) |
| **`hyperii-hes`** | Layer 3 — HES-Aligned v3 zero-copy binary framing & presence-mask codec | `#![forbid(unsafe_code)]` | [crates.io](https://crates.io/crates/hyperii-hes) · [docs.rs](https://docs.rs/hyperii-hes) |
| **`hyperii-crypto`** | Layer 1 & 4 — X-Wing KEM (`ML-KEM-768 + X25519`), RFC 8439 AEAD, `HgeiV3`, `HCapTokenV3`, `512 B` CCBF, Tree-KES | `#![forbid(unsafe_code)]` | [crates.io](https://crates.io/crates/hyperii-crypto) · [docs.rs](https://docs.rs/hyperii-crypto) |
| **`hyperii-hnx`** | Layer 2 & 3 — 64-packet anti-replay window, BLAKE3 FLIP idempotency fencing, 4-tier CPCP scheduler | `#![forbid(unsafe_code)]` | [crates.io](https://crates.io/crates/hyperii-hnx) · [docs.rs](https://docs.rs/hyperii-hnx) |
| **`hyperii-xdp`** | Optional Hardware Offload — eBPF/XDP line-rate ingress filter, multi-queue RSS batching, pre-compiled ELF verifier | `#![forbid(unsafe_code)]` | [crates.io](https://crates.io/crates/hyperii-xdp) · [docs.rs](https://docs.rs/hyperii-xdp) |
| **`hyperii-hds-hnr`** | Identity-First Discovery & Routing — HDS resolution, blind onion relay, DTN custody | `#![forbid(unsafe_code)]` | [crates.io](https://crates.io/crates/hyperii-hds-hnr) · [docs.rs](https://docs.rs/hyperii-hds-hnr) |
| **`hyperii-hcs`** | Layer 5 — `.hcs` contract parser/linter, wire `Tainted<T>` (`0x05`), parameter-committed Ed25519 Human Enclave (`0x04`) | `#![forbid(unsafe_code)]` | [crates.io](https://crates.io/crates/hyperii-hcs) · [docs.rs](https://docs.rs/hyperii-hcs) |
| **`hyperii-ffi`** | Polyglot C-ABI v3 boundary (`include/hyperii_v3.h`) for C99, Node.js, and Python 3 `ctypes` SDKs | Isolated FFI `unsafe` | [crates.io](https://crates.io/crates/hyperii-ffi) · [docs.rs](https://docs.rs/hyperii-ffi) |
| **`hyperii-bridge`** | Bidirectional REST / GraphQL / gRPC / WebSocket / MCP / A2A gateway & OpenTelemetry exporter | `#![forbid(unsafe_code)]` | [crates.io](https://crates.io/crates/hyperii-bridge) · [docs.rs](https://docs.rs/hyperii-bridge) |
| **`hyperii-wasm`** | Browser WebAssembly (`wasm32-unknown-unknown`) cryptographic driver packaged into `@hyperii/client` | `#![deny(unsafe_code)]` | [crates.io](https://crates.io/crates/hyperii-wasm) · [docs.rs](https://docs.rs/hyperii-wasm) |
| **`hyperii-sim`** | Deterministic seeded chaos simulator, formal trace validator, and in-process fuzz harness | `#![forbid(unsafe_code)]` | [crates.io](https://crates.io/crates/hyperii-sim) · [docs.rs](https://docs.rs/hyperii-sim) |
| **`hyperii-cli`** | Conformance certification (`CONF-001`..`CONF-057`), golden vectors (`TV-1`..`TV-4`), full-parity `hyperii init`, `hyperii skill`, and studio CLI | `#![forbid(unsafe_code)]` | [crates.io](https://crates.io/crates/hyperii-cli) · [docs.rs](https://docs.rs/hyperii-cli) |

---

## Verified Empirical Highlights

All figures below are directly measured from the repository's reproducible verification harnesses:

- **Wire Overhead:** `32 B` per encrypted frame (`16 B` compact header + `16 B` Poly1305 tag).
- **Symmetric 40-VU Load Benchmark (`1.0 vCPU / 512 MiB` Docker cap, PostgreSQL 18):** `2,875.90 req/s` (`15.79 ms` p95, `25.50 MiB` peak RAM) vs. Legacy Node/Express baseline `715.27 req/s` (`79.02 ms` p95, `53.67 MiB` peak RAM), and `2.254 MiB` post-`50 MiB` P3 export RAM vs. `34.53 MiB` legacy.
- **Line-Rate XDP Ingress Stress Gate (`hyperii xdp bench` / `stress`):** `75.41 Mpps` (`13.26 ns/pkt`) single-packet filter and `76.12 Mpps` (`13.14 ns/pkt`) 64-packet RSS burst throughput in release mode.
- **Conformance & Cross-Platform CI:** `57/57` normative conformance checks (`CONF-001`..`CONF-057`), Golden Vectors `TV-1`..`TV-4`, deterministic chaos invariants, `cargo-deny` supply-chain audit, and Polyglot C99 / Node.js / Python SDK verification passing across `ubuntu-latest`, `windows-latest`, and `macos-latest`.

---

## Supply-Chain Security & SLSA Level 3 Provenance Verification

Official HyperII releases use **100% keyless GitHub Actions OIDC Trusted Publishing** locked to `hyperii-protocol/hyperii`, `.github/workflows/release.yml`, and the protected `release` environment—zero static `crates.io` or `npm` API tokens are stored in repository secrets.

Verify published provenance locally:

```bash
# 1. Verify npm SLSA Build Level 3 provenance attestation & Rekor transparency log
npm audit signatures
npm view @hyperii/client@3.1.0 dist.attestations --json

# 2. Verify GitHub Artifact Build Provenance (SLSA v1.0) on release binaries
gh attestation verify <artifact-file> --repo hyperii-protocol/hyperii

# 3. Run full local workspace verification
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --release --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
```

---

## AI-Agent & Documentation Portal Integration

HyperII ships first-class, machine-readable context for AI coding assistants and engineering teams:

- **Enterprise Docs Portal:** [`https://hyperii.pages.dev/`](https://hyperii.pages.dev/)
- **Universal AI Agent Skill (`agentskills.io/v1`):** `npx skills add hyperii-protocol/hyperii` · [`SKILL.md`](https://hyperii.pages.dev/skills/hyperii/SKILL.md) · [`hyperii-skill.zip`](https://hyperii.pages.dev/skills/hyperii-skill.zip)
- **Machine-Readable Discovery:** [`ai-manifest.json`](https://hyperii.pages.dev/ai-manifest.json) · [`llms.txt`](https://hyperii.pages.dev/llms.txt) · [`AGENTS.md`](AGENTS.md)
- **IETF Internet-Draft:** [`specs/ietf-drafts/draft-hyperii-core-protocol-03.txt`](specs/ietf-drafts/draft-hyperii-core-protocol-03.txt)

---

## Governance, Community, Security & Licensing

| Document | Purpose |
| :--- | :--- |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Local setup, Conventional Commits, PR checklist, and `#![forbid(unsafe_code)]` rules |
| [`SECURITY.md`](SECURITY.md) | Private Vulnerability Reporting, response SLAs, cryptographic scope, and SLSA verification |
| [`GOVERNANCE.md`](GOVERNANCE.md) | Project governance model, RFC process, SemVer & wire-stability contract |
| [`MAINTAINERS.md`](MAINTAINERS.md) | Core maintainers, subsystem ownership, and maintainer onboarding path |
| [`ROADMAP.md`](ROADMAP.md) | Active `v3.0.x` LTS maintenance, `v3.1.x` ecosystem milestones, and `v3.x` horizon |
| [`SUPPORT.md`](SUPPORT.md) | Support routing for docs, bugs, RFCs, and private security reports |
| [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | Contributor Covenant v2.1 community standards and enforcement |
| [`CHANGELOG.md`](CHANGELOG.md) | Keep a Changelog 1.1.0 release history |
| [`CITATION.cff`](CITATION.cff) | Standard academic & industry citation metadata (BibTeX / APA) |

Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT), at your option.
