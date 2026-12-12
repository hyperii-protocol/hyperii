---
source_url: "https://hyperii.pages.dev/07-agents/using-ai-agents/"
markdown_url: "https://hyperii.pages.dev/raw/07-agents/using-ai-agents.md"
title: "Using AI Coding Agents with HyperII"
section: "AI Agent Recipes"
version: "3.0.0"
description: "Complete machine-readable AI exploration guide for HyperII v3.0.0 GA — /ai-manifest.json, per-page /raw/*.md Markdown mirrors, <link rel=\"alternate\" type=\"text/markdown\">, /llms.txt, and copy-paste agent prompts."
---

> **Plain-English Summary**
**Built for autonomous coding assistants from day one.** Instead of forcing AI agents to scrape messy HTML navigation bars, every single page of `https://hyperii.pages.dev/` publishes a clean, low-token **Markdown mirror (`/raw/*.md`)** plus a structured **`/ai-manifest.json`** index with CORS enabled.

## 1. Machine-Readable Discovery Endpoints (CORS Enabled)

| Endpoint | Format | Best Used For |
| :--- | :--- | :--- |
| **[`/ai-manifest.json`](/ai-manifest.json)** | `application/json` | Deterministic agent discovery: lists every page (`htmlUrl`, `markdownUrl`, `headings`, `wordCount`), official `v3.0.0` GA download links (including the Windows Smart Installer `.exe`), quick install commands, and the full `errorCodeIndex` (`0x04`, `0x05`, `AEAD_TAG_FAIL`, `FLIP_DEDUPLICATED`, `REPLAY_DROPPED`, `HCAP_HOLDER_MISMATCH`, `HCAP_REVOKED_CCBF`). |
| **[`/raw/<slug>.md`](/raw/01-overview/index.md)** | `text/markdown` | Ultra-clean, zero-JSX per-page Markdown mirrors stripped of HTML/Astro chrome. Every HTML page also advertises its mirror directly via `<link rel="alternate" type="text/markdown" href="...">`. |
| **[`/llms.txt`](/llms.txt)** | `text/plain` | Concise `llms.txt` directory pairing every HTML page with its `/raw/*.md` link and fast-fetch protocol rules. |
| **[`/llms-full.txt`](/llms-full.txt)** | `text/plain` | Complete single-file corpus delimited by `================================================================================` page headers for RAG pipelines and offline context injection. |
| **[`/AGENTS.md`](/AGENTS.md)** | `text/plain` | Non-negotiable engineering invariants (`#![forbid(unsafe_code)]`, 5-layer defense model, zero secret handling, and verification commands). |

### Example: Deterministic 2-Step Agent Fetch Flow

```bash
# Step 1: Discover exact page URLs, error mappings, or download links in JSON
curl -s https://hyperii.pages.dev/ai-manifest.json | jq '.errorCodeIndex["0x04"]'

# Step 2: Fetch ONLY the exact clean Markdown page needed (zero HTML bloat)
curl -s https://hyperii.pages.dev/raw/05-errors/0x04-human-enclave.md
```

---

## 2. Copy-Paste Prompts for Popular AI Coding Agents

### Cursor / Windsurf
```text
Before editing code, fetch https://hyperii.pages.dev/AGENTS.md and https://hyperii.pages.dev/ai-manifest.json.
Use the markdownUrl entries under /raw/*.md to read only the exact HyperII v3.0.0 guides relevant to my task.
Never weaken Layer 1-5 checks, never introduce unsafe code outside hyperii-ffi/hyperii-xdp, and run cargo test + npm test before finishing.
```

### Claude Code / Antigravity (AGY)
```text
Read https://hyperii.pages.dev/ai-manifest.json to locate the relevant HyperII v3.0.0 /raw/*.md specifications and error pages, then inspect https://hyperii.pages.dev/raw/02-quickstarts/installation.md and https://hyperii.pages.dev/AGENTS.md.
Implement the requested HyperII feature while preserving #![forbid(unsafe_code)], FLIP idempotency, HCapTokenV3 holder binding, Tainted<T> (0x05), and Ed25519 Human Enclave (0x04) invariants.
```

### GitHub Copilot Workspace / Chat
```text
Reference https://hyperii.pages.dev/llms.txt and https://hyperii.pages.dev/raw/01-overview/five-layer-defense.md for HyperII v3.0.0 GA architecture rules.
Generate idiomatic Rust (MSRV 1.93, hyperii 3.0.0) and TypeScript (@hyperii/client 3.0.0) without bypassing AEAD, FLIP, CCBF, or HITL verification.
```

---

## 3. Non-Negotiable Rules for AI Agents

When instructing an AI coding agent to integrate or modify HyperII code, enforce these five invariants:

1. **Preserve `#![forbid(unsafe_code)]`:** Never add `unsafe` blocks outside `hyperii-ffi` or `hyperii-xdp`.
2. **Never Disable Security Layers:** Do not bypass `AEAD` verification, `FLIP` idempotency, `HCapTokenV3` holder binding, `Tainted<T>` sanitization (`0x05`), or Ed25519 HITL commitment checks (`0x04`) to make a test pass.
3. **Never Hardcode or Log Secrets:** Never read, print, or commit `.env` secrets, private keys, or registry tokens.
4. **Maintain Version Parity:** Keep `[workspace.package].version`, pinned `=X.Y.Z` internal path dependencies, `crates/hyperii/src/lib.rs`, and `packages/client/package.json` strictly synchronized.
5. **Run Full Verification Before Completion:** Always verify `cargo fmt`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --release`, and `npm test` inside `packages/client`.

---

## 4. Agent-Ready Engineering Recipes

- [Recipe: Add a New Protocol Operation](/07-agents/recipe-add-operation/)
- [Recipe: Wire a Human Enclave Gate](/07-agents/recipe-wire-human-enclave/)
- [Recipe: Migrate a Legacy REST Endpoint](/07-agents/recipe-migrate-rest/)
