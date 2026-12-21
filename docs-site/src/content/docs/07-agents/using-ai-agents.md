---
title: Using AI Coding Agents with HyperII
description: Complete machine-readable AI exploration guide for HyperII v3.1.0 GA — 14-file agentskills.io/v1 Universal AI Agent Skill (11 agent targets + ZIP upload), /ai-manifest.json, per-page /raw/*.md Markdown mirrors, and /llms.txt.
---

:::note[Plain-English Summary]
**Built for autonomous coding assistants from day one.** Instead of forcing AI agents to scrape messy HTML navigation bars, every single page of `https://hyperii.pages.dev/` publishes a clean, low-token **Markdown mirror (`/raw/*.md`)** plus a structured **`/ai-manifest.json`** index with CORS enabled.
:::

## 1. Official Full-Lifecycle Cross-Agent HyperII Skill (`agentskills.io/v1`)

HyperII ships an official, 14-file **Full-Lifecycle AI Agent Skill** (`skills/hyperii/`) following the open [`agentskills.io`](https://agentskills.io) standard — covering architecture design, all 12 Rust crates, `@hyperii/client` WASM/TS & 6 frontend stacks, `.hcs` contracts, `X-Wing`/`FLIP`/`HCapTokenV3`/`CCBF` security, Layer 5 `0x05`/`0x04` AI enclaves, REST/Spring Boot hybrid bridging, wire error triage, and CLI scaffolding with **zero hallucinated APIs**.

<div class="h2-download-card">
  <div class="h2-download-meta">
    <span class="h2-download-badge">UNIVERSAL AI AGENT SKILL · agentskills.io/v1 · 14 FILES · v3.1.0</span>
    <strong>hyperii-skill.zip (Web Chat &amp; Claude.ai Uploadable Archive)</strong>
    <p>Includes SKILL.md, 7 deep engineering references, 4 source-verified blueprints (.hcs, Rust, TS, Layer 5 AI), and 2 zero-dependency Node.js auditors (verify-workspace.mjs + audit-security-invariants.mjs).</p>
  </div>
  <a href="/skills/hyperii-skill.zip" class="h2-download-cta" download>
    Download hyperii-skill.zip
  </a>
</div>

### Install in One Command (Every Ecosystem)

```bash
# Universal skills CLI (from GitHub skills/hyperii/)
npx skills add hyperii-protocol/hyperii

# Via npm / Node.js (100% offline bundled — zero Rust required)
npx @hyperii/client skill install --target all --dir .

# Via Rust CLI (100% offline compile-time embedded)
hyperii skill install --target all --dir .

# Install globally into your home directory (~/.claude, ~/.agents, ~/.gemini, ~/.codex, ~/.openclaw)
npx @hyperii/client skill install --target claude --global

# Web-chat UIs (Claude.ai, etc.) — direct uploadable ZIP archive:
# https://hyperii.pages.dev/skills/hyperii-skill.zip

# Verify installed skill files & version parity
hyperii skill check --dir .

# Print canonical SKILL.md directly to stdout
hyperii skill print
```

### Supported AI Agent Targets (`--target`)

| `--target` Value | Installed Path(s) | Compatible Agents |
| :--- | :--- | :--- |
| `auto` *(default)* / `agents` / `agy` | `.agents/skills/hyperii/` | Open Agent Skills Standard, Antigravity (AGY), OpenCode, Goose |
| `claude` | `.claude/skills/hyperii/` | Claude Code (`--global` → `~/.claude/skills/hyperii/`) |
| `cursor` | `.cursor/skills/hyperii/` + `.cursor/rules/hyperii.mdc` | Cursor IDE (project-scoped) |
| `codex` | `.agents/skills/hyperii/` + `.codex/skills/hyperii/` | OpenAI Codex CLI (`--global` supported) |
| `gemini` | `.gemini/skills/hyperii/` | Google Gemini CLI (`--global` supported) |
| `copilot` | `.github/skills/hyperii/` + `.github/instructions/hyperii.instructions.md` | GitHub Copilot & VS Code |
| `windsurf` | `.agents/skills/hyperii/` + `.windsurf/rules/hyperii.md` | Windsurf Cascade |
| `openclaw` | `.openclaw/skills/hyperii/` | OpenClaw (`--global` supported) |
| `all` | Full 14-file canonical bundle + native adapters for every agent above | Multi-editor enterprise teams |

### Two Zero-Dependency Auditors Included (`--json` Supported)
Every installed skill bundle includes two pure Node.js (`20+`, zero `npm install`) verification scripts:

```bash
# 1. Verify workspace manifest, .hcs contract, .env DB parity, @hyperii/client wiring & zero placeholders
node .agents/skills/hyperii/scripts/verify-workspace.mjs . --json

# 2. Audit Layer 1-5 security invariants (unsafe code, 0x05 taint bypasses, 0x04 HITL disabled, FLIP=0 mutations, secret leaks)
node .agents/skills/hyperii/scripts/audit-security-invariants.mjs . --json
```

---

## 2. Machine-Readable Discovery Endpoints (CORS Enabled)

| Endpoint | Format | Best Used For |
| :--- | :--- | :--- |
| **[`/skills/hyperii/SKILL.md`](/skills/hyperii/SKILL.md)** | `text/markdown` | Hosted mirror of the official 14-file Cross-Agent Skill (`references/01..07-*.md`, `assets/*`, `scripts/*`). |
| **[`/skills/hyperii-skill.zip`](/skills/hyperii-skill.zip)** | `application/zip` | Ready-to-upload `agentskills.io` ZIP package (`hyperii/SKILL.md` at top level) for Claude.ai & web chat agents. |
| **[`/ai-manifest.json`](/ai-manifest.json)** | `application/json` | Deterministic agent discovery: lists every page (`htmlUrl`, `markdownUrl`, `headings`, `wordCount`), `skill` asset URLs, official `v3.0.0` GA download links (including the Windows Smart Installer `.exe`), quick install commands, and the full `errorCodeIndex` (`0x04`, `0x05`, `AEAD_TAG_FAIL`, `FLIP_DEDUPLICATED`, `REPLAY_DROPPED`, `HCAP_HOLDER_MISMATCH`, `HCAP_REVOKED_CCBF`). |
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

## 3. Copy-Paste Prompts for Popular AI Coding Agents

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

## 4. Non-Negotiable Rules for AI Agents

When instructing an AI coding agent to integrate or modify HyperII code, enforce these five invariants:

1. **Preserve `#![forbid(unsafe_code)]`:** Never add `unsafe` blocks outside `hyperii-ffi` or `hyperii-xdp`.
2. **Never Disable Security Layers:** Do not bypass `AEAD` verification, `FLIP` idempotency, `HCapTokenV3` holder binding, `Tainted<T>` sanitization (`0x05`), or Ed25519 HITL commitment checks (`0x04`) to make a test pass.
3. **Never Hardcode or Log Secrets:** Never read, print, or commit `.env` secrets, private keys, or registry tokens.
4. **Maintain Version Parity:** Keep `[workspace.package].version`, pinned `=X.Y.Z` internal path dependencies, `crates/hyperii/src/lib.rs`, and `packages/client/package.json` strictly synchronized.
5. **Run Full Verification Before Completion:** Always verify `cargo fmt`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --release`, and `npm test` inside `packages/client`.

---

## 5. Agent-Ready Engineering Recipes

- [Recipe: Add a New Protocol Operation](/07-agents/recipe-add-operation/)
- [Recipe: Wire a Human Enclave Gate](/07-agents/recipe-wire-human-enclave/)
- [Recipe: Migrate a Legacy REST Endpoint](/07-agents/recipe-migrate-rest/)
