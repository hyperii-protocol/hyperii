---
source_url: "https://hyperii.pages.dev/02-quickstarts/starter-template/"
markdown_url: "https://hyperii.pages.dev/raw/02-quickstarts/starter-template.md"
title: "Universal Starter Template & Scaffolder"
section: "Installation & Quickstarts"
version: "3.0.0"
description: "Opt-in, heavily-commented HyperII v3.0 project scaffolding for Rust servers, Web/TypeScript apps, CLI tools, and AI-safe agents."
---

> **Plain-English Summary**
**What you'll create:** A ready-to-run HyperII project folder with clearly labeled security boundaries (`[HYPERII-CORE]` vs. `[CUSTOMIZE HERE]`) generated in one command—without touching existing files or locking you into any frontend framework.

*Want a visual 8-step Windows wizard (`.exe`) that also installs React, Next.js, Vue 3, Nuxt 3, Angular, or Svelte + the Dynamic HyperII Dashboard? See the [Installation Guide](/02-quickstarts/installation/). Need Git, Rust (`>= 1.93`), or Node.js (`>= 20`) first? See [Complete Environment Setup](/02-quickstarts/environment-setup/).*

HyperII ships a **universal, heavily-commented starter template** available identically from both the Rust CLI (`hyperii init`) and the npm SDK (`npx @hyperii/client init`).

> **Template-Only & Opt-In Security Policy**
HyperII **never** uses silent `npm postinstall` scripts or Rust `build.rs` hooks to write files into your workspace during package installation. Scaffolding is strictly **opt-in**, previews safely with `--dry-run`, and refuses to overwrite existing files unless you pass `--force`.

Generated files are a **customizable starter template — not a rigid framework**. You own 100% of every generated file and can freely replace sample shells with React, Next.js, Vue, Svelte, Tauri, Electron, Spring Boot, or CLI tooling.

## 1. Scaffold a Project in One Command

### Using the Rust CLI (`hyperii-cli`)

```bash
# Default full-stack starter (Rust backend + Browser WASM/TS adapter + HTML shell + .hcs)
hyperii init my-app

# Preview files without touching disk
hyperii init my-app --preset ai-agent --dry-run

# Choose a specific preset & custom display name
hyperii init my-service --name "Order Service" --preset api-service
```

### Using the npm / TypeScript SDK (`@hyperii/client`)

```bash
# Default full-stack starter
npx @hyperii/client init my-app

# Or invoke the direct bin alias
npx hyperii-init my-tool --preset tool-cli

# Overwrite existing files explicitly (only if intended)
npx @hyperii/client init my-app --force
```

## 2. Choose One of Four Presets

| Preset | Included Modules | Best For |
| :--- | :--- | :--- |
| **`web-app`** *(default)* | `contracts/app.hcs`, `backend/` (Rust), `client/` (TS/WASM adapter + minimal `index.html`), `TEMPLATE_NOTICE.md`, `AGENTS.md` | Full-stack web apps (drop adapter into React, Next.js, Vue, or Svelte) |
| **`api-service`** | `contracts/app.hcs`, `backend/` (Rust), `TEMPLATE_NOTICE.md`, `AGENTS.md` | Headless Rust microservices, gateways, and internal RPC backends |
| **`tool-cli`** | `contracts/app.hcs`, `client/` (TS/WASM adapter + Node entry), `TEMPLATE_NOTICE.md`, `AGENTS.md` | Desktop apps (Tauri/Electron), automation scripts, and CLI clients |
| **`ai-agent`** | `contracts/app.hcs`, `backend/` (Rust), `client/` (TS/WASM), pre-wired Layer 5 `0x05` / `0x04` hooks | Agentic workflows requiring `Tainted<T>` quarantine and Human Enclave approval |

## 3. Clear Customization Boundaries

Every generated source file begins with a structured header banner and uses three explicit inline markers so both engineers and AI coding assistants know what to preserve versus replace:

| Tag / Zone | Files & Sections | Guidance |
| :--- | :--- | :--- |
| **`[HYPERII-CORE — KEEP WIRE SAFETY]`** | `backend/src/main.rs` (Layer 1–5 init), `client/src/transport/hyperiiAdapter.ts` (`X-Wing`, `AEAD`, `FLIP`, `HCapTokenV3`, `0x04`/`0x05`) | **Keep intact.** Preserves post-quantum confidentiality, anti-replay, FLIP deduplication, and AI safety guarantees. |
| **`[CUSTOMIZE HERE]`** | `contracts/app.hcs`, `backend/src/handlers.rs`, `backend/Cargo.toml`, `client/package.json`, `.env.example` | **Tailor to your domain.** Plug in PostgreSQL (`sqlx`/`tokio-postgres`), SQLite, MongoDB, Tokio/Axum, or your own operations. |
| **`[REPLACE FREELY — DEMO SHELL ONLY]`** | `client/src/app/index.ts`, `client/index.html`, demo self-check block in `main.rs` | **Delete or swap freely.** Replace with React, Next.js, Vue, Tauri, Electron, Spring Boot, or production UIs. |

## 4. How to Manage & Upgrade a Scaffolded Project

### Upgrade SDKs Without Re-Scaffolding
Once your project is customized, **never** overwrite it with `init --force`. Update the underlying HyperII crates and npm package cleanly:

```bash
# Inside backend/
cargo update -p hyperii

# Inside client/
npm update @hyperii/client
```

### Keep `.hcs` Contracts Versioned
- Commit `contracts/app.hcs` alongside code changes and validate in CI with `hyperii contract lint contracts/app.hcs`.
- Across HyperII `3.x`, evolve schemas additively (new opcodes or optional fields) to keep wire compatibility intact.

### Track Baseline & Guide AI Agents
- Every scaffolded project includes **`hyperii.template.json`** (recording template version, preset, and HyperII version) and a tailored **`AGENTS.md`** pointing coding agents to `https://hyperii.pages.dev/llms.txt` and enforcing your `[HYPERII-CORE]` boundaries automatically.

### Expected Output (`--dry-run`)

```text
[dry-run] Preset: web-app (HyperII v3.0.0)
  + my-app/contracts/app.hcs
  + my-app/backend/Cargo.toml
  + my-app/backend/src/main.rs
  + my-app/client/src/transport/hyperiiAdapter.ts
  + my-app/hyperii.template.json
  + my-app/AGENTS.md
```

> **Troubleshooting Common Issues**
- **Target directory already has files:** By design, `init` refuses to overwrite existing files. Inspect with `--dry-run`, scaffold into a clean subfolder, or pass `--force` only when overwriting is intentional.
- **Need to verify package authenticity first:** Run `npm view @hyperii/client@3.0.0 dist.attestations --json` or see the [Security Policy & SLSA Verification](/06-operations/security-policy/) guide.
