---
source_url: "https://hyperii.pages.dev/02-quickstarts/starter-template/"
markdown_url: "https://hyperii.pages.dev/raw/02-quickstarts/starter-template.md"
title: "Universal Starter Template & Scaffolder"
section: "Installation & Quickstarts"
version: "3.1.0"
description: "Opt-in, heavily-commented HyperII v3.0 project scaffolding for Rust servers, Web/TypeScript apps, CLI tools, and AI-safe agents."
---

> **Plain-English Summary**
**What you'll create:** A ready-to-run HyperII project folder with clearly labeled security boundaries (`[HYPERII-CORE]` vs. `[CUSTOMIZE HERE]`) generated in one command—without touching existing files or locking you into any frontend framework.

*Want a visual 8-step Windows wizard (`.exe`) that also installs React, Next.js, Vue 3, Nuxt 3, Angular, or Svelte + the Dynamic HyperII Dashboard? See the [Installation Guide](/02-quickstarts/installation/). Need Git, Rust (`>= 1.93`), or Node.js (`>= 20`) first? See [Complete Environment Setup](/02-quickstarts/environment-setup/).*

HyperII ships a **universal, heavily-commented starter template** available identically from both the Rust CLI (`hyperii init`) and the npm SDK (`npx @hyperii/client init`).

> **Template-Only & Opt-In Security Policy**
HyperII **never** uses silent `npm postinstall` scripts or Rust `build.rs` hooks to write files into your workspace during package installation. Scaffolding is strictly **opt-in**, previews safely with `--dry-run`, and refuses to overwrite existing files unless you pass `--force`.

Generated files are a **customizable starter template — not a rigid framework**. You own 100% of every generated file and can freely replace sample shells with React, Next.js, Vue, Svelte, Tauri, Electron, Spring Boot, or CLI tooling.

## 1. Scaffold a Project in One Command (100% Cross-Platform Parity)

Both the **Rust CLI** (`hyperii init`) and **Node.js CLI** (`npx @hyperii/client init`) share the exact same flag matrix, interactive TTY survey, frontend provisioning, Dynamic HyperII Dashboard injection, database configuration stubs, `hyperii.install.manifest.json` schema, and offline **AI Agent Skill** installer as the Windows Smart Installer `.exe`.

### Interactive Mode vs. Non-Interactive CI / AI Agent Mode
- **Interactive TTY Survey:** Running `hyperii init my-app` or `npx @hyperii/client init my-app` in an interactive terminal without `--yes` launches a guided 6-step survey (Preset, Security Profile, Database, Optional `frontend/` stack/style/language/dashboard, and AI Agent Skill target).
- **Zero-Hang Automation:** Passing `--yes` (or running with `CI=true` / redirected stdin) skips all prompts immediately so CI pipelines and autonomous AI coding agents never hang.

### Using the Rust CLI (`hyperii-cli`)

```bash
# Full-stack non-interactive scaffold (React + Vite + Tailwind + Dynamic Dashboard + SQLite + All Agent Skills)
hyperii init my-app \
  --preset web-app \
  --profile security-demo \
  --db sqlite \
  --frontend react-vite \
  --style tailwind \
  --lang ts \
  --dashboard \
  --with-agent-skill all \
  --yes

# Preview planned files without touching disk
hyperii init my-app --preset ai-agent --frontend nextjs --dry-run

# Headless Rust microservice with PostgreSQL config stub
hyperii init my-service --name "Order Service" --preset api-service --db postgres --yes
```

### Using the npm / TypeScript SDK (`@hyperii/client`)

```bash
# Full-stack non-interactive scaffold (Vue 3 + Vite + Modern CSS + Dynamic Dashboard + Agent Skill)
npx @hyperii/client init my-app \
  --preset ai-agent \
  --frontend vue-vite \
  --style css \
  --lang ts \
  --dashboard \
  --with-agent-skill auto \
  --yes

# Direct bin alias
npx hyperii-init my-tool --preset tool-cli --yes

# Overwrite existing files explicitly (only when intentional)
npx @hyperii/client init my-app --force --yes
```

## 2. Unified CLI Parity Flag Matrix

| Flag | Values / Default | Behavior |
| :--- | :--- | :--- |
| `--name <display-name>` | Defaults to target directory name | Human-readable project display name interpolated into templates, manifest, and dashboard |
| `--preset <preset>` | `web-app` *(default)*, `api-service`, `tool-cli`, `ai-agent` | Selects starter architecture and Layer 5 AI hooks |
| `--profile <profile>` | `standard` *(default)*, `security-demo` | `security-demo` writes `hyperii.defense.profile.json` with L1–L5 demo policy metadata |
| `--components <csv>` | `backend,client,contracts,demo-meta` | Fine-grained component toggles (or use `--no-backend`, `--no-client`, `--demo-meta`) |
| `--db <db>` / `--storage <db>` | `none` *(default)*, `sqlite`, `postgres`, `mysql`, `mongodb`, `redis` | Writes `config/database.example.toml` and appends safe placeholder vars to `.env.example` |
| `--frontend <stack>` | `none` *(default)*, `react-vite`, `nextjs`, `vue-vite`, `nuxt3`, `angular`, `svelte-vite` | Scaffolds `frontend/`, installs `@hyperii/client@3.0.0`, and wires `hyperiiBridge` |
| `--style <style>` | `tailwind` *(default)*, `css`, `css-modules` | Configures Tailwind CSS v4 (or framework-native setup), Modern Custom CSS, or CSS Modules |
| `--lang <lang>` | `ts` *(default)*, `js` | Selects TypeScript or JavaScript (`--frontend angular` auto-enforces `ts`) |
| `--dashboard` / `--no-dashboard` | Enabled by default when `--frontend != none` | Replaces framework default page with the Obsidian **Dynamic HyperII Dashboard** |
| `--with-agent-skill <target>` | `auto` *(default)*, `agents`, `claude`, `cursor`, `codex`, `agy`, `gemini`, `windsurf`, `copilot`, `all`, `none` | Installs the official offline **HyperII AI Agent Skill** bundle & IDE adapters |
| `-y`, `--yes` | `false` *(auto-enabled on non-TTY / `CI=true`)* | Non-interactive mode with deterministic defaults |
| `--dry-run` | `false` | Lists every planned file without creating directories or touching disk |
| `--force` | `false` | Allows writing into an existing non-empty directory / overwriting files |

## 3. Choose One of Four Presets

| Preset | Included Modules | Best For |
| :--- | :--- | :--- |
| **`web-app`** *(default)* | `contracts/app.hcs`, `backend/` (Rust), `client/` (TS/WASM adapter + minimal `index.html`), `TEMPLATE_NOTICE.md`, `AGENTS.md` | Full-stack web apps (drop adapter into React, Next.js, Vue, or Svelte) |
| **`api-service`** | `contracts/app.hcs`, `backend/` (Rust), `TEMPLATE_NOTICE.md`, `AGENTS.md` | Headless Rust microservices, gateways, and internal RPC backends |
| **`tool-cli`** | `contracts/app.hcs`, `client/` (TS/WASM adapter + Node entry), `TEMPLATE_NOTICE.md`, `AGENTS.md` | Desktop apps (Tauri/Electron), automation scripts, and CLI clients |
| **`ai-agent`** | `contracts/app.hcs`, `backend/` (Rust), `client/` (TS/WASM), pre-wired Layer 5 `0x05` / `0x04` hooks | Agentic workflows requiring `Tainted<T>` quarantine and Human Enclave approval |

## 4. Clear Customization Boundaries

Every generated source file begins with a structured header banner and uses three explicit inline markers so both engineers and AI coding assistants know what to preserve versus replace:

| Tag / Zone | Files & Sections | Guidance |
| :--- | :--- | :--- |
| **`[HYPERII-CORE — KEEP WIRE SAFETY]`** | `backend/src/main.rs` (Layer 1–5 init), `client/src/transport/hyperiiAdapter.ts` (`X-Wing`, `AEAD`, `FLIP`, `HCapTokenV3`, `0x04`/`0x05`) | **Keep intact.** Preserves post-quantum confidentiality, anti-replay, FLIP deduplication, and AI safety guarantees. |
| **`[CUSTOMIZE HERE]`** | `contracts/app.hcs`, `backend/src/handlers.rs`, `backend/Cargo.toml`, `client/package.json`, `.env.example` | **Tailor to your domain.** Plug in PostgreSQL (`sqlx`/`tokio-postgres`), SQLite, MongoDB, Tokio/Axum, or your own operations. |
| **`[REPLACE FREELY — DEMO SHELL ONLY]`** | `client/src/app/index.ts`, `client/index.html`, demo self-check block in `main.rs` | **Delete or swap freely.** Replace with React, Next.js, Vue, Tauri, Electron, Spring Boot, or production UIs. |

## 5. How to Manage & Upgrade a Scaffolded Project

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
- Every scaffolded project writes **`hyperii.install.manifest.json`** (matching the Windows Smart Installer schema: installer source, preset, profile, database, frontend stack/style/language, dashboard status, and agent skill target), **`hyperii.template.json`**, a tailored **`AGENTS.md`**, and the offline **`.agents/skills/hyperii/SKILL.md`** bundle (verified deterministically via `node .agents/skills/hyperii/scripts/verify-workspace.mjs .`).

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
