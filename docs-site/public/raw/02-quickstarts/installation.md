---
source_url: "https://hyperii.pages.dev/02-quickstarts/installation/"
markdown_url: "https://hyperii.pages.dev/raw/02-quickstarts/installation.md"
title: "Installation Guide (Windows .exe, CLI, Rust, npm & Docker)"
section: "Installation & Quickstarts"
version: "3.1.0"
description: "Complete end-to-end HyperII v3.1.0 GA installation guide (100% HyperII v3.0 wire-compatible) — interactive Setup Command Builder, least-privilege Windows Smart Installer (.exe), cross-platform CLIs, SLSA L3 verification, and troubleshooting."
---

> **Release v3.1.0 GA — 100% Wire-Compatible with HyperII v3.0 Protocol**
Every official HyperII **v3.1.0 GA** package is published directly from GitHub Actions via keyless **OIDC Trusted Publishing** (`SLSA Build Level 3`). Use the interactive builder below or pick the exact installation method for your platform.

Use `npx @hyperii/client init my-app --preset web-app --frontend react-vite --style tailwind --dashboard --with-agent-skill auto --yes` or `hyperii init ...` (100% flag parity).

## Quick Decision Matrix

| Your Goal | Recommended Method | Required Tools | Jump To |
| :--- | :--- | :--- | :--- |
| **Visual full-stack setup on Windows (fastest & easiest)** | **HyperII Smart Windows Installer (`.exe`)** | Windows 10/11 x64 (wizard can install missing tools via `winget`) | [Method 1](#method-1--official-windows-smart-installer-gui-exe) |
| **Cross-platform scaffold without installing Rust first** | **`npx @hyperii/client init`** | Node.js `20+` (`npm`) | [Method 3](#method-3--zero-rust-nodejs-scaffolder-npx-hyperiiclient-init) |
| **Native Rust CLI, contract linter & conformance runner** | **`cargo install hyperii-cli`** | Rust `1.93+` (`rustup`) | [Method 2](#method-2--native-rust-cli-hyperii-cli--path-setup) |
| **Add HyperII into an existing Rust or JS/TS repository** | **`cargo add hyperii`** / **`npm install @hyperii/client`** | Existing Rust or Node.js project | [Method 4](#method-4--existing-project-sdks--dockerghcr) |
| **Zero-install production gateway or CI conformance check** | **`docker pull ghcr.io/hyperii-protocol/hyperii-server:v3.1.0`** | Docker Engine / Docker Desktop | [Method 4](#method-4--existing-project-sdks--dockerghcr) |

---

## Method 1 — Official Windows Smart Installer (GUI `.exe`)

The official **HyperII v3.1.0 Smart Windows Installer** (`HyperII-Setup-v3.1.0-win-x64.exe`) is a standalone, least-privilege (`asInvoker`) C# / WPF classic Windows setup wizard that inspects your environment, scaffolds official HyperII v3.1.0 contracts and Rust backend, optionally provisions a complete modern `frontend/` stack wired to `@hyperii/client@3.1.0`, and replaces the generic framework welcome page with the animated **Dynamic HyperII Dashboard**.

> **Official v3.1.0 GA Download:** [HyperII-Setup-v3.1.0-win-x64.exe](https://github.com/hyperii-protocol/hyperii/releases/download/v3.1.0/HyperII-Setup-v3.1.0-win-x64.exe) | [hyperii-skill.zip](https://hyperii.pages.dev/skills/hyperii-skill.zip)

<a
    href="https://github.com/hyperii-protocol/hyperii/releases/download/v3.1.0/HyperII-Setup-v3.1.0-win-x64.exe"
    class="h2-download-cta"
    rel="noopener noreferrer"
  >
    Download Windows Installer (.exe)
  </a>
</div>

### Cryptographic Verification Box (SHA-256 + SLSA Provenance + npm Signatures)

Verify every downloaded artifact before running it ([`.sha256` checksum file](https://github.com/hyperii-protocol/hyperii/releases/download/v3.1.0/HyperII-Setup-v3.1.0-win-x64.exe.sha256)):
```powershell
# 1. Verify Windows Installer SHA-256 against the published v3.1.0 .sha256 release asset
Get-FileHash .\HyperII-Setup-v3.1.0-win-x64.exe -Algorithm SHA256

# 2. Verify GitHub Actions SLSA Build Provenance Attestation
gh attestation verify .\HyperII-Setup-v3.1.0-win-x64.exe --owner hyperii-protocol

# 3. Verify @hyperii/client npm SLSA Level 3 signatures
npm audit signatures
```

### System Requirements
- **Operating System:** Windows 10 (64-bit) or Windows 11 (64-bit).
- **Privileges:** Least-privilege Standard User (`asInvoker` manifest — zero UAC Administrator prompt required, matching `rustup`, `uv`, and VS Code User Setup). Optional global CLI `PATH` updates write cleanly to your User `PATH`.
- **Network Access:** Internet access to fetch official `v3.1.0` GA artifacts from `crates.io` and `npmjs.com`.
- **Toolchains:** Node.js `20+` (for `npx` / frontend scaffolding) and Rust `1.93+` (for compiling the Rust backend). If Node.js, Rustup, or Git is missing, Step 2 detects it automatically and offers optional one-click `winget` installation checkboxes.

> **Windows SmartScreen & Honest Binary Verification**
Every official `.exe` is built reproducibly on public GitHub Actions with `Company = hyperii-protocol` (`hyperii-team`), `asInvoker`, `longPathAware`, `SegmentHeap`, `.sha256` checksums, and **GitHub SLSA Build Provenance** (`gh attestation verify`). Official Windows binaries are currently unsigned open-source builds (SignPath Foundation signing hooks are pre-wired for future activation). On first download, Windows Defender SmartScreen may display *"Windows protected your PC"*. Verify the download URL, SHA-256 digest, and `gh attestation verify` output above (see [SECURITY.md](https://github.com/hyperii-protocol/hyperii/blob/main/SECURITY.md#windows-binary-integrity--signing-readiness)), then click **More info** → **Run anyway**.

### 8-Step Setup Wizard Walkthrough

1. **Welcome:** Resizable enterprise borderless shell (`1040 × 700`, Maximize/Restore enabled) with persistent interactive 8-step left rail, `v3.0.0 GA` badge, Zero-Telemetry Privacy Guarantee, and live UAC elevation + registry status indicators.
2. **License Agreement & System Pre-Flight Scan:** Accept the dual `Apache-2.0 OR MIT` license and review the live readiness table (`Windows Administrator`, `Node.js`, `npm`, `Rust / Cargo`, `Git`, `hyperii-cli`, and live `crates.io`/`npmjs.com` registry reachability). Check optional `winget` auto-install boxes if any prerequisite is missing.
3. **Smart Project Survey (Recommended Presets vs. Custom Manual Studio):** Click one of 4 workload cards (*Full-Stack Web App*, *Headless API Microservice*, *AI Agent & Human Enclave*, *CLI / Automation Tool*) under **Recommended Defaults**, or switch to **Custom Manual**—which immediately locks the preset cards and unlocks the Principal-Engineer **Custom Architect Studio** across Steps 4–6.
4. **Components (Recommended) OR Crates & 5-Layer Wire Studio (Custom Manual):** In Recommended mode, toggle core `.hcs` contracts, Rust backend, `@hyperii/client@3.0.0`, security metadata, `git init -b main`, global CLI + `PATH`, and desktop shortcut. In **Custom Manual**, configure individual Rust crate features (`client`, `server`, `ai-safety`, `routing`, `xdp`, `sim`, `hyperii-bridge`, `hyperii-ffi`), Bind Host/Port, Max Frame Size, FLIP lease TTL, CCBF sync cadence, rate limits, concurrency, worker threads, CPCP profile, Taint/HITL `0x04` policies, and **Export/Import Profile JSON**—backed by a live **Algorithmic Constraint Solver**.
5. **Destination (Recommended) OR Storage, Brokers, DevOps & Path (Custom Manual):** Pick your project slug and destination folder with live **Volume Disk Capacity Analyzer** and **Workspace Tree Preview**. In **Custom Manual**, also pick from **8 Enterprise Databases** (`PostgreSQL 18 JSONB`, `PostgreSQL 18 + Redis`, `MySQL 8.4`, `MariaDB 11.4`, `MongoDB 7`, `Oracle Database 23ai Free`, `SQLite`, or `Stateless`), **4 Cache/Message Brokers** (`None`, `Redis 7`, `NATS JetStream`, `Apache Kafka KRaft`), **3 Observability Stacks** (`Minimal`, `Prometheus`, `Full OpenTelemetry + Grafana LGTM`), plus Distroless Dockerfile, Nginx TLS 1.3, **Kubernetes `deploy/k8s.yaml`**, **VS Code `.devcontainer`**, and GitHub Actions CI.
6. **Optional `frontend/` Stack, Polyglot Clients & `.hcs` Operations:** Pick one of **6 supported web frameworks**, **3 Styling Options** (`Tailwind CSS`, `Modern Custom CSS`, `CSS Modules`), and `TypeScript` / `JavaScript` (auto-locked to TypeScript for Angular), keep **Dynamic HyperII Dashboard** enabled, and toggle optional **`npm run build`** verification. In **Custom Manual**, also add polyglot **Node.js/TS**, **Python 3 `ctypes` FFI**, and **C99 `main.c` FFI** starter clients plus custom `.hcs` contract operations.
7. **Review & Live Installation Engine:** Inspect structured 4-card summary confirmation and click **Install Now**. Track the 5-stage visual pipeline (`Pre-Flight → HyperII Core → Frontend → Verify & Git → Finalize`), live `mm:ss` timer, and color-coded collapsible console with **Copy Log**, **Save Log**, clean mid-flight **Abort**, and **Retry** support.
8. **Setup Complete:** View total elapsed time, one-click **Copy Path**, verified milestones (including `hyperii-install.log`), and toggle post-install launchers (File Explorer, Visual Studio Code, or `npm run dev` + Dynamic HyperII Dashboard).

### Supported Frontend Stacks (Smart Installer)

| Frontend Framework | Languages | Styling Options | Dashboard Entry Injected |
| :--- | :--- | :--- | :--- |
| **React + Vite** | TypeScript / JavaScript | Tailwind CSS v4, Modern Custom CSS, CSS Modules | `frontend/src/App.tsx` (`.jsx`) + `src/lib/hyperiiBridge.ts` |
| **React + Next.js** (App Router) | TypeScript / JavaScript | Tailwind CSS, Modern Custom CSS, CSS Modules | `frontend/src/app/page.tsx` (`.jsx`) + `src/lib/hyperiiBridge.ts` |
| **Vue 3 + Vite** | TypeScript / JavaScript | Tailwind CSS v4, Modern Custom CSS, CSS Modules | `frontend/src/App.vue` + `src/lib/hyperiiBridge.ts` |
| **Nuxt 3** | TypeScript | Tailwind CSS, Modern Custom CSS, CSS Modules | `frontend/app/app.vue` (or `app.vue`) + `lib/hyperiiBridge.ts` |
| **Angular + TypeScript** | TypeScript (enforced) | Tailwind CSS, Modern Custom CSS, CSS Modules | `frontend/src/app/app.ts` (or `app.component.ts`) + `src/lib/hyperiiBridge.ts` |
| **Svelte + Vite** | TypeScript / JavaScript | Tailwind CSS v4, Modern Custom CSS, CSS Modules | `frontend/src/App.svelte` + `src/lib/hyperiiBridge.ts` |

> **Instant Visual Proof: The Dynamic HyperII Dashboard**
When you run `npm run dev` inside `frontend/`, the injected Obsidian + Angled Blue × Evil Purple **Dynamic HyperII Dashboard** displays your exact project name, selected stack badge, `@hyperii/client@3.0.0` status, an interactive **Five-Layer Defense Explorer (`L1`–`L5`)**, and a live 5-stage **Simulate Wire Verification** sequence. It has zero external icon dependencies and begins with `// [REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD]` so you can edit or replace it whenever ready.

### Post-Install Verification Checklist (Windows `.exe`)

```powershell
# 1. Confirm generated workspace files
Get-ChildItem "<your-project-dir>"
# Expected: hyperii.install.manifest.json, hyperii.defense.profile.json, contracts/, backend/, frontend/

# 2. Inspect your recorded install manifest
Get-Content "<your-project-dir>\hyperii.install.manifest.json"

# 3. Verify frontend production build and launch the Dynamic HyperII Dashboard
cd "<your-project-dir>\frontend"
npm run build
npm run dev
```

---

## Method 2 — Native Rust CLI (`hyperii-cli`) & `PATH` Setup

Best for backend engineers, Linux/macOS workstations, CI pipelines, and developers running `hyperii verify-vectors`, `hyperii certify`, or `hyperii contract lint`.

### 1. Install `hyperii-cli` from `crates.io`

```bash
# Requires Rust 1.93+ (verify with: rustc --version)
cargo install hyperii-cli --locked

# Verify installation and version
hyperii --version
# Expected output: hyperii 3.1.0

# Run cryptographic golden vectors and 5-layer conformance checks
hyperii verify-vectors
hyperii certify
```

### 2. Scaffold Projects & Frontends With Full CLI Parity

Both `hyperii init` and `npx @hyperii/client init` support an **interactive terminal wizard** (on TTY terminals without `--yes`) and **100% non-interactive flags** (auto-enabled on `CI=true` / pipes or with `--yes`) matching the Windows `.exe` Smart Installer:

```bash
# Preview files safely before writing to disk
hyperii init my-app --preset web-app --frontend react-vite --style tailwind --db sqlite --dry-run

# Non-interactive full-stack scaffold (Rust backend + React/Vite/Tailwind + Dynamic Dashboard + SQLite + AI Skill)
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

# Install or verify the official HyperII AI Agent Skill in any existing repository
hyperii skill install --target auto
hyperii skill check
```

### 3. Cross-Platform `PATH` Configuration (If `hyperii` Is Not Recognized)

  
#### Windows (PowerShell)

```powershell
# Add Cargo's bin directory to your User PATH permanently
$cargoBin = "$env:USERPROFILE\.cargo\bin"
$current = [Environment]::GetEnvironmentVariable("Path", "User")
if ($current -notlike "*$cargoBin*") {
  [Environment]::SetEnvironmentVariable("Path", "$current;$cargoBin", "User")
}
# Open a NEW PowerShell window, then verify:
hyperii --version
```
  
  
#### Linux (bash / zsh)

```bash
# Add Cargo's bin directory to ~/.bashrc or ~/.zshrc
echo 'export PATH="$HOME/.cargo/bin:$PATH"' >> ~/.bashrc
source ~/.bashrc

# Verify:
which hyperii && hyperii --version
```
  
  
#### macOS (zsh)

```bash
# Add Cargo's bin directory to ~/.zshrc
echo 'export PATH="$HOME/.cargo/bin:$PATH"' >> ~/.zshrc
source ~/.zshrc

# Verify:
which hyperii && hyperii --version
```
  

---

## Method 3 — Zero-Rust Node.js Scaffolder (`npx @hyperii/client init`)

Best for frontend/TypeScript developers or teams that want to scaffold a complete HyperII project with **only Node.js `20+`** installed (no Rust compiler needed to run the browser WebAssembly driver).

```bash
# Option A: Interactive TTY setup wizard (or pass --yes for CI / AI agents)
npx @hyperii/client init my-app

# Full-stack non-interactive scaffold with Vue 3 + Dynamic HyperII Dashboard + AI Agent Skill
npx @hyperii/client init my-app \
  --preset ai-agent \
  --frontend vue-vite \
  --style css \
  --lang ts \
  --dashboard \
  --with-agent-skill auto \
  --yes

# Preview files without touching disk
npx @hyperii/client init my-app --preset ai-agent --frontend nextjs --dry-run

# Install the official HyperII AI Agent Skill offline into an existing repo
npx @hyperii/client skill install --target all

# Option B: Install the CLI globally
npm install -g @hyperii/client
hyperii-init my-app --preset web-app --yes
```

**Expected output:** Generates `hyperii.install.manifest.json`, `contracts/app.hcs`, optional `backend/`, `client/`, `frontend/` (with the Obsidian **Dynamic HyperII Dashboard** and `hyperiiBridge`), optional `config/database.example.toml`, `hyperii.defense.profile.json`, `AGENTS.md`, and `.agents/skills/hyperii/SKILL.md`. Both CLIs are 100% opt-in (zero `postinstall` mutations) and refuse to overwrite existing files unless `--force` is passed.

---

## Method 4 — Existing Project SDKs & Docker/GHCR

### Add HyperII to an Existing Rust Project
```bash
cargo add hyperii
# Optional feature flags: client, server, ai-safety, routing, xdp, sim, full
cargo add hyperii --features full
```

### Add `@hyperii/client` to an Existing Web / TypeScript Project
```bash
npm install @hyperii/client

# Verify cryptographic SLSA Build Level 3 provenance & Sigstore signatures
npm audit signatures
```
Expected `npm audit signatures` result: `verified registry signatures` and `verified attestations` with **0 invalid signatures**.

### Pull & Verify the Hardened Distroless Container (`ghcr.io`)
```bash
docker pull ghcr.io/hyperii-protocol/hyperii-server:v3.1.0

# Run built-in cryptographic golden vectors & conformance certification
docker run --rm ghcr.io/hyperii-protocol/hyperii-server:v3.1.0 verify-vectors
docker run --rm ghcr.io/hyperii-protocol/hyperii-server:v3.1.0 certify
```

---

## Bulletproof Troubleshooting & Recovery

| Symptom / Error | Root Cause | Exact Fix |
| :--- | :--- | :--- |
| `'hyperii' is not recognized` (Windows) or `command not found: hyperii` (Linux/macOS) | `~/.cargo/bin` is not in the active shell's `PATH`, or terminal was not restarted after installation. | Follow [PATH Setup](#3-cross-platform-path-configuration-if-hyperii-is-not-recognized) above, then **close and reopen** your terminal window. |
| Windows SmartScreen *"Windows protected your PC"* dialog | Newly published open-source `.exe` binary from GitHub Releases. | Confirm the URL is `https://github.com/hyperii-protocol/hyperii/releases/download/v3.1.0/HyperII-Setup-v3.1.0-win-x64.exe`, verify SHA-256 & `gh attestation verify`, then click **More info → Run anyway**. |
| PowerShell *"running scripts is disabled on this system"* | Default Windows PowerShell `Restricted` execution policy blocks `.ps1` / `npm.ps1` shims. | Run once in PowerShell: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| Rust build error mentioning MSRV or edition features | Installed `rustc` is older than `1.93`. | Run `rustup update stable && rustc --version` and confirm `>= 1.93.0`. |
| `npm` / `npx` syntax or ESM errors | Installed Node.js is older than `20.0.0`. | Upgrade to Node.js `20 LTS` or `22/24 LTS` (`winget install OpenJS.NodeJS.LTS` on Windows) and re-run `node -v`. |
| Scaffolder refuses to write into existing directory | Built-in safety guard prevents accidental file overwrites. | Choose a new project name, or explicitly enable overwrite (`--force` in CLI / *"Allow installing into an existing non-empty folder"* in the Windows `.exe`). |
| `EADDRINUSE` / port already in use during `npm run dev` | Another local dev server is listening on port `5173` or `3000`. | Start on another port: `npm run dev -- --port 5180` (Vite) or `npm run dev -- -p 3005` (Next.js). |
| Need to upgrade HyperII without losing custom app code | Re-scaffolding is unnecessary for minor/patch updates. | Run `cargo update -p hyperii` (Rust) and `npm update @hyperii/client` (frontend). Your custom files stay untouched. |

---

## Next Steps After Installation

- **Need step-by-step Rust, Node.js, Git & Docker install instructions from scratch?** See [Complete Environment Setup (First-Time Setup)](/02-quickstarts/environment-setup/).
- **Explore the 4 starter presets and customization boundaries:** Read [Universal Starter Template](/02-quickstarts/starter-template/).
- **Write your first Rust backend handler:** Continue to [Rust Server Quickstart](/02-quickstarts/rust-server/).
- **Wire the Browser WebAssembly client:** Continue to [Browser WASM & TypeScript Quickstart](/02-quickstarts/browser-wasm-client/).
