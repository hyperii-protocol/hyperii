---
source_url: "https://hyperii.pages.dev/02-quickstarts/installation/"
markdown_url: "https://hyperii.pages.dev/raw/02-quickstarts/installation.md"
title: "Installation Guide (Windows .exe, CLI, Rust, npm & Docker)"
section: "Installation & Quickstarts"
version: "3.0.0"
description: "Complete end-to-end HyperII v3.0.0 GA installation guide — download the official Windows Smart Installer (.exe), run cross-platform CLI scaffolders, configure PATH, verify SLSA L3 provenance, and troubleshoot common setup issues."
---

> **Choose Your Fastest Path**
Every official HyperII v3.0.0 GA package is published directly from GitHub Actions via keyless **OIDC Trusted Publishing** (`SLSA Build Level 3`). Pick the installation method below that matches your operating system and project setup.

## Quick Decision Matrix

| Your Goal | Recommended Method | Required Tools | Jump To |
| :--- | :--- | :--- | :--- |
| **Visual full-stack setup on Windows (fastest & easiest)** | **HyperII Smart Windows Installer (`.exe`)** | Windows 10/11 x64 (wizard can install missing tools via `winget`) | [Method 1](#method-1--official-windows-smart-installer-gui-exe) |
| **Cross-platform scaffold without installing Rust first** | **`npx @hyperii/client init`** | Node.js `20+` (`npm`) | [Method 3](#method-3--zero-rust-nodejs-scaffolder-npx-hyperiiclient-init) |
| **Native Rust CLI, contract linter & conformance runner** | **`cargo install hyperii-cli`** | Rust `1.93+` (`rustup`) | [Method 2](#method-2--native-rust-cli-hyperii-cli--path-setup) |
| **Add HyperII into an existing Rust or JS/TS repository** | **`cargo add hyperii`** / **`npm install @hyperii/client`** | Existing Rust or Node.js project | [Method 4](#method-4--existing-project-sdks--dockerghcr) |
| **Zero-install production gateway or CI conformance check** | **`docker pull ghcr.io/hyperii-protocol/hyperii-server:v3.0.0`** | Docker Engine / Docker Desktop | [Method 4](#method-4--existing-project-sdks--dockerghcr) |

---

## Method 1 — Official Windows Smart Installer (GUI `.exe`)

The official **HyperII v3.0.0 Smart Windows Installer** (`HyperII-Setup-v3.0.0-win-x64.exe`) is a standalone C# / WPF classic Windows setup wizard that inspects your environment, scaffolds official HyperII v3.0.0 contracts and Rust backend, optionally provisions a complete modern `frontend/` stack wired to `@hyperii/client@3.0.0`, and replaces the generic framework welcome page with the animated **Dynamic HyperII Dashboard**.

> **Official Windows Smart Installer (v3.0.0 GA):** [Download HyperII-Setup-v3.0.0-win-x64.exe](https://github.com/hyperii-protocol/hyperii/releases/download/v3.0.0/HyperII-Setup-v3.0.0-win-x64.exe)

<a
    href="https://github.com/hyperii-protocol/hyperii/releases/download/v3.0.0/HyperII-Setup-v3.0.0-win-x64.exe"
    class="h2-download-cta"
    rel="noopener noreferrer"
  >
    Download Windows Installer (.exe)
  </a>
</div>

**SHA-256 Checksum ([`.sha256` file](https://github.com/hyperii-protocol/hyperii/releases/download/v3.0.0/HyperII-Setup-v3.0.0-win-x64.exe.sha256)) & SLSA Provenance:**
```powershell
# Expected: 252fe8fe349dc59833dec3185358385ea6f782d58fa6522303b68923d6e965ad
certutil -hashfile HyperII-Setup-v3.0.0-win-x64.exe SHA256

# Verify GitHub Actions SLSA Build Provenance Attestation
gh attestation verify HyperII-Setup-v3.0.0-win-x64.exe --owner hyperii-protocol
```

### System Requirements
- **Operating System:** Windows 10 (64-bit) or Windows 11 (64-bit).
- **Privileges (Zero Admin Required):** Runs in **least-privilege user mode (`asInvoker`)**—matching modern tools like `rustup`, `uv`, and VS Code User Setup. HyperII Setup never triggers a Windows UAC Administrator prompt and restricts optional `PATH` registration strictly to your **User `PATH`**. *(Only optional third-party `winget` installs like Node.js/Git may show their own standard OS prompt if missing and selected by the user.)*
- **Network Access:** Internet access to fetch official `v3.0.0` GA artifacts from `crates.io` and `npmjs.com`.
- **Toolchains:** Node.js `20+` (for `npx` / frontend scaffolding) and Rust `1.93+` (for compiling the Rust backend). If Node.js, Rustup, or Git is missing, Step 2 detects it automatically and offers optional one-click `winget` installation checkboxes.

> **Windows SmartScreen & SLSA Provenance Verification**
1. **Least-Privilege Execution (No Admin UAC Prompt):** `HyperII-Setup-v3.0.0-win-x64.exe` uses `asInvoker`, writes strictly inside your selected workspace folder and optional User `PATH`, and never requests Administrator rights.
2. **Windows Defender SmartScreen:** Every official `.exe` is built reproducibly on public GitHub Actions with `Company = hyperii-protocol` (`hyperii-team`), `longPathAware`, `SegmentHeap`, `.sha256` checksums, and **GitHub SLSA Build Provenance** (`gh attestation verify`). Until public download reputation or an OSS Authenticode certificate is active, SmartScreen may show *"Windows protected your PC"* on first download. Verify the download URL, SHA-256, and SLSA attestation above (see [SECURITY.md](https://github.com/hyperii-protocol/hyperii/blob/main/SECURITY.md#windows-binary-integrity--signing-readiness)), then click **More info** → **Run anyway**.

### 8-Step Setup Wizard Walkthrough

1. **Welcome:** Resizable enterprise borderless shell (`1040 × 700`, Maximize/Restore enabled) with persistent interactive 8-step left rail, `v3.0.0 GA` badge, Zero-Telemetry Privacy Guarantee, and live **Least-Privilege User Mode (No Admin Required)** + registry status indicators.
2. **License Agreement & System Pre-Flight Scan:** Accept the dual `Apache-2.0 OR MIT` license and review the live readiness table (`Execution Mode: Least-Privilege User Mode`, `Node.js`, `npm`, `Rust / Cargo`, `Git`, `hyperii-cli`, and live `crates.io`/`npmjs.com` registry reachability). Check optional `winget` auto-install boxes if any prerequisite is missing.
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
# Expected output: hyperii 3.0.0

# Run cryptographic golden vectors and 5-layer conformance checks
hyperii verify-vectors
hyperii certify
```

### 2. Scaffold Any of the 4 Official Presets

```bash
# Preview files safely before writing to disk
hyperii init my-app --preset web-app --dry-run

# Create a project using one of the 4 official presets:
#   web-app | api-service | tool-cli | ai-agent
hyperii init my-app --preset web-app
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
# Option A: Zero-install one-shot scaffolder (recommended)
npx @hyperii/client init my-app --preset web-app

# Preview files without touching disk
npx @hyperii/client init my-app --preset ai-agent --dry-run

# Option B: Install the CLI globally
npm install -g @hyperii/client
hyperii-init my-app --preset web-app
```

**Expected output:** Prints the scaffolded file manifest (`contracts/app.hcs`, `backend/`, `client/`, `TEMPLATE_NOTICE.md`, `AGENTS.md`) and exact next commands. Both `hyperii init` and `npx @hyperii/client init` are 100% opt-in (zero `postinstall` mutations) and refuse to overwrite existing files unless `--force` is passed.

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
docker pull ghcr.io/hyperii-protocol/hyperii-server:v3.0.0

# Run built-in cryptographic golden vectors & conformance certification
docker run --rm ghcr.io/hyperii-protocol/hyperii-server:v3.0.0 verify-vectors
docker run --rm ghcr.io/hyperii-protocol/hyperii-server:v3.0.0 certify
```

---

## Bulletproof Troubleshooting & Recovery

| Symptom / Error | Root Cause | Exact Fix |
| :--- | :--- | :--- |
| `'hyperii' is not recognized` (Windows) or `command not found: hyperii` (Linux/macOS) | `~/.cargo/bin` is not in the active shell's `PATH`, or terminal was not restarted after installation. | Follow [PATH Setup](#3-cross-platform-path-configuration-if-hyperii-is-not-recognized) above, then **close and reopen** your terminal window. |
| Windows SmartScreen *"Windows protected your PC"* dialog | Newly published open-source `.exe` binary from GitHub Releases. | Confirm the URL is `https://github.com/hyperii-protocol/hyperii/releases/download/v3.0.0/HyperII-Setup-v3.0.0-win-x64.exe`, then click **More info → Run anyway**. |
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
