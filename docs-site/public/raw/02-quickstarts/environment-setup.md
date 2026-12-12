---
source_url: "https://hyperii.pages.dev/02-quickstarts/environment-setup/"
markdown_url: "https://hyperii.pages.dev/raw/02-quickstarts/environment-setup.md"
title: "Complete Environment Setup (From Scratch)"
section: "Installation & Quickstarts"
version: "3.0.0"
description: "Step-by-step from-scratch setup on Windows, macOS, and Linux for Git, Rust 1.93+, Node.js, Docker, and C/C++ build toolchains before running HyperII v3.0.0."
---

> **Plain-English Summary**
**Start here if you have never installed Rust, Node.js, or Docker before.** This page walks through every single prerequisite from Step 0 on **Windows**, **macOS**, and **Linux** with exact expected output. Already have Node.js or want the 1-click **Windows Smart Installer (`.exe`)**? Go directly to the **[Multi-Path Installation Guide](/02-quickstarts/installation/)**.

## Step 0 — Pick Only the Tools Your Track Needs

You do **not** need to install everything if you only want one piece of HyperII. Check your goal in the table below:

| What You Want to Do | Git | C/C++ Linker + Rust (`>= 1.93`) | Node.js (`>= 20`) & npm | Docker | WASM Source Tools |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Web / TypeScript / Node.js Client Only** (`@hyperii/client`) | Optional | No | **Yes** | No | No |
| **Rust Server or CLI Only** (`hyperii`, `hyperii-cli`) | **Yes** | **Yes** | No | No | No |
| **Full-Stack Starter (`web-app` or `ai-agent`)** | **Yes** | **Yes** | **Yes** | Optional | No |
| **Pre-Built Docker Server Only** (`ghcr.io`) | No | No | No | **Yes** | No |
| **Build Full Monorepo / WASM From Source** | **Yes** | **Yes** | **Yes** | Optional | **Yes** |

---

## Step 1 — Open a Terminal & Check What Is Already Installed

Before installing anything, open your operating system's terminal and check which tools are already on your computer.

  
#### Windows (PowerShell)

    1. Press the **Windows key**, type **`PowerShell`** (or **Windows Terminal**), and press **Enter**.
    2. Paste this check block and press **Enter**:

    ```powershell
    git --version
    rustc --version
    cargo --version
    node --version
    npm --version
    docker --version
    ```

    Any tool that prints a version number is already installed. Any line that says *"is not recognized as the name of a cmdlet"* needs to be installed in the steps below.
  

  
#### macOS (Terminal)

    1. Press **`⌘ + Space`**, type **`Terminal`**, and press **Enter**.
    2. Run:

    ```bash
    git --version; rustc --version; cargo --version; node --version; npm --version; docker --version
    ```

    Any line printing `command not found` will be installed in the steps below.
  

  
#### Linux (Bash / Zsh)

    1. Open your terminal (`Ctrl + Alt + T` on Ubuntu/GNOME).
    2. Run:

    ```bash
    for cmd in git rustc cargo node npm docker; do
      printf "%-8s -> " "$cmd"
      command -v "$cmd" >/dev/null && "$cmd" --version || echo "NOT INSTALLED"
    done
    ```
  

---

## Step 2 — Install Git (Version Control)

Skip this step if `git --version` already printed a version (`git version 2.x`).

  
#### Windows (PowerShell)

    
      1. Install Git via Windows Package Manager (`winget`):

         ```powershell
         winget install --id Git.Git -e --source winget
         ```

         *(If `winget` is unavailable, download the official installer from [git-scm.com/download/win](https://git-scm.com/download/win) and click **Next** with defaults.)*

      2. **Close and reopen PowerShell** so `git` is added to your `PATH`.

      3. Verify:

         ```powershell
         git --version
         # Expected: git version 2.4x.x.windows.x
         ```
    
  

  
#### macOS (Terminal)

    
      1. Install Apple's Xcode Command Line Tools (this installs **both Git and the C/C++ compiler/linker** needed for Rust in one step):

         ```bash
         xcode-select --install
         ```

      2. Click **Install** in the popup dialog and wait for it to finish.

      3. Verify:

         ```bash
         git --version
         # Expected: git version 2.x (Apple Git-xxx)
         ```
    
  

  
#### Linux (Bash / Zsh)

    
      1. Install Git using your distribution's package manager:

         ```bash
         # Ubuntu / Debian
         sudo apt-get update && sudo apt-get install -y git curl ca-certificates

         # Fedora / RHEL
         sudo dnf install -y git curl ca-certificates

         # Arch Linux
         sudo pacman -S --needed git curl ca-certificates
         ```

      2. Verify:

         ```bash
         git --version
         # Expected: git version 2.4x.x
         ```
    
  

---

## Step 3 — Install System C/C++ Linker (Required for Rust)

Rust compiles native binaries using your operating system's system linker. Skipping this step is the #1 cause of first-time Rust build errors (`linker 'link.exe' not found` or `cc not found`).

*(Skip Steps 3 and 4 if you only want the Browser/Node.js `@hyperii/client` SDK or Docker container.)*

  
#### Windows (PowerShell)

    
      1. Install the **Microsoft Visual Studio C++ Build Tools** (free, no full IDE required):

         ```powershell
         winget install --id Microsoft.VisualStudio.2022.BuildTools -e --override "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
         ```

         *(Or download [Build Tools for Visual Studio](https://visualstudio.microsoft.com/visual-cpp-build-tools/), launch the installer, check **"Desktop development with C++"**, and click **Install**.)*

      2. Wait until installation finishes (typically 3–5 minutes) and **restart PowerShell**.
    
  

  
#### macOS (Terminal)

    If you ran `xcode-select --install` in Step 2, your C/C++ linker (`clang`) is already installed. Verify with:

    ```bash
    cc --version
    # Expected: Apple clang version 15.x / 16.x
    ```
  

  
#### Linux (Bash / Zsh)

    Install `gcc`/`cc`, `pkg-config`, and standard build utilities:

    ```bash
    # Ubuntu / Debian
    sudo apt-get update && sudo apt-get install -y build-essential pkg-config libssl-dev

    # Fedora / RHEL
    sudo dnf groupinstall -y "Development Tools" && sudo dnf install -y pkg-config openssl-devel

    # Arch Linux
    sudo pacman -S --needed base-devel pkgconf openssl
    ```

    Verify:

    ```bash
    cc --version
    # Expected: cc (Ubuntu ...) 13.x or 14.x
    ```
  

---

## Step 4 — Install Rust Toolchain (`rustc >= 1.93` & `cargo`)

HyperII's Minimum Supported Rust Version (**MSRV**) is **`1.93`**.

  
#### Windows (PowerShell)

    
      1. Install `rustup` (the official Rust toolchain manager):

         ```powershell
         winget install --id Rustlang.Rustup -e --source winget
         ```

         *(Or download `rustup-init.exe` from [rustup.rs](https://rustup.rs/) and choose Option `1` — Proceed with standard installation.)*

      2. **Close and reopen PowerShell** so `%USERPROFILE%\.cargo\bin` loads into your `PATH`.

      3. Ensure the latest stable Rust compiler and standard components (`rustfmt`, `clippy`) are active:

         ```powershell
         rustup default stable
         rustup update stable
         rustup component add rustfmt clippy
         ```

      4. Verify:

         ```powershell
         rustc --version
         cargo --version
         # Expected: rustc 1.93.0 (or newer) & cargo 1.93.0 (or newer)
         ```
    
  

  
#### macOS (Terminal)

    
      1. Run the official `rustup` installer and press **Enter** for default installation (`1`):

         ```bash
         curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
         ```

      2. Activate Cargo in your current shell (or close and reopen Terminal):

         ```bash
         source "$HOME/.cargo/env"
         ```

      3. Ensure stable toolchain + formatter + linter are installed:

         ```bash
         rustup default stable
         rustup update stable
         rustup component add rustfmt clippy
         ```

      4. Verify:

         ```bash
         rustc --version && cargo --version
         # Expected: rustc 1.93.0 (or newer)
         ```
    
  

  
#### Linux (Bash / Zsh)

    
      1. Run the official `rustup` installer and press **Enter** for default installation (`1`):

         ```bash
         curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
         ```

      2. Activate Cargo in your current shell (or reopen your terminal):

         ```bash
         source "$HOME/.cargo/env"
         ```

      3. Ensure stable toolchain + `rustfmt` + `clippy` are ready:

         ```bash
         rustup default stable
         rustup update stable
         rustup component add rustfmt clippy
         ```

      4. Verify:

         ```bash
         rustc --version && cargo --version
         # Expected: rustc 1.93.0 (or newer)
         ```
    
  

---

## Step 5 — Install Node.js (`>= 20 LTS`) & npm (`>= 10`)

Required for `@hyperii/client`, the `npx @hyperii/client init` scaffolder, Vite/Next.js apps, and the Astro documentation site. **Node.js 24 LTS** (or 20/22 LTS) is recommended.

  
#### Windows (PowerShell)

    
      1. Install Node.js LTS via `winget`:

         ```powershell
         winget install --id OpenJS.NodeJS.LTS -e --source winget
         ```

         *(Or download the Windows `.msi` LTS installer from [nodejs.org](https://nodejs.org/).)*

      2. **Close and reopen PowerShell** so `node`, `npm`, and `npx` are on your `PATH`.

      3. Allow local PowerShell scripts if Windows blocks `npm.ps1` / `npx.ps1`:

         ```powershell
         Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
         ```

      4. Verify:

         ```powershell
         node --version
         npm --version
         # Expected: v20.x / v22.x / v24.x and npm 10.x / 11.x
         ```
    
  

  
#### macOS (Terminal)

    
      1. Install Node.js LTS via Homebrew (or download from [nodejs.org](https://nodejs.org/)):

         ```bash
         brew install node@24
         # Or latest stable Node:
         brew install node
         ```

         *(Alternatively, install via `nvm`: `curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash` → reopen terminal → `nvm install --lts`.)*

      2. Verify:

         ```bash
         node --version && npm --version
         # Expected: v20.x / v22.x / v24.x and npm 10.x / 11.x
         ```
    
  

  
#### Linux (Bash / Zsh)

    
      1. Install Node.js 24 LTS via NodeSource (Ubuntu/Debian) or `nvm`:

         ```bash
         # Ubuntu / Debian (NodeSource 24.x LTS)
         curl -fsSL https://deb.nodesource.com/setup_24.x | sudo -E bash -
         sudo apt-get install -y nodejs

         # Any Linux distro via nvm (no sudo required)
         curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash
         source ~/.bashrc
         nvm install --lts
         ```

      2. Verify:

         ```bash
         node --version && npm --version
         # Expected: v20.x / v22.x / v24.x and npm 10.x / 11.x
         ```
    
  

---

## Step 6 — Install Docker (Optional — Container & Production Track)

Install Docker if you want to pull and run the pre-built distroless HyperII server container (`ghcr.io/hyperii-protocol/hyperii-server:v3.0.0`) or run isolated Docker Compose stacks.

  
#### Windows (PowerShell)

    
      1. Ensure WSL 2 is enabled (run once as Administrator if never enabled):

         ```powershell
         wsl --install
         ```

      2. Install Docker Desktop:

         ```powershell
         winget install --id Docker.DockerDesktop -e --source winget
         ```

      3. Launch **Docker Desktop** from the Start menu and wait until the status indicator shows **Engine running**.

      4. Verify:

         ```powershell
         docker --version
         docker info --format "{{.ServerVersion}}"
         ```
    
  

  
#### macOS (Terminal)

    
      1. Install Docker Desktop (Apple Silicon or Intel) from [docs.docker.com/desktop/mac](https://docs.docker.com/desktop/install/mac-install/) or via Homebrew:

         ```bash
         brew install --cask docker
         ```

      2. Open **Docker** from Applications and wait for the whale icon to show running.

      3. Verify:

         ```bash
         docker --version && docker info --format "{{.ServerVersion}}"
         ```
    
  

  
#### Linux (Bash / Zsh)

    
      1. Install Docker Engine + Compose plugin (Ubuntu/Debian example):

         ```bash
         curl -fsSL https://get.docker.com | sudo sh
         ```

      2. Allow your user to run `docker` without `sudo`:

         ```bash
         sudo usermod -aG docker "$USER"
         newgrp docker
         ```

      3. Start and verify:

         ```bash
         sudo systemctl enable --now docker
         docker --version && docker info --format "{{.ServerVersion}}"
         ```
    
  

---

## Step 7 — Install WebAssembly Source Tools (Optional — Contributors Only)

You **do NOT need this step** to use `@hyperii/client` from npm (the compiled `.wasm` binary is already bundled inside the npm package!). Install these **only** if you plan to recompile `crates/hyperii-wasm` from Rust source:

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --locked
wasm-bindgen --version
```

---

## Step 8 — Run Your Complete Environment Preflight Check

Run this single check to confirm your machine is 100% ready before installing HyperII:

  
#### Windows (PowerShell)

    ```powershell
    Write-Host "Git   : $(git --version)"
    Write-Host "Rust  : $(rustc --version)"
    Write-Host "Cargo : $(cargo --version)"
    Write-Host "Node  : $(node --version)"
    Write-Host "npm   : $(npm --version)"
    ```
  

  
#### macOS / Linux

    ```bash
    echo "Git   : $(git --version)"
    echo "Rust  : $(rustc --version)"
    echo "Cargo : $(cargo --version)"
    echo "Node  : $(node --version)"
    echo "npm   : $(npm --version)"
    ```
  

### Expected Preflight Output

```text
Git   : git version 2.45+
Rust  : rustc 1.93.0 (or newer)
Cargo : cargo 1.93.0 (or newer)
Node  : v20.x / v22.x / v24.x
npm   : 10.x / 11.x
```

---

## Step 9 — Install & Run HyperII v3.0.0 (All 5 Possible Paths)

Now pick whichever path matches your project—each one works out of the box with zero hidden install scripts.

### Path A — Fastest Start: Scaffold a Complete Starter Project (All 4 Presets)

Best when starting a brand-new project. Choose either the **npm CLI** (zero Rust compile wait to scaffold) or the **Rust CLI** (`hyperii-cli`):

  
#### Via npm / npx (Instant)

    
      1. Preview files safely first without touching disk (`--dry-run`):

         ```bash
         npx --yes @hyperii/client init my-hyperii-app --preset web-app --dry-run
         ```

      2. Create your project (choose `web-app`, `api-service`, `tool-cli`, or `ai-agent`):

         ```bash
         npx --yes @hyperii/client init my-hyperii-app --preset web-app
         ```

      3. Enter the generated backend and verify it builds cleanly against `crates.io`:

         ```bash
         cd my-hyperii-app/backend
         cargo run
         ```

      4. In a second terminal, install the generated web/TS client dependencies:

         ```bash
         cd my-hyperii-app/client
         npm install
         ```
    
  

  
#### Via Rust CLI (hyperii-cli)

    
      1. Install the official `hyperii` binary globally from `crates.io`:

         ```bash
         cargo install hyperii-cli --locked
         ```

      2. Verify the CLI and run the built-in cryptographic test vectors (`TV-1..TV-4`):

         ```bash
         hyperii --help
         hyperii verify-vectors
         hyperii certify
         ```

      3. Scaffold your starter project (`web-app`, `api-service`, `tool-cli`, or `ai-agent`):

         ```bash
         hyperii init my-hyperii-app --preset api-service --name "Order Service"
         cd my-hyperii-app/backend
         cargo run
         ```
    
  

See [Universal Starter Template & Scaffolder](/02-quickstarts/starter-template/) for full details on `[HYPERII-CORE]` vs. `[CUSTOMIZE HERE]` zones.

---

### Path B — Add HyperII to an Existing Rust Project

  1. Navigate into your existing Rust crate (or create one with `cargo new my-api && cd my-api`).

  2. Add the unified `hyperii` facade crate (automatically resolves `3.0.0` GA):

     ```bash
     cargo add hyperii
     ```

     *(Need hardware XDP or chaos simulation? Add optional features: `cargo add hyperii --features full`.)*

  3. Verify compilation:

     ```bash
     cargo check
     ```

Continue with the full code walkthrough in [Rust Server Quickstart](/02-quickstarts/rust-server/).

---

### Path C — Add HyperII to an Existing Web / TypeScript / Node.js App

Works directly in **Vite, Next.js, Webpack, React, Vue, Svelte, and Node.js 20+ ESM** with zero bundler WASM plugins.

  1. Navigate into your frontend or Node.js directory (or create one with `mkdir my-web && cd my-web && npm init -y`).

  2. Install `@hyperii/client`:

     ```bash
     npm install @hyperii/client
     ```

  3. *(Recommended — Zero-Trust Supply Chain Check)* Cryptographically verify the package's npm registry signature and **SLSA Build Level 3** provenance attestation:

     ```bash
     npm audit signatures
     ```

     Expected output:

     ```text
     1 package has a verified registry signature
     1 package has a verified attestation
     ```

Continue with the full handshake, AEAD framing, and HITL signing walkthrough in [Browser WASM & TypeScript Client](/02-quickstarts/browser-wasm-client/).

---

### Path D — Run the Pre-Built Distroless Server Container (Docker / GHCR)

Requires **Docker only** (no local Rust or Node.js installation needed).

  1. Pull the hardened non-root distroless image:

     ```bash
     docker pull ghcr.io/hyperii-protocol/hyperii-server:v3.0.0
     ```

  2. Run the built-in cryptographic and conformance self-checks:

     ```bash
     docker run --rm ghcr.io/hyperii-protocol/hyperii-server:v3.0.0 verify-vectors
     docker run --rm ghcr.io/hyperii-protocol/hyperii-server:v3.0.0 certify
     ```

  3. Start the server inside the recommended `1.0 vCPU / 512 MiB` read-only sandbox:

     ```bash
     docker run --rm -d --name hyperii-server --cpus="1.0" --memory="512m" --read-only --cap-drop=ALL -p 8080:8080 ghcr.io/hyperii-protocol/hyperii-server:v3.0.0
     ```

Continue with Compose profiles and edge hardening in [Docker & GHCR Deployment](/02-quickstarts/docker-deployment/).

---

### Path E — Clone & Build the Full HyperII Monorepo From Source (Contributors)

Use this path if you want to inspect, test, or contribute to all 12 Rust crates, the Browser WASM SDK, or this documentation portal.

  1. Clone the repository:

     ```bash
     git clone https://github.com/hyperii-protocol/hyperii.git
     cd hyperii
     ```

  2. Verify the entire 12-crate Rust workspace (formatting, zero-warning Clippy, full release tests, and rustdoc):

     ```bash
     cargo fmt --all -- --check
     cargo clippy --workspace --all-targets --all-features -- -D warnings
     cargo test --workspace --release --locked
     ```

  3. *(Optional)* Rebuild the Browser WASM driver and run the TypeScript SDK Vitest suite:

     ```bash
     cargo build --release --target wasm32-unknown-unknown -p hyperii-wasm --locked
     wasm-bindgen --target bundler --out-dir packages/client/wasm target/wasm32-unknown-unknown/release/hyperii_wasm.wasm
     cd packages/client && npm ci && npm run build && npm test
     ```

  4. *(Optional)* Preview this documentation portal locally on `http://localhost:4321`:

     ```bash
     cd docs-site && npm ci && npm run dev
     ```

---

## Step 10 — Troubleshooting Common First-Time Setup Errors

| Symptom / Error Message | Cause | Exact Fix |
| :--- | :--- | :--- |
| `'rustc' / 'node' / 'git' is not recognized` right after installing | Current terminal still holds the old `PATH` | **Close and reopen your terminal window** (or run `source "$HOME/.cargo/env"` on macOS/Linux). |
| `error: linker 'link.exe' not found` (Windows) | Visual Studio C++ Build Tools missing | Install **Visual Studio 2022 Build Tools** with the **"Desktop development with C++"** workload (Step 3) and reopen PowerShell. |
| `error: linker 'cc' not found` (Linux / macOS) | System C compiler missing | Run `sudo apt-get install -y build-essential` (Ubuntu/Debian) or `xcode-select --install` (macOS). |
| `running scripts is disabled on this system` (Windows PowerShell) | Default Windows execution policy blocks `.ps1` shims for `npm`/`npx` | Run `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned` once in PowerShell. |
| `package hyperii requires rustc 1.93` | Older Rust compiler installed | Run `rustup update stable` and verify `rustc --version` is `>= 1.93.0`. |
| `permission denied while trying to connect to the Docker daemon socket` (Linux) | Current user not in `docker` group | Run `sudo usermod -aG docker "$USER"` then log out and back in (or run `newgrp docker`). |
| `cannot connect to the Docker daemon` (Windows / macOS) | Docker Desktop is installed but not running | Launch **Docker Desktop** and wait until the engine status shows running. |
| `Refusing to overwrite existing files without --force` | Safety guard in `hyperii init` / `npx @hyperii/client init` | Scaffold into a fresh folder, inspect with `--dry-run`, or pass `--force` only if overwriting is intentional. |
