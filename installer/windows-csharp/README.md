# HyperII v3.0.0 Smart Windows Installer (`installer/windows-csharp/`)

Official standalone 64-bit C# / WPF enterprise setup wizard (`HyperII-Setup-v3.0.0-win-x64.exe`) for provisioning **HyperII v3.0.0** workspaces on Windows 10 and Windows 11.

- **Official Release Download:** [GitHub Release `v3.0.0`](https://github.com/hyperii-protocol/hyperii/releases/tag/v3.0.0)
- **Binary Integrity & Signing Readiness:** [`SECURITY.md — Windows Binary Integrity & Signing Readiness`](../../SECURITY.md#windows-binary-integrity--signing-readiness)
- **CI & SLSA Provenance Workflow:** [`.github/workflows/windows-installer.yml`](../../.github/workflows/windows-installer.yml)
- **License:** Dual `Apache-2.0 OR MIT`

---

## 1. Architecture & Capabilities

- **8-Step Resizable Enterprise WPF Shell (`1040 × 700`):** Runs in **least-privilege user mode (`asInvoker` — no Administrator / UAC prompt required)** matching `rustup`, `uv`, and VS Code User Setup. Includes persistent left stepper rail, live disk space analyzer, toolchain/registry pre-flight check, 5-stage provisioning pipeline, collapsible color-coded console, and structured audit logging (`hyperii-install.log` + `hyperii.install.manifest.json`).
- **Recommended Mode:** One-click presets (`web-app`, `api-service`, `ai-agent`, `tool-cli`) with optional `frontend/` provisioning across 6 frameworks (`React + Vite`, `React + Next.js`, `Vue 3 + Vite`, `Nuxt 3`, `Angular + TypeScript`, `Svelte + Vite`) and the zero-dependency Dynamic HyperII Dashboard.
- **Custom Manual Mode (Principal-Engineer Custom Architect Studio):** Selecting **Custom Manual** on Step 3 locks the preset cards and unlocks an algorithmic constraint solver covering individual Rust crate features, 5-layer wire tuning, 8 enterprise databases (`PostgreSQL 18 JSONB`, `PostgreSQL 18 + Redis`, `MySQL 8.4`, `MariaDB 11.4`, `MongoDB 7`, `Oracle Database 23ai Free`, `SQLite`, `Stateless`), 4 cache/message brokers (`None`, `Redis 7`, `NATS JetStream`, `Apache Kafka KRaft`), 3 observability stacks, Distroless Docker, Nginx TLS 1.3, Kubernetes (`deploy/k8s.yaml`), VS Code DevContainer, GitHub Actions CI, polyglot clients (Node/TS, Python 3 `ctypes`, C99 `main.c`), and JSON Profile Export/Import.
- **Privacy & Windows 10/11 Compliance:** Zero telemetry, zero background services, zero hidden registry persistence, strictly User-scoped `PATH` updates (`EnvironmentVariableTarget.User`), explicit pre-install disclosures, `asInvoker`, `PerMonitorV2` DPI, `longPathAware`, `SegmentHeap`, and explicit Windows 10/11 `<supportedOS>` manifest.

---

## 2. Build From Source (Windows 10/11 + .NET 9 SDK)

```powershell
# Deterministic Release build + xUnit verification + single-file publish + SHA-256 + PE compliance gate
powershell -ExecutionPolicy Bypass -File installer/windows-csharp/build-installer.ps1
```

Outputs emitted to `installer/windows-csharp/dist/` (gitignored):
- `HyperII-Setup-v3.0.0-win-x64.exe`
- `HyperII-Setup-v3.0.0-win-x64.exe.sha256`

To also run full live end-to-end provisioning tests (`cargo check`, `npm run build`, `python -m py_compile`, dev server HTTP 200 checks):

```powershell
powershell -ExecutionPolicy Bypass -File installer/windows-csharp/build-installer.ps1 -IncludeLiveE2E
```

### Optional Local Authenticode Signing (`signtool.exe`)

If signing locally with a commercial cloud-HSM or hardware Authenticode certificate (never self-signed):

```powershell
powershell -ExecutionPolicy Bypass -File installer/windows-csharp/build-installer.ps1 `
  -CertThumbprint "<SHA1_CERTIFICATE_THUMBPRINT>" `
  -TimestampUrl "http://timestamp.digicert.com"
```

Automated CI signing hooks (`signpath/github-action-submit-signing-request@v3`) are pre-wired in `.github/workflows/windows-installer.yml` (skipped on unsigned runs today) and ready for activation once an OSS or CA signing certificate is configured.

---

## 3. Verify Downloaded Binary Integrity & Provenance

```powershell
# 1. Verify SHA-256 matches the published HyperII-Setup-v3.0.0-win-x64.exe.sha256 file
certutil -hashfile HyperII-Setup-v3.0.0-win-x64.exe SHA256

# 2. Verify GitHub Actions SLSA Build Provenance Attestation
gh attestation verify HyperII-Setup-v3.0.0-win-x64.exe --owner hyperii-protocol
```

---

## 4. Clean Uninstallation

The HyperII Smart Windows Installer runs in least-privilege user mode (`asInvoker`), writes strictly into your chosen project directory, collects zero telemetry, installs zero Windows services, and creates zero hidden registry persistence. To uninstall completely:

1. Delete the scaffolded project folder you selected during Step 5.
2. If you opted into the Desktop shortcut, delete `HyperII - <project-name>.url` from your Desktop.
3. If you opted into **Global `hyperii-cli`**, uninstall it cleanly via Cargo:
   ```powershell
   cargo uninstall hyperii-cli
   ```
4. If the installer added `%USERPROFILE%\.cargo\bin` to your **User `PATH`** (only occurs when Global CLI was enabled), remove that entry via **System Properties → Environment Variables → User variables → Path** (optional if you continue using Rust/Cargo).
5. Delete `HyperII-Setup-v3.0.0-win-x64.exe` from your Downloads folder.
