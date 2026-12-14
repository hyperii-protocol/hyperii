# Security Policy & Coordinated Vulnerability Disclosure (CVD)

Security is the primary design axis of **HyperII v3.0**. We follow OpenSSF Best Practices for coordinated vulnerability disclosure, memory-safety isolation, and keyless SLSA Build Level 3 release provenance.

---

## 1. Supported Versions

| Version | Status | Cryptographic Suite | Memory Safety Guarantee |
| :--- | :--- | :--- | :--- |
| **`3.0.x` (`v3.0.0` GA)** | **Supported (Actively Maintained)** | `X-Wing` (`ML-KEM-768` + `X25519`), `ChaCha20-Poly1305` (RFC 8439), `Ed25519`, `Tree-KES`, `BLAKE3` | `#![forbid(unsafe_code)]` across protocol, facade, XDP, and CLI crates |
| `< 3.0.0` (`3.0.0-rc.*`, `2.0.x`, `1.0.x`) | Unsupported | Pre-release / legacy drafts | Upgrade to `3.0.0` GA |

---

## 2. Reporting a Vulnerability (Private Disclosure Only)

**DO NOT open public GitHub issues, pull requests, or forum posts for suspected security vulnerabilities.**

Report all suspected vulnerabilities privately via **GitHub Private Vulnerability Reporting**:

- **Private Security Advisory Portal:** [`https://github.com/hyperii-protocol/hyperii/security/advisories/new`](https://github.com/hyperii-protocol/hyperii/security/advisories/new)

Please include:
1. Affected crate, package (`@hyperii/client`), or container version (`3.0.0`).
2. Layer or component impacted (`X-Wing` / `AEAD`, `FLIP` / anti-replay, `HCapTokenV3` / `CCBF`, Layer 5 `0x04` / `0x05`, `hyperii-ffi`, or CI/supply chain).
3. Minimal reproduction steps, proof-of-concept input bytes, or test case.
4. Estimated security impact.

### Response SLA Targets

| Milestone | Target SLA |
| :--- | :--- |
| Initial Acknowledgment | Within **48 hours** |
| Triage & Severity Assessment (CVSS) | Within **5 business days** |
| Coordinated Patch, Release & Advisory Publication | Prioritized by severity (Critical/High expedited via patch release) |

---

## 3. Cryptographic Scope & Dependency Audit Posture

`hyperii-crypto` delegates all cryptographic primitives to vetted Rust crates pinned in `Cargo.lock` (zero hand-rolled cryptographic math):

| Primitive | Crate | Audit Posture |
| :--- | :--- | :--- |
| Hashing, MAC & KDF (`BLAKE3`) | `blake3` | Publicly audited reference implementation |
| Asymmetric Signatures (`Ed25519`) | `ed25519-dalek` (`curve25519-dalek`) | Independently audited (Quarkslab) |
| Classical Key Agreement (`X25519`) | `x25519-dalek` (`curve25519-dalek`) | Independently audited (Quarkslab) |
| AEAD Encryption (`ChaCha20-Poly1305`, `AES-256-GCM`) | `chacha20poly1305`, `aes-gcm` (RustCrypto) | Independently audited (NCC Group) |
| Constant-Time & Secret Zeroization | `subtle`, `zeroize` (`ZeroizeOnDrop`) | RustCrypto standard constant-time & memory-wiping crates |
| Bech32m (`BIP-350` `hgei1...`) | `bech32` (rust-bitcoin) | Production standard |
| Hybrid Post-Quantum KEM (`X-Wing` = `X25519` + FIPS 203 `ML-KEM-768`) | `x-wing` (`ml-kem`, RustCrypto) | **Independent third-party audit pending** — hybrid construction with audited `x25519-dalek` preserves classical 128-bit IND-CCA2 security even if a defect is found in `ml-kem`. |

In-scope security boundaries include:
- **Layer 1:** `X-Wing` key agreement, Proof-of-Possession, and RFC 8439 AEAD integrity (`AEAD_TAG_FAIL`).
- **Layer 2:** 64-packet anti-replay window (`REPLAY_DROPPED`) and BLAKE3 FLIP lease fencing (`FLIP_DEDUPLICATED`).
- **Layer 4:** `HgeiV3` holder-of-key `HCapTokenV3` verification (`HCAP_HOLDER_MISMATCH`), offline WASM attenuation monotonicity, and `512 B` CCBF revocation (`HCAP_REVOKED_CCBF`).
- **Layer 5:** Wire `Tainted<T>` provenance enforcement (`0x05`) and parameter-committed Ed25519 Human Enclave verification (`0x04`).
- **Memory & FFI Safety:** `#![forbid(unsafe_code)]` across protocol crates and panic-free `catch_unwind` isolation in `hyperii-ffi`.

---

## 4. Supply-Chain Security & SLSA Level 3 Verification

- **Keyless OIDC Trusted Publishing:** Official releases to `crates.io` (all 12 crates) and `npmjs.com` (`@hyperii/client`) use GitHub Actions OIDC Trusted Publishing exclusively—zero static publish tokens exist in repository secrets.
- **Automated Supply-Chain Gates:** Every push to `main` runs `cargo-deny` (advisories, licenses, bans, yanked crates), `clippy -D warnings`, `#![forbid(unsafe_code)]` verification, golden conformance vectors (`TV-1`..`TV-4`), and seeded deterministic chaos tests.
- **Verify Published Artifacts Locally:**

```bash
# Verify npm SLSA Build Level 3 provenance attestation & Sigstore signatures
npm audit signatures
npm view @hyperii/client@3.0.0 dist.attestations --json

# Verify GitHub SLSA v1.0 build provenance on release artifacts
gh attestation verify <artifact-file> --repo hyperii-protocol/hyperii
```

---

## Windows Binary Integrity & Signing Readiness

Official Windows installer executables (`HyperII-Setup-v*-win-x64.exe`) distributed by **`hyperii-protocol`** (`hyperii-team`) follow least-privilege execution and transparent, cryptographically verifiable build provenance:

### What Is Cryptographically Live Today
- **Least-Privilege Execution (`asInvoker`):** `HyperII-Setup-v3.0.0-win-x64.exe` runs strictly in standard user context (`asInvoker`)—matching modern developer tools like `rustup`, `uv`, and VS Code User Setup. It **never** triggers a Windows UAC Administrator prompt, never modifies Machine-level registry keys, and restricts optional `PATH` updates strictly to the current user (`EnvironmentVariableTarget.User`).
- **Reproducible Public CI Builds:** Official Windows installers are built exclusively from public source on `windows-latest` GitHub Actions runners ([`.github/workflows/windows-installer.yml`](.github/workflows/windows-installer.yml)) with `<Deterministic>true</Deterministic>`, `<ContinuousIntegrationBuild>true</ContinuousIntegrationBuild>`, exact PE VersionInfo parity (`Product=HyperII`, `Company=hyperii-protocol`, `Version=3.0.0`), and embedded Windows 10/11 compliance (`asInvoker`, `longPathAware`, `SegmentHeap`, `PerMonitorV2`).
- **Cryptographic Checksums & SLSA Build Provenance:** Every official build publishes a matching `.sha256` checksum and a **GitHub SLSA Build Provenance Attestation** (`actions/attest-build-provenance@v2`) verifiable directly against this repository:

```powershell
# 1. Verify SHA-256 digest against the published .sha256 release asset
certutil -hashfile HyperII-Setup-v3.0.0-win-x64.exe SHA256

# 2. Verify GitHub Actions SLSA Build Provenance Attestation
gh attestation verify HyperII-Setup-v3.0.0-win-x64.exe --owner hyperii-protocol
```

### Privacy, Scope & Clean Uninstallation
- **Zero Telemetry & Zero Background Services:** The installer collects zero telemetry, analytics, crash reports, or personal data, installs zero background Windows services, and creates zero hidden registry persistence.
- **Strictly Scoped & Clean Artifacts:** Only our benign C# / WPF setup wizard is built and published—no upstream third-party binaries, offensive security scripts, or vulnerability-scanning tools are ever bundled.
- **Explicit Disclosures & Clean Removal:** Optional User `PATH` registration (`%USERPROFILE%\.cargo\bin`) and optional third-party `winget` toolchain installs (which may show their own standard OS prompt only if missing and selected by the user) are clearly announced before installation. Uninstall cleanly anytime by deleting the scaffolded workspace folder, running `cargo uninstall hyperii-cli` if enabled, and removing `%USERPROFILE%\.cargo\bin` from User `PATH` if added (see [`installer/windows-csharp/README.md`](installer/windows-csharp/README.md)).

### Windows Defender SmartScreen & Future Authenticode Signing Readiness
- **Current Signing Status (Unsigned Open-Source Binary):** Official Windows binaries are currently **not Authenticode-signed**. Until public download reputation accrues or an open-source / commercial Authenticode certificate is provisioned, Windows Defender SmartScreen may display an unrecognized-app notice on first download. Verify the official download URL, `.sha256` digest, and `gh attestation verify` output above, then select **More info → Run anyway**.
- **Pre-Wired Future Signing Automation:** Automated Authenticode signing and RFC 3161 timestamping hooks (`signpath/github-action-submit-signing-request@v3` in `.github/workflows/windows-installer.yml` and optional `signtool.exe` support in `build-installer.ps1`) are already pre-wired and ready to activate once community adoption qualifies for OSS signing (e.g., SignPath Foundation) or a dedicated CA certificate is added.
