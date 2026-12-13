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

## 5. Windows Code Signing Policy (SignPath Foundation Readiness)

Official Windows installer executables (`HyperII-Setup-v3.0.0-win-x64.exe`) distributed by **`hyperii-protocol`** (`hyperii-team`) follow a strict, auditable signing policy compatible with **SignPath Foundation** free open-source code signing:

- **Reproducible CI Builds Only:** Official Windows installers are built exclusively from source on public `windows-latest` GitHub Actions runners (`.github/workflows/windows-installer.yml`) with `<Deterministic>true</Deterministic>`, `<ContinuousIntegrationBuild>true</ContinuousIntegrationBuild>`, SHA-256 digest generation, and GitHub **SLSA Build Provenance Attestation** (`actions/attest-build-provenance`).
- **Free Code Signing Target:** Free code signing for official Windows release binaries is prepared for **SignPath.io** using a certificate issued by the **SignPath Foundation** (automatically enabled once `SIGNPATH_API_TOKEN` and `SIGNPATH_ORGANIZATION_ID` are configured in the protected repository environment).
- **Approvers & Maintainer Roles:**
  - **Committers & Reviewers:** `hyperii-team` maintainers within the `hyperii-protocol` GitHub organization.
  - **Release Approvers:** Only designated organization owners approving protected GitHub Actions release builds may submit or approve official signed artifacts.
- **Privacy & Telemetry Guarantee:** The HyperII Smart Windows Installer collects **zero** user telemetry, analytics, or personal data, installs **zero** background Windows services, and documents all optional system changes (`%USERPROFILE%\.cargo\bin` `PATH` entry or `winget` prerequisites) transparently prior to execution.
- **Public Verification:** Users can verify downloaded Windows binaries against the published `.sha256` checksum and GitHub SLSA attestation:

```powershell
certutil -hashfile HyperII-Setup-v3.0.0-win-x64.exe SHA256
gh attestation verify HyperII-Setup-v3.0.0-win-x64.exe --repo hyperii-protocol/hyperii
```
