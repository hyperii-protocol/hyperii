---
source_url: "https://hyperii.pages.dev/06-operations/security-policy/"
markdown_url: "https://hyperii.pages.dev/raw/06-operations/security-policy.md"
title: "Security Policy & Responsible Disclosure"
section: "Operations & Governance"
version: "3.1.0"
description: "Vulnerability reporting channel, cryptographic security guarantees, and zero-trust supply-chain practices for HyperII v3.0."
---

Security is the primary design axis of HyperII v3.0. All core protocol crates enforce `#![forbid(unsafe_code)]`, with `unsafe` isolated strictly to C-FFI (`hyperii-ffi`) and optional kernel-bypass (`hyperii-xdp`) boundaries.

## Reporting a Vulnerability

**Do NOT open public GitHub issues for suspected security vulnerabilities.**

Please report all suspected cryptographic flaws, wire-parsing issues, capability bypasses, or AI-guard regressions privately via **GitHub Private Vulnerability Reporting**:

- **Private Advisory Portal:** `https://github.com/hyperii-protocol/hyperii/security/advisories/new`

### Response Targets

| Milestone | Target SLA |
| :--- | :--- |
| Initial Acknowledgment | Within **48 hours** |
| Triage & Severity Assessment | Within **5 business days** |
| Coordinated Patch & Advisory | Prioritized based on CVSS severity |

## Supported Versions

| Version | Security Updates |
| :--- | :---: |
| `3.0.x` (`v3.0.0` GA) | Supported |
| `< 3.0.0` (pre-releases & drafts) | Unsupported |

## Zero-Trust Release Supply Chain

- **No Static Registry Tokens:** Official releases on `crates.io` and `npmjs.com` use **GitHub Actions OIDC Trusted Publishing** locked to `hyperii-protocol/hyperii`, `.github/workflows/release.yml`, and the protected `release` environment.
- **SLSA Provenance:** `@hyperii/client` publishes verifiable npm SLSA provenance attestations bound to the exact GitHub commit and workflow run.
- **Automated Auditing:** CI executes `cargo-deny`, `clippy -D warnings`, `#![forbid(unsafe_code)]` enforcement checks, golden vector verification, and deterministic chaos testing on every push.

### Verify Published `v3.0.0` GA Provenance Locally

```bash
# Verify npm SLSA Build Level 3 provenance attestation & Sigstore signatures
npm audit signatures
npm view @hyperii/client@3.0.0 dist.attestations --json

# Verify GitHub SLSA v1.0 build provenance on release artifacts
gh attestation verify <artifact-file> --repo hyperii-protocol/hyperii
```
