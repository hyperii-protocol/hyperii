# HyperII v3.0 (`v3.0.0-FINAL`) — Standards Submission & Global Release Guide

> **Purpose:** Actionable playbook for submitting HyperII v3.0 to the **IETF Datatracker**, generating **SLSA Level 3** release attestations on GitHub, and publishing the official polyglot packages (`crates.io`, `npm`, `PyPI`, `NuGet`).

---

## 1. Automated Normative Conformance Certification (`hyperii certify`)

Before submitting a release or standards draft revision, generate a cryptographically signed conformance attestation:

```powershell
cargo run --release --bin hyperii -- certify
```

This executes all 57 mandatory `CONF-001..CONF-057` conformance gates (`ADR-001`..`ADR-015`, `ADR-301`..`ADR-358`) across the thin-waist 11-crate v3.0 core (371 workspace tests, real audited crypto crates & `wasm32-unknown-unknown` WASM bindings) and signs the BLAKE3 transcript root under `DomainContext::HrsOpReceipt`. (Historical 400-stage exploratory research is preserved on branch `archive/pre-v3-final-audit`.)

---

## 2. Submitting the IETF Internet-Draft (`draft-hyperii-core-protocol-03`)

The normative Internet-Draft is located at [`specs/ietf-drafts/draft-hyperii-core-protocol-03.txt`](../specs/ietf-drafts/draft-hyperii-core-protocol-03.txt).

1. **Validate IETF Formatting & Normative References:**
   - Contains RFC 2119 / RFC 8174 `MUST` / `SHOULD` / `MAY` keywords.
   - Includes IANA Considerations (UDP/TCP Port Registration, ALPN `h2i3`, URI Scheme `hgei:`) and Security Considerations referencing the Tamarin Prover ([`specs/tamarin/noise_xx_ik_xwing_v3.spthy`](../specs/tamarin/noise_xx_ik_xwing_v3.spthy)) and TLA+ ([`specs/tlaplus/HNX_FLIP_CPCP_v3.tla`](../specs/tlaplus/HNX_FLIP_CPCP_v3.tla)) models.
2. **Upload to IETF Datatracker:**
   - Navigate to `https://datatracker.ietf.org/submit/`.
   - Upload `specs/ietf-drafts/draft-hyperii-core-protocol-03.txt` under the **Individual Submission** stream (targeting the `WIT` — Web and Internet Transport area or `SEC` — Security area).
   - Confirm author email verification link sent by the IETF Secretariat.

---

## 3. Triggering SLSA v1.0 Level 3 Release Provenance on GitHub

The repository includes [`.github/workflows/release-slsa.yml`](../.github/workflows/release-slsa.yml). To cut a cryptographically attested release:

```powershell
git tag -a v3.0.0 -m "HyperII v3.0.0-FINAL Canonical Release"
git push origin v3.0.0
```

GitHub Actions will automatically:
1. Build deterministic `--release --locked` binaries (`hyperii`, `libhyperii_ffi`).
2. Compute SHA-256 digests (`SHA256SUMS.txt`).
3. Emit a signed **SLSA v1.0 Level 3 Build Provenance Attestation** via `actions/attest-build-provenance`.

---

## 4. Publishing Official Polyglot SDK Packages

### 4.1 Rust Workspace (`crates.io`)
```powershell
cargo publish -p hyperii-crypto
cargo publish -p hyperii-hes
cargo publish -p hyperii-hnx
cargo publish -p hyperii-hds-hnr
cargo publish -p hyperii-hcs
cargo publish -p hyperii-ffi
cargo publish -p hyperii-bridge
cargo publish -p hyperii-sim
cargo publish -p hyperii-xdp
cargo publish -p hyperii-wasm
cargo publish -p hyperii-cli
```

### 4.2 TypeScript / Node.js (`npm`)
```powershell
cd sdks/typescript
npm publish --access public
```

### 4.3 Python 3.11+ (`PyPI`)
```powershell
cd sdks/python
python -m build
twine upload dist/*
```

### 4.4 .NET 9 / C# (`NuGet`)
```powershell
dotnet pack sdks/dotnet/HyperII.Sdk.csproj -c Release -o target/release/nupkg
dotnet nuget push target/release/nupkg/HyperII.Sdk.3.0.0.nupkg --source https://api.nuget.org/v3/index.json
```
