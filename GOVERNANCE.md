# Governance & Standards-Track Lifecycle

## 1. Project Governance Model

HyperII follows an open, meritocratic, specification-driven governance model aligned with **CNCF**, **Linux Foundation**, and **IETF Working Group** best practices:

- **Specification Authority:** The normative specification (`docs/HyperII_Master_Final_Architecture_and_Specification.docx` and `specs/ietf-drafts/draft-hyperii-core-protocol-03.txt`) and the Golden Conformance Test Vectors (`specs/wire-vectors/golden_vectors_v3.json`) define what constitutes a compliant HyperII v3.0 implementation.
- **Architectural Decision Records (`ADR-001`..`ADR-321`):** Every normative design decision is recorded in `specs/adr/ADR-INDEX.md` with explicit problem context, mathematical proofs/bounds, and verification tests.
- **Cryptographic & Wire Stability Commitment:** Wire framing (`16B` HNX v3 Short Header, `32B` pure HGEI v3 identity, `HES-Aligned v3` presence-mask layout) and C-ABI v3 (`HYPERII_ABI_VERSION = 3`) are frozen for the `3.x` release line.

## 2. Verification & Audit Gates

Every release tag must pass:
1. Symbolic cryptographic verification (`specs/tamarin/noise_xx_ik_xwing_v3.spthy`).
2. Formal distributed state-machine verification (`specs/tlaplus/HNX_FLIP_CPCP_v3.tla`).
3. Bounded model checking (`specs/kani/harnesses.rs`) & structure-aware fuzzing (`fuzz/`).
4. Seeded deterministic chaos simulation (`crates/hyperii-sim`).
5. Multi-language zero-copy ABI verification across C99, C++20, TypeScript/Node.js, Python 3.13, .NET 9, Go, Java Panama, and Swift.
