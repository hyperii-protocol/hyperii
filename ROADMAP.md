# HyperII v3.x Roadmap

This roadmap outlines the post-GA maintenance and evolution plan for **HyperII v3.0** (`hyperii-protocol/hyperii`). All milestones adhere strictly to our engineering priority order: **`#1 Stability -> #2 Quality -> #3 Uniqueness`**.

---

## `v3.0.x` — Active LTS Maintenance (Current)

Focus: Production stability, zero regressions, and prompt security response while keeping wire framing, error codes, and C-ABI v3 frozen.

- **Stability & Conformance Maintenance:** Patch releases (`3.0.1+`) for verified bug fixes, dependency security updates (via grouped Dependabot PRs + `cargo-deny`), and cross-platform CI stability across Linux, Windows, and macOS.
- **Security Advisory Readiness:** Rapid triage and coordinated patch releases under [`SECURITY.md`](SECURITY.md), including tracking independent third-party audit milestones for RustCrypto `x-wing` / `ml-kem`.
- **Documentation & Error Runbooks:** Continuous improvements to [`https://hyperii.pages.dev/`](https://hyperii.pages.dev/), `/llms.txt`, and troubleshooting guides driven by developer feedback.

---

## `v3.1.x` — Near-Term Ecosystem & Developer Ergonomics

Focus: Backward-compatible minor enhancements (`SemVer` non-breaking) expanding real-world adoption.

- **Polyglot SDK Ergonomics:** Strengthen packaging and idiomatic wrappers around `hyperii-ffi` (`include/hyperii_v3.h`) for C99, Node.js, and Python 3 consumers alongside `@hyperii/client`.
- **Universal Starter Template Expansion:** Expand opt-in presets and framework integration examples (`web-app`, `api-service`, `tool-cli`, `ai-agent`) while preserving strict Rust <-> npm byte parity and zero install-time mutations.
- **Observability & Telemetry Exporters:** Refine OpenTelemetry / Prometheus metrics conventions and Grafana dashboards for Layer 1–5 security signals (`AEAD_TAG_FAIL`, `FLIP_DEDUPLICATED`, `HCAP_REVOKED_CCBF`, `0x04`/`0x05`).

---

## `v3.x` Horizon — Formal Verification & Community RFCs

Focus: Long-term standards maturity and open ecosystem participation.

- **Formal Verification Expansion:** Broaden automated CI coverage across Tamarin Prover (`specs/tamarin/`), TLA+ (`specs/tlaplus/`), Kani bounded model checking (`specs/kani/`), and continuous structure-aware fuzzing (`fuzz/`).
- **Enterprise Gateway Integrations:** Expand `hyperii-bridge` protocol translation helpers for incremental migrations from legacy REST, GraphQL, gRPC, MCP, and A2A workloads.
- **Community RFCs & IETF Standards Track:** Shepherd community-proposed extensions through [`GOVERNANCE.md`](GOVERNANCE.md) and align with ongoing Internet-Draft updates (`specs/ietf-drafts/draft-hyperii-core-protocol-03.txt`).

---

## Proposing Roadmap Items

Have a concrete use case or protocol proposal? Open a [Feature / Protocol RFC](https://github.com/hyperii-protocol/hyperii/issues/new?template=feature_rfc.yml).
