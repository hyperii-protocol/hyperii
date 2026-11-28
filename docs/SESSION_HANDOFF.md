# HyperII v3.0 — Cross-Laptop Session Handoff & Living Memory

> **Purpose:** Single Git-tracked source of truth so work switches seamlessly between **Windows** and **Ubuntu** without manually copying `~/.gemini` conversation files. Always read this file at session start and update it before pushing at session end.

---

## 1. Current Verified Baseline

| Metric | Current Value |
| :--- | :--- |
| **Branch / Baseline Commit** | `main` (Phase 152 verified on Ubuntu; see `git log -1` for commit SHA) |
| **Remotes** | `origin` (GitLab: `https://gitlab.com/nimnaofficials/HyperII-API.git`) & `github` (GitHub: `https://github.com/NimnaOfficial/HyperII-Core-Private.git`) |
| **Completed Phases / Stages** | **152 Phases / 322 Stages** (`Stage 1`–`Stage 322`) |
| **Normative ADRs** | `ADR-001`–`ADR-553` |
| **IETF Conformance Gates** | **`CONF-001`–`CONF-304` (`304 / 304` MANDATORY GATES)** |
| **Master Spec Chapters** | `Ch. 1`–`Ch. 306` |
| **Workspace Test Suite** | **`2,103 / 2,103` Tests Passing** (`0 failed; 0 ignored`) |

---

## 2. Most Recent Completed Milestone: Phase 152 + Deep Hardening & Repo Hygiene (2026-11-28)

- **Stage 321 (`SNFR` — `ADR-552` / `CONF-303` / Chapter 305):**
  - Crate: `crates/hyperii-crypto/src/nanowire_topological_braiding_cryo_fluxon_sequencer.rs`
  - Engine: `SnfrFluxonSequencerEngine` | Wire: 240B `SnfrDescriptor` (`SNFR`) | Domain: `HYPERII-V3-SNFR-CRYO-FLUXON-SEQUENCER-V1`
  - Tests: `crates/hyperii-crypto/tests/nanowire_topological_braiding_cryo_fluxon_sequencer_tests.rs` + `integration_stage321_snfr_cryo_fluxon_sequencer_chaos_invariants`
  - CLI: `hyperii snfr [init|telemetry|latch]`
- **Stage 322 (`HANH` — `ADR-553` / `CONF-304` / Chapter 306):**
  - Crate: `crates/hyperii-hnx/src/space_ground_cv_anyonic_interplanetary_fine_beam_acquisition_fabric.rs`
  - Engine: `HanhFineBeamAcquisitionEngine` | Wire: 240B `HanhDescriptor` (`HANH`) | Domain: `HYPERII-V3-HANH-FINE-BEAM-ACQUISITION-V1`
  - Tests: `crates/hyperii-hnx/tests/space_ground_cv_anyonic_interplanetary_fine_beam_acquisition_fabric_tests.rs` + `integration_stage322_hanh_fine_beam_acquisition_chaos_invariants`
  - CLI: `hyperii hanh [init|telemetry|latch]`
- **Deep Hardening & Cross-OS Repo Hygiene Included:**
  - Deepened Phase 151 (`SNQR` Stage 319 & `HANG` Stage 320) unit and integration tests with Merkle order-sensitivity/empty checks, exhaustive field-bound and wire-offset layout assertions, and full `verify_bytes` error-variant / `step3` regression matrices (`+4` tests).
  - Updated `.vscode/settings.json` (`cmake.sourceDirectory` portable path), added `.dockerignore` (excluding `/target/`, `/.git/`, `/edu_doc/`, local untracked assets), cleaned unused Cargo workspace/crate dependencies across `Cargo.toml` and crate manifests, and updated stale summary counters in `README.md`, `docs/WIKI.md`, and `CHANGELOG.md`.
- **Phase 152 Verification (Observed on Ubuntu 26.04 with `rustc 1.100.1`):**
  - `cargo fmt -p <pkg> -- --check` (all 11 crates): PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS (0 warnings)
  - `cargo test --workspace --locked`: `2,103 passed; 0 failed; 0 ignored`
  - `./scripts/verify-all.sh`: `ALL 9 VERIFICATION GATES PASSED` (`CONF-001`–`CONF-304`, live Docker distroless container, C99 ABI, TypeScript/JS, Python 3, and .NET SDK Gate `[9/9]`)
  - CLI subcommands verified: `./target/release/hyperii snfr [init|telemetry|latch]` and `./target/release/hyperii hanh [init|telemetry|latch]`

---

## 3. Dual-Laptop Workflow & Machine Notes

- **Windows Laptop:**
  - Repo path: `C:\Users\SANDANIMNE\Desktop\MyCodes\HyperII_API`
  - Sync script: `powershell -ExecutionPolicy Bypass -File scripts/sync-repo.ps1 -Action status|pull|push`
  - Full check: `powershell -ExecutionPolicy Bypass -File scripts/verify-all.ps1`
- **Ubuntu Laptop:**
  - Repo path: `/home/nima/projects/HyperII_API`
  - Sync script: `./scripts/sync-repo.sh status|pull|push`
  - Full check: `./scripts/verify-all.sh`
- **Why Fresh Native Chats Work Best:**
  - Copying `~/.gemini/antigravity-cli` across Windows <-> Ubuntu retains the original OS workspace root (`C:\...`) in migrated conversation metadata, causing `run_command` to fail on Linux (`C:\...: no such directory`).
  - Instead, open a **fresh Antigravity chat inside the current laptop's native repo folder**. Antigravity auto-loads `GEMINI.md` and the agent reads `docs/SESSION_HANDOFF.md` to resume with full context.

---

## 4. Next Queued Implementation Scope (Phase 153+)

When the user triggers the next implementation phase (**Phase 153: Stages 323 & 324**):

1. **Paired Subsystem Allocation (Verify Zero Collisions First):**
   - **Stage 323 (`hyperii-crypto`):** Cryogenic Superconducting Nanowire Topological Anyonic subsystem -> `ADR-554` / `CONF-305` / Chapter 307 (`>= +3` unit, `>= +3` integration, `+1` chaos).
   - **Stage 324 (`hyperii-hnx`):** Space-Ground Continuous-Variable Anyonic Inter-Planetary subsystem -> `ADR-555` / `CONF-306` / Chapter 308 (`>= +3` unit, `>= +3` integration, `+1` chaos).
   - **Expected Post-Phase 153 Totals:** `153 Phases` | `324 Stages` | `ADR-001`–`ADR-555` | `CONF-001`–`CONF-306` (`306 / 306`) | `Ch. 307–308` | `2,117+` Tests.
2. **Pre-Commit Checklist:**
   - Run `Select-String` (Windows) or `grep` (Ubuntu) across codebase + docs confirming fresh 4-char magic tags (`SN*` / `HA*`), file names, `Stage 323`/`324`, `CONF-305`/`306`, `ADR-554`/`555` have zero conflicts.
   - Follow `GEMINI.md` Sections 2–4 end-to-end, update this file (`docs/SESSION_HANDOFF.md`), selectively stage only intended repo files, and push to both `origin` and `github`.

---

## 5. Private / Local Untracked Assets (Never Stage or Push)

Keep the following local/private items out of Git commits unless explicitly instructed by the user:
- `edu_doc/` (listed in `.gitignore`)
- `HyperII_v3_Academic_Presentation.pptx`
- `HyperII_v3_Comprehensive_Architecture_and_Roadmap_Report.pdf`
- `HyperII_v3_Eraser_IO_Architecture_Diagram_Guide.txt`
- `HyperII_v3_Visual_Demo_and_Studio_UI_Guide.pdf`
- `docs/HyperII v3.0 (v3.0.0-FINAL) — Unified Identity-First Communication Architecture Diagrm.svg`
- `docs/hyperii_digrm_code.txt`
- `docs/hyperii_v3_architecture.drawio`
- `scratch/`
- `scripts/generate_report_pdf.py`
