# HyperII v3.0 — Cross-Laptop Session Handoff & Living Memory

> **Purpose:** Single Git-tracked source of truth so work switches seamlessly between **Windows** and **Ubuntu** without manually copying `~/.gemini` conversation files. Always read this file at session start and update it before pushing at session end.

---

## 1. Current Verified Baseline

| Metric | Current Value |
| :--- | :--- |
| **Branch / Baseline Commit** | `main` (Phase 154 verified on Windows; see `git log -1` for commit SHA) |
| **Remotes** | `origin` (GitLab: `https://gitlab.com/nimnaofficials/HyperII-API.git`) & `github` (GitHub: `https://github.com/NimnaOfficial/HyperII-Core-Private.git`) |
| **Completed Phases / Stages** | **154 Phases / 326 Stages** (`Stage 1`–`Stage 326`) |
| **Normative ADRs** | `ADR-001`–`ADR-557` |
| **IETF Conformance Gates** | **`CONF-001`–`CONF-308` (`308 / 308` MANDATORY GATES)** |
| **Master Spec Chapters** | `Ch. 1`–`Ch. 310` |
| **Workspace Test Suite** | **`2,139 / 2,139` Tests Passing** (`0 failed; 0 ignored`) |

---

## 2. Most Recent Completed Milestone: Phase 154 (`SNCI` & `HANJ`, 2026-11-29)

- **Stage 325 (`SNCI` — `ADR-556` / `CONF-307` / Chapter 309):**
  - Crate: `crates/hyperii-crypto/src/nanowire_topological_braiding_cryo_circulator_isolator.rs`
  - Engine: `SnciCryoCirculatorIsolatorEngine` | Wire: 240B `SnciDescriptor` (`SNCI`) | Domain: `HYPERII-V3-SNCI-CRYO-CIRCULATOR-ISOLATOR-V1`
  - Tests: `crates/hyperii-crypto/tests/nanowire_topological_braiding_cryo_circulator_isolator_tests.rs` (4 unit + 4 deep integration tests incl. `0..240` tamper matrix and full error-variant/regression coverage) + `integration_stage325_snci_cryo_circulator_isolator_chaos_invariants`
  - CLI: `hyperii snci [init|telemetry|latch]`
- **Stage 326 (`HANJ` — `ADR-557` / `CONF-308` / Chapter 310):**
  - Crate: `crates/hyperii-hnx/src/space_ground_cv_anyonic_interplanetary_rf_optical_diversity_fabric.rs`
  - Engine: `HanjRfOpticalDiversityEngine` | Wire: 240B `HanjDescriptor` (`HANJ`) | Domain: `HYPERII-V3-HANJ-RF-OPTICAL-DIVERSITY-V1`
  - Tests: `crates/hyperii-hnx/tests/space_ground_cv_anyonic_interplanetary_rf_optical_diversity_fabric_tests.rs` (4 unit + 4 deep integration tests incl. `0..240` tamper matrix and full error-variant/regression coverage) + `integration_stage326_hanj_rf_optical_diversity_chaos_invariants`
  - CLI: `hyperii hanj [init|telemetry|latch]`
- **Phase 154 Verification (Observed on Windows):**
  - `cargo fmt -p <pkg> -- --check` (all 11 crates): PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS (`0` warnings)
  - `cargo test --workspace --locked`: `2,139 passed; 0 failed; 0 ignored` (323 test suites)
  - `scripts/verify-all.ps1`: `ALL 9 VERIFICATION GATES PASSED WITH ZERO WARNINGS AND ZERO ERRORS!` (`CONF-001`–`CONF-308`, note: Windows local Docker daemon offline -> container/K8s gate ran in syntax/manifest dry-run mode)
  - CLI subcommands verified: `.\target\release\hyperii.exe snci [init|telemetry|latch]` and `.\target\release\hyperii.exe hanj [init|telemetry|latch]`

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

## 4. Next Queued Implementation Scope (Phase 155+)

When the user triggers the next implementation phase (**Phase 155: Stages 327 & 328**):

1. **Paired Subsystem Allocation (Verify Zero Collisions First):**
   - **Stage 327 (`hyperii-crypto`):** Cryogenic Superconducting Nanowire Topological Anyonic subsystem -> `ADR-558` / `CONF-309` / Chapter 311 (`4` unit, `4` deep integration, `+1` chaos).
   - **Stage 328 (`hyperii-hnx`):** Space-Ground Continuous-Variable Anyonic Inter-Planetary subsystem -> `ADR-559` / `CONF-310` / Chapter 312 (`4` unit, `4` deep integration, `+1` chaos).
   - **Expected Post-Phase 155 Totals:** `155 Phases` | `328 Stages` | `ADR-001`–`ADR-559` | `CONF-001`–`CONF-310` (`310 / 310`) | `Ch. 311–312` | `2,157` Tests (`+18`).
2. **Pre-Commit Checklist:**
   - Run `Select-String` (Windows) or `grep` (Ubuntu) across codebase + docs confirming fresh 4-char magic tags (`SN*` / `HA*`), file names, `Stage 327`/`328`, `CONF-309`/`310`, `ADR-558`/`559` have zero conflicts.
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
