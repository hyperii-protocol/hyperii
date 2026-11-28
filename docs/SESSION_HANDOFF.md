# HyperII v3.0 — Cross-Laptop Session Handoff & Living Memory

> **Purpose:** Single Git-tracked source of truth so work switches seamlessly between **Windows** and **Ubuntu** without manually copying `~/.gemini` conversation files. Always read this file at session start and update it before pushing at session end.

---

## 1. Current Verified Baseline

| Metric | Current Value |
| :--- | :--- |
| **Branch / Baseline Commit** | `main` (Phase 153 verified on Windows; see `git log -1` for commit SHA) |
| **Remotes** | `origin` (GitLab: `https://gitlab.com/nimnaofficials/HyperII-API.git`) & `github` (GitHub: `https://github.com/NimnaOfficial/HyperII-Core-Private.git`) |
| **Completed Phases / Stages** | **153 Phases / 324 Stages** (`Stage 1`–`Stage 324`) |
| **Normative ADRs** | `ADR-001`–`ADR-555` |
| **IETF Conformance Gates** | **`CONF-001`–`CONF-306` (`306 / 306` MANDATORY GATES)** |
| **Master Spec Chapters** | `Ch. 1`–`Ch. 308` |
| **Workspace Test Suite** | **`2,121 / 2,121` Tests Passing** (`0 failed; 0 ignored`) |

---

## 2. Most Recent Completed Milestone: Phase 153 (`SNSW` & `HANI`, 2026-11-28)

- **Stage 323 (`SNSW` — `ADR-554` / `CONF-305` / Chapter 307):**
  - Crate: `crates/hyperii-crypto/src/nanowire_topological_braiding_cryo_switch_matrix.rs`
  - Engine: `SnswCryoSwitchMatrixEngine` | Wire: 240B `SnswDescriptor` (`SNSW`) | Domain: `HYPERII-V3-SNSW-CRYO-SWITCH-MATRIX-V1`
  - Tests: `crates/hyperii-crypto/tests/nanowire_topological_braiding_cryo_switch_matrix_tests.rs` (4 unit + 4 deep integration tests incl. `0..240` tamper matrix and full error-variant/regression coverage) + `integration_stage323_snsw_cryo_switch_matrix_chaos_invariants`
  - CLI: `hyperii snsw [init|telemetry|latch]`
- **Stage 324 (`HANI` — `ADR-555` / `CONF-306` / Chapter 308):**
  - Crate: `crates/hyperii-hnx/src/space_ground_cv_anyonic_interplanetary_photonic_switching_fabric.rs`
  - Engine: `HaniPhotonicSwitchingEngine` | Wire: 240B `HaniDescriptor` (`HANI`) | Domain: `HYPERII-V3-HANI-PHOTONIC-SWITCHING-V1`
  - Tests: `crates/hyperii-hnx/tests/space_ground_cv_anyonic_interplanetary_photonic_switching_fabric_tests.rs` (4 unit + 4 deep integration tests incl. `0..240` tamper matrix and full error-variant/regression coverage) + `integration_stage324_hani_photonic_switching_chaos_invariants`
  - CLI: `hyperii hani [init|telemetry|latch]`
- **Phase 153 Verification (Observed on Windows):**
  - `cargo fmt -p <pkg> -- --check` (all 11 crates): PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS (`0` warnings)
  - `cargo test --workspace --locked`: `2,121 passed; 0 failed; 0 ignored`
  - `scripts/verify-all.ps1`: `ALL 9 VERIFICATION GATES PASSED` (`CONF-001`–`CONF-306`, note: Windows local Docker daemon offline -> container/K8s gate ran in syntax/manifest dry-run mode)
  - CLI subcommands verified: `.\target\release\hyperii.exe snsw [init|telemetry|latch]` and `.\target\release\hyperii.exe hani [init|telemetry|latch]`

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

## 4. Next Queued Implementation Scope (Phase 154+)

When the user triggers the next implementation phase (**Phase 154: Stages 325 & 326**):

1. **Paired Subsystem Allocation (Verify Zero Collisions First):**
   - **Stage 325 (`hyperii-crypto`):** Cryogenic Superconducting Nanowire Topological Anyonic subsystem -> `ADR-556` / `CONF-307` / Chapter 309 (`>= +3` unit, `>= +3` integration, `+1` chaos).
   - **Stage 326 (`hyperii-hnx`):** Space-Ground Continuous-Variable Anyonic Inter-Planetary subsystem -> `ADR-557` / `CONF-308` / Chapter 310 (`>= +3` unit, `>= +3` integration, `+1` chaos).
   - **Expected Post-Phase 154 Totals:** `154 Phases` | `326 Stages` | `ADR-001`–`ADR-557` | `CONF-001`–`CONF-308` (`308 / 308`) | `Ch. 309–310` | `2,135–2,139` Tests (`+14` to `+18`).
2. **Pre-Commit Checklist:**
   - Run `Select-String` (Windows) or `grep` (Ubuntu) across codebase + docs confirming fresh 4-char magic tags (`SN*` / `HA*`), file names, `Stage 325`/`326`, `CONF-307`/`308`, `ADR-556`/`557` have zero conflicts.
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
