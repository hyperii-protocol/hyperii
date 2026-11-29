# HyperII v3.0 — Cross-Laptop Session Handoff & Living Memory

> **Purpose:** Single Git-tracked source of truth so work switches seamlessly between **Windows** and **Ubuntu** without manually copying `~/.gemini` conversation files. Always read this file at session start and update it before pushing at session end.

---

## 1. Current Verified Baseline

| Metric | Current Value |
| :--- | :--- |
| **Branch / Baseline Commit** | `main` (Phase 158 verified on Ubuntu; see `git log -1` for commit SHA) |
| **Remotes** | `origin` (GitLab: `https://gitlab.com/nimnaofficials/HyperII-API.git`) & `github` (GitHub: `https://github.com/NimnaOfficial/HyperII-Core-Private.git`) |
| **Completed Phases / Stages** | **158 Phases / 334 Stages** (`Stage 1`–`Stage 334`) |
| **Normative ADRs** | `ADR-001`–`ADR-565` |
| **IETF Conformance Gates** | **`CONF-001`–`CONF-316` (`316 / 316` MANDATORY GATES)** |
| **Master Spec Chapters** | `Ch. 1`–`Ch. 318` |
| **Workspace Test Suite** | **`2,225 / 2,225` Tests Passing** (`0 failed; 0 ignored`) |

---

## 2. Most Recent Completed Milestone: Phase 158 (`SNFT` & `HANN`, 2026-11-29)

- **Stage 333 (`SNFT` — `ADR-564` / `CONF-315` / Chapter 317):**
  - Crate: `crates/hyperii-crypto/src/nanowire_topological_braiding_cryo_flux_trapping_shield.rs`
  - Engine: `SnftCryoFluxTrappingShieldEngine` | Wire: 240B `SnftDescriptor` (`SNFT`) | Domain: `HYPERII-V3-SNFT-CRYO-FLUX-TRAPPING-SHIELD-V1`
  - Tests: `crates/hyperii-crypto/tests/nanowire_topological_braiding_cryo_flux_trapping_shield_tests.rs` (5 unit + 5 deep integration tests incl. exact boundary acceptance/means, `0..240` tamper matrix, all error variants incl. all-zero/all-`0xFF` frame, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards) + `integration_stage333_snft_cryo_flux_trapping_shield_chaos_invariants`
  - CLI: `hyperii snft [init|telemetry|latch]`
- **Stage 334 (`HANN` — `ADR-565` / `CONF-316` / Chapter 318):**
  - Crate: `crates/hyperii-hnx/src/space_ground_cv_anyonic_interplanetary_occultation_navigation_fabric.rs`
  - Engine: `HannOccultationNavEngine` | Wire: 240B `HannDescriptor` (`HANN`) | Domain: `HYPERII-V3-HANN-OCCULTATION-NAVIGATION-V1`
  - Tests: `crates/hyperii-hnx/tests/space_ground_cv_anyonic_interplanetary_occultation_navigation_fabric_tests.rs` (5 unit + 5 deep integration tests incl. exact boundary acceptance/means, `0..240` tamper matrix, all error variants incl. all-zero/all-`0xFF` frame, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards) + `integration_stage334_hann_occultation_navigation_chaos_invariants`
  - CLI: `hyperii hann [init|telemetry|latch]`
- **Phase 158 Verification (Observed on Ubuntu 26.04 with `rustc 1.100.1`):**
  - `cargo fmt -p <pkg> -- --check` (all 11 crates): PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS (`0` warnings)
  - `cargo test --workspace --locked`: `2,225 passed; 0 failed; 0 ignored` (331 test suites)
  - `./scripts/verify-all.sh`: `ALL 9 VERIFICATION GATES PASSED WITH ZERO WARNINGS AND ZERO ERRORS!` (`CONF-001`–`CONF-316`, live Docker distroless container, C99 ABI, TypeScript/JS, Python 3, and .NET SDK Gate `[9/9]`)
  - CLI subcommands verified: `./target/release/hyperii snft [init|telemetry|latch]` and `./target/release/hyperii hann [init|telemetry|latch]`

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

## 4. Next Queued Implementation Scope (Phase 159+)

When the user triggers the next implementation phase (**Phase 159: Stages 335 & 336**):

1. **Paired Subsystem Allocation (Verify Zero Collisions First):**
   - **Stage 335 (`hyperii-crypto`):** Cryogenic Superconducting Nanowire Topological Anyonic subsystem -> `ADR-566` / `CONF-317` / Chapter 319 (`5` unit, `5` deep integration, `+1` chaos).
   - **Stage 336 (`hyperii-hnx`):** Space-Ground Continuous-Variable Anyonic Inter-Planetary subsystem -> `ADR-567` / `CONF-318` / Chapter 320 (`5` unit, `5` deep integration, `+1` chaos).
   - **Expected Post-Phase 159 Totals:** `159 Phases` | `336 Stages` | `ADR-001`–`ADR-567` | `CONF-001`–`CONF-318` (`318 / 318`) | `Ch. 319–320` | `2,247` Tests (`+22`).
2. **Pre-Commit Checklist:**
   - Run `Select-String` (Windows) or `grep` (Ubuntu) across codebase + docs confirming fresh 4-char magic tags (`SN*` / `HA*`), file names, `Stage 335`/`336`, `CONF-317`/`318`, `ADR-566`/`567` have zero conflicts.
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
