# HyperII v3.0 — Cross-Laptop Session Handoff & Living Memory

> **Purpose:** Single Git-tracked source of truth so work switches seamlessly between **Windows** and **Ubuntu** without manually copying `~/.gemini` conversation files. Always read this file at session start and update it before pushing at session end.

---

## 1. Current Verified Baseline

| Metric | Current Value |
| :--- | :--- |
| **Branch / Baseline Commit** | `main` (Phase 156 verified on Ubuntu; see `git log -1` for commit SHA) |
| **Remotes** | `origin` (GitLab: `https://gitlab.com/nimnaofficials/HyperII-API.git`) & `github` (GitHub: `https://github.com/NimnaOfficial/HyperII-Core-Private.git`) |
| **Completed Phases / Stages** | **156 Phases / 330 Stages** (`Stage 1`–`Stage 330`) |
| **Normative ADRs** | `ADR-001`–`ADR-561` |
| **IETF Conformance Gates** | **`CONF-001`–`CONF-312` (`312 / 312` MANDATORY GATES)** |
| **Master Spec Chapters** | `Ch. 1`–`Ch. 314` |
| **Workspace Test Suite** | **`2,181 / 2,181` Tests Passing** (`0 failed; 0 ignored`) |

---

## 2. Most Recent Completed Milestone: Phase 156 (`SNTD` & `HANL`, 2026-11-29)

- **Stage 329 (`SNTD` — `ADR-560` / `CONF-311` / Chapter 313):**
  - Crate: `crates/hyperii-crypto/src/nanowire_topological_braiding_cryo_thermometry_monitor.rs`
  - Engine: `SntdCryoThermometryEngine` | Wire: 240B `SntdDescriptor` (`SNTD`) | Domain: `HYPERII-V3-SNTD-CRYO-THERMOMETRY-MONITOR-V1`
  - Tests: `crates/hyperii-crypto/tests/nanowire_topological_braiding_cryo_thermometry_monitor_tests.rs` (5 unit + 5 deep integration tests incl. exact boundary acceptance/means, `0..240` tamper matrix, all error variants, HGEI-binding & zero-mutation guards) + `integration_stage329_sntd_cryo_thermometry_chaos_invariants`
  - CLI: `hyperii sntd [init|telemetry|latch]`
- **Stage 330 (`HANL` — `ADR-561` / `CONF-312` / Chapter 314):**
  - Crate: `crates/hyperii-hnx/src/space_ground_cv_anyonic_interplanetary_cislunar_relay_fabric.rs`
  - Engine: `HanlCislunarRelayEngine` | Wire: 240B `HanlDescriptor` (`HANL`) | Domain: `HYPERII-V3-HANL-CISLUNAR-RELAY-V1`
  - Tests: `crates/hyperii-hnx/tests/space_ground_cv_anyonic_interplanetary_cislunar_relay_fabric_tests.rs` (5 unit + 5 deep integration tests incl. exact boundary acceptance/means, `0..240` tamper matrix, all error variants, HGEI-binding & zero-mutation guards) + `integration_stage330_hanl_cislunar_relay_chaos_invariants`
  - CLI: `hyperii hanl [init|telemetry|latch]`
- **Deeper Phase 155 Checkup Hardening Included:** Added `integration_stage327_snjb_mac_isolation_hgei_binding_and_zero_mutation_guard` and `integration_stage328_hank_mac_isolation_hgei_binding_and_zero_mutation_guard` (`+2` deep tests).
- **Phase 156 Verification (Observed on Ubuntu 26.04 with `rustc 1.100.1`):**
  - `cargo fmt -p <pkg> -- --check` (all 11 crates): PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS (`0` warnings)
  - `cargo test --workspace --locked`: `2,181 passed; 0 failed; 0 ignored` (327 test suites)
  - `./scripts/verify-all.sh`: `ALL 9 VERIFICATION GATES PASSED WITH ZERO WARNINGS AND ZERO ERRORS!` (`CONF-001`–`CONF-312`, live Docker distroless container, C99 ABI, TypeScript/JS, Python 3, and .NET SDK Gate `[9/9]`)
  - CLI subcommands verified: `./target/release/hyperii sntd [init|telemetry|latch]` and `./target/release/hyperii hanl [init|telemetry|latch]`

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

## 4. Next Queued Implementation Scope (Phase 157+)

When the user triggers the next implementation phase (**Phase 157: Stages 331 & 332**):

1. **Paired Subsystem Allocation (Verify Zero Collisions First):**
   - **Stage 331 (`hyperii-crypto`):** Cryogenic Superconducting Nanowire Topological Anyonic subsystem -> `ADR-562` / `CONF-313` / Chapter 315 (`5` unit, `5` deep integration, `+1` chaos).
   - **Stage 332 (`hyperii-hnx`):** Space-Ground Continuous-Variable Anyonic Inter-Planetary subsystem -> `ADR-563` / `CONF-314` / Chapter 316 (`5` unit, `5` deep integration, `+1` chaos).
   - **Expected Post-Phase 157 Totals:** `157 Phases` | `332 Stages` | `ADR-001`–`ADR-563` | `CONF-001`–`CONF-314` (`314 / 314`) | `Ch. 315–316` | `2,203` Tests (`+22`).
2. **Pre-Commit Checklist:**
   - Run `Select-String` (Windows) or `grep` (Ubuntu) across codebase + docs confirming fresh 4-char magic tags (`SN*` / `HA*`), file names, `Stage 331`/`332`, `CONF-313`/`314`, `ADR-562`/`563` have zero conflicts.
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
