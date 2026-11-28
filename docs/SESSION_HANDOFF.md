# HyperII v3.0 — Cross-Laptop Session Handoff & Living Memory

> **Purpose:** Single Git-tracked source of truth so work switches seamlessly between **Windows** and **Ubuntu** without manually copying `~/.gemini` conversation files. Always read this file at session start and update it before pushing at session end.

---

## 1. Current Verified Baseline

| Metric | Current Value |
| :--- | :--- |
| **Branch / Baseline Commit** | `main` (Phase 155 verified on Ubuntu; see `git log -1` for commit SHA) |
| **Remotes** | `origin` (GitLab: `https://gitlab.com/nimnaofficials/HyperII-API.git`) & `github` (GitHub: `https://github.com/NimnaOfficial/HyperII-Core-Private.git`) |
| **Completed Phases / Stages** | **155 Phases / 328 Stages** (`Stage 1`–`Stage 328`) |
| **Normative ADRs** | `ADR-001`–`ADR-559` |
| **IETF Conformance Gates** | **`CONF-001`–`CONF-310` (`310 / 310` MANDATORY GATES)** |
| **Master Spec Chapters** | `Ch. 1`–`Ch. 312` |
| **Workspace Test Suite** | **`2,157 / 2,157` Tests Passing** (`0 failed; 0 ignored`) |

---

## 2. Most Recent Completed Milestone: Phase 155 (`SNJB` & `HANK`, 2026-11-29)

- **Stage 327 (`SNJB` — `ADR-558` / `CONF-309` / Chapter 311):**
  - Crate: `crates/hyperii-crypto/src/nanowire_topological_braiding_josephson_bias_filter.rs`
  - Engine: `SnjbJosephsonBiasFilterEngine` | Wire: 240B `SnjbDescriptor` (`SNJB`) | Domain: `HYPERII-V3-SNJB-JOSEPHSON-BIAS-FILTER-V1`
  - Tests: `crates/hyperii-crypto/tests/nanowire_topological_braiding_josephson_bias_filter_tests.rs` (4 unit + 4 deep integration tests incl. `0..240` tamper matrix and full error-variant/regression coverage) + `integration_stage327_snjb_josephson_bias_filter_chaos_invariants`
  - CLI: `hyperii snjb [init|telemetry|latch]`
- **Stage 328 (`HANK` — `ADR-559` / `CONF-310` / Chapter 312):**
  - Crate: `crates/hyperii-hnx/src/space_ground_cv_anyonic_interplanetary_pass_keepalive_fabric.rs`
  - Engine: `HankPassKeepaliveEngine` | Wire: 240B `HankDescriptor` (`HANK`) | Domain: `HYPERII-V3-HANK-PASS-KEEPALIVE-V1`
  - Tests: `crates/hyperii-hnx/tests/space_ground_cv_anyonic_interplanetary_pass_keepalive_fabric_tests.rs` (4 unit + 4 deep integration tests incl. `0..240` tamper matrix and full error-variant/regression coverage) + `integration_stage328_hank_pass_keepalive_chaos_invariants`
  - CLI: `hyperii hank [init|telemetry|latch]`
- **Phase 155 Verification (Observed on Ubuntu 26.04 with `rustc 1.100.1`):**
  - `cargo fmt -p <pkg> -- --check` (all 11 crates): PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS (`0` warnings)
  - `cargo test --workspace --locked`: `2,157 passed; 0 failed; 0 ignored` (325 test suites)
  - `./scripts/verify-all.sh`: `ALL 9 VERIFICATION GATES PASSED WITH ZERO WARNINGS AND ZERO ERRORS!` (`CONF-001`–`CONF-310`, live Docker distroless container, C99 ABI, TypeScript/JS, Python 3, and .NET SDK Gate `[9/9]`)
  - CLI subcommands verified: `./target/release/hyperii snjb [init|telemetry|latch]` and `./target/release/hyperii hank [init|telemetry|latch]`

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

## 4. Next Queued Implementation Scope (Phase 156+)

When the user triggers the next implementation phase (**Phase 156: Stages 329 & 330**):

1. **Paired Subsystem Allocation (Verify Zero Collisions First):**
   - **Stage 329 (`hyperii-crypto`):** Cryogenic Superconducting Nanowire Topological Anyonic subsystem -> `ADR-560` / `CONF-311` / Chapter 313 (`4` unit, `4` deep integration, `+1` chaos).
   - **Stage 330 (`hyperii-hnx`):** Space-Ground Continuous-Variable Anyonic Inter-Planetary subsystem -> `ADR-561` / `CONF-312` / Chapter 314 (`4` unit, `4` deep integration, `+1` chaos).
   - **Expected Post-Phase 156 Totals:** `156 Phases` | `330 Stages` | `ADR-001`–`ADR-561` | `CONF-001`–`CONF-312` (`312 / 312`) | `Ch. 313–314` | `2,175` Tests (`+18`).
2. **Pre-Commit Checklist:**
   - Run `Select-String` (Windows) or `grep` (Ubuntu) across codebase + docs confirming fresh 4-char magic tags (`SN*` / `HA*`), file names, `Stage 329`/`330`, `CONF-311`/`312`, `ADR-560`/`561` have zero conflicts.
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
