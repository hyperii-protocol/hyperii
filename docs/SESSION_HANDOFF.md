# HyperII v3.0 — Cross-Laptop Session Handoff & Living Memory

> **Purpose:** Single Git-tracked source of truth so work switches seamlessly between **Windows** and **Ubuntu** without manually copying `~/.gemini` conversation files. Always read this file at session start and update it before pushing at session end.

---

## 1. Current Verified Baseline

| Metric | Current Value |
| :--- | :--- |
| **Branch / Baseline Commit** | `main` (Phase 151 verified on Ubuntu; see `git log -1` for commit SHA) |
| **Remotes** | `origin` (GitLab: `https://gitlab.com/nimnaofficials/HyperII-API.git`) & `github` (GitHub: `https://github.com/NimnaOfficial/HyperII-Core-Private.git`) |
| **Completed Phases / Stages** | **151 Phases / 320 Stages** (`Stage 1`–`Stage 320`) |
| **Normative ADRs** | `ADR-001`–`ADR-551` |
| **IETF Conformance Gates** | **`CONF-001`–`CONF-302` (`302 / 302` MANDATORY GATES)** |
| **Master Spec Chapters** | `Ch. 1`–`Ch. 304` |
| **Workspace Test Suite** | **`2,081 / 2,081` Tests Passing** (`0 failed; 0 ignored`) |

---

## 2. Most Recent Completed Milestone: Phase 151 (2026-11-28)

- **Stage 319 (`SNQR` — `ADR-550` / `CONF-301` / Chapter 303):**
  - Crate: `crates/hyperii-crypto/src/nanowire_topological_braiding_readout_multiplexer.rs`
  - Engine: `SnqrReadoutMultiplexerEngine` | Wire: 240B `SnqrDescriptor` (`SNQR`) | Domain: `HYPERII-V3-SNQR-READOUT-MULTIPLEXER-V1`
  - Tests: `crates/hyperii-crypto/tests/nanowire_topological_braiding_readout_multiplexer_tests.rs` + `integration_stage319_snqr_readout_multiplexer_chaos_invariants`
  - CLI: `hyperii snqr [init|telemetry|latch]`
- **Stage 320 (`HANG` — `ADR-551` / `CONF-302` / Chapter 304):**
  - Crate: `crates/hyperii-hnx/src/space_ground_cv_anyonic_interplanetary_adaptive_array_phasing_fabric.rs`
  - Engine: `HangArrayPhasingEngine` | Wire: 240B `HangDescriptor` (`HANG`) | Domain: `HYPERII-V3-HANG-ADAPTIVE-ARRAY-PHASING-V1`
  - Tests: `crates/hyperii-hnx/tests/space_ground_cv_anyonic_interplanetary_adaptive_array_phasing_fabric_tests.rs` + `integration_stage320_hang_array_phasing_chaos_invariants`
  - CLI: `hyperii hang [init|telemetry|latch]`
- **Cross-OS Compatibility Fixes Included in Phase 151:**
  - Resolved `clippy::needless_range_loop` under `rustc 1.100.1` in `crates/hyperii-crypto/src/enclave.rs`, `crates/hyperii-xdp/src/stress.rs`, and `crates/hyperii-sim/tests/symbolic_kani_tests.rs`.
  - Added `<RollForward>Major</RollForward>` to `sdks/dotnet/HyperII.Sdk.csproj` and OS-aware `libhyperii_ffi.so`/`libhyperii_ffi.dylib`/`hyperii_ffi.dll` resolution in `sdks/dotnet/HyperIISdk.cs` so Gate `[9/9]` passes natively on Ubuntu `.NET 10` as well as Windows `.NET 9`.
- **Phase 151 Verification (Observed on Ubuntu 26.04 with `rustc 1.100.1`):**
  - `cargo fmt -p <pkg> -- --check` (all 11 crates): PASS
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS (0 warnings)
  - `cargo test --workspace --locked`: `2,081 passed; 0 failed; 0 ignored`
  - `./scripts/verify-all.sh`: `ALL 9 VERIFICATION GATES PASSED` (including live Docker distroless container build + `verify-vectors` smoke test, C99 ABI, TypeScript/JS, Python 3.13, and .NET SDK Gate `[9/9]`)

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

## 4. Next Queued Implementation Scope (Phase 152+)

When the user triggers the next implementation phase (**Phase 152: Stages 321 & 322**):

1. **Paired Subsystem Allocation (Verify Zero Collisions First):**
   - **Stage 321 (`hyperii-crypto`):** Cryogenic Superconducting Nanowire Topological Anyonic subsystem -> `ADR-552` / `CONF-303` / Chapter 305 (+3 unit, +3 integration, +1 chaos = `+7` tests).
   - **Stage 322 (`hyperii-hnx`):** Space-Ground Continuous-Variable Anyonic Inter-Planetary subsystem -> `ADR-553` / `CONF-304` / Chapter 306 (+3 unit, +3 integration, +1 chaos = `+7` tests).
   - **Expected Post-Phase 152 Totals:** `152 Phases` | `322 Stages` | `ADR-001`–`ADR-553` | `CONF-001`–`CONF-304` (`304 / 304`) | `Ch. 305–306` | `2,095 / 2,095` Tests (`+14`).
2. **Pre-Commit Checklist:**
   - Run `Select-String` (Windows) or `grep`/`rg` (Ubuntu) across codebase + docs confirming fresh 4-char magic tags (`SN*` / `HA*`), file names, `Stage 321`/`322`, `CONF-303`/`304`, `ADR-552`/`553` have zero conflicts.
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
