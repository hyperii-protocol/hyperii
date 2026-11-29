# HyperII v3.0 — Project Agent Rules (`GEMINI.md`)

This file is automatically loaded by Antigravity on both **Windows** and **Ubuntu**. Follow every section below strictly without skipping steps.

---

## 1. Mandatory Session-Start Sync & Context Refresh (Do First)

Whenever starting a session or receiving a new task on either laptop:

1. **Detect Host OS & Native Repo Root:**
   - **Windows:** `C:\Users\SANDANIMNE\Desktop\MyCodes\HyperII_API` (shell: PowerShell 5.1 — **never** use `&&`, chain with `; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`, run full verification via `powershell -ExecutionPolicy Bypass -File scripts/verify-all.ps1`).
   - **Ubuntu/Linux:** `/home/nima/projects/HyperII_API` (shell: `bash` — chain dependent commands with `&&`, run full verification via `./scripts/verify-all.sh`).
   - Confirm the working directory matches the current OS. Never run shell commands inside an old conversation whose workspace metadata is still bound to the *other* OS path; open a fresh native conversation in the current OS workspace when switching machines.
2. **Check Git & Dual-Remote Alignment (`origin` + `github`):**
   - Run the sync check first (Windows: `powershell -ExecutionPolicy Bypass -File scripts/sync-repo.ps1 -Action status`, Ubuntu: `./scripts/sync-repo.sh status`).
   - Fetch both remotes: `origin` (GitLab: `https://gitlab.com/nimnaofficials/HyperII-API.git`) and `github` (GitHub: `https://github.com/NimnaOfficial/HyperII-Core-Private.git`).
   - If local `HEAD` is cleanly behind matching remotes and tracked files are clean, fast-forward pull (`pull` action or `git pull --ff-only origin main`). If remotes diverged or tracked edits exist, stop and report before changing anything.
3. **Load Living Session Memory:**
   - Read `docs/SESSION_HANDOFF.md` in full to restore the latest milestone baseline, queued phase/stage plan, cross-OS notes, and untracked local exclusions.

---

## 2. HyperII v3.0 Stage Implementation & Quality Invariants (Zero-Defect Standard)

Before implementing any new Phase or Stage:

1. **Zero-Collision & Layout Preflight Check:**
   - Search `crates/hyperii-crypto/src/`, `crates/hyperii-hnx/src/`, `crates/hyperii-cli/src/main.rs`, `README.md`, `CHANGELOG.md`, `docs/STAGES_OF_IMPLEMENTATION.md`, `specs/adr/ADR-INDEX.md`, `audits/THREAT_MODEL_STRIDE.md`, `docs/MASTER_TRACEABILITY_MATRIX.md`, and `docs/WIKI.md` to guarantee zero collisions across the 4-char subsystem prefix, 4-byte ASCII magic bytes, `HYPERII-V3-*` MAC domain string, module filename, CLI dispatch aliases, `Stage NNN`, `Phase NNN`, `Ch. NNN`, `ADR-NNN`, and `CONF-NNN`.
   - Confirm exact `#[repr(C)]` wire layout summing to **240 bytes** with zero implicit padding (`execution_latency_ns: u64` aligned at byte 40; digest fields at `[48..208]`; keyed MAC at `[208..240]`).
2. **Safety & Wire Descriptor Standard:**
   - Line 1 of every protocol module must be `#![forbid(unsafe_code)]`. Restrict `unsafe` exclusively to `hyperii-ffi` and `hyperii-xdp`.
   - Use a canonical fixed **240-byte** `#[repr(C)]` wire descriptor with compile-time layout assertion (`const _: () = assert!(core::mem::size_of::<...>() == 240);`), 4-byte ASCII magic header, deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root, domain-separated `telemetry_digest` & `latched_post_state_root`, keyed BLAKE3 MAC over bytes `[0..208]` stored in `[208..240]`, strict monotonic epochs (`provided_epoch > last_epoch`), explicit domain bounds/thresholds, and `< 10.00 ms` (`10_000_000 ns`) SLO gating.
   - Implement the 3-step pipeline (`step1_validate_*`, `step2_synthesize_descriptor`, `step3_verify_and_latch`) plus `execute_and_latch`.
3. **Deep `5 + 5 + 1` Testing & CLI Integration Requirements (`+11` Tests / Stage, `+22` / Phase):**
   - **5 Crate Unit Tests:** (1) `size_of == 240` + all 3 profiles + chained roundtrip latch; (2) threshold/out-of-bounds/SLO/length rejections with unmutated engine state; (3) deterministic `.div_ceil(2)` Merkle tree over `0` (empty sentinel), `1`, `5` (odd), `8` (even), and reversed slices; (4) exhaustive lower/upper bounds on all 6 metric fields + byte-offset assertions + `verify_bytes(..., None)`; (5) `*_exact_boundary_acceptance_and_mean_aggregation` proving exact min/max boundaries, exact `10_000_000 ns` SLO ceiling, and exact integer mean division.
   - **5 Deep Integration Tests (`crates/*/tests/*_tests.rs`, `#![forbid(unsafe_code)]` line 1):** (1) multi-epoch lifecycle & wrong-MAC-key rejection; (2) same/regressing `NonMonotonicEpoch`, SLO breach, & forged descriptor `step3` guard; (3) exhaustive `0..240` single-byte tamper matrix; (4) all `verify_bytes` error variants including `[0u8; 240]` & `[0xFFu8; 240]` frame rejection + `step3` replay regression; (5) `*_mac_isolation_hgei_binding_and_zero_mutation_guard` (mutated `tx_master_hgei`, swapped `tx_master_hgei`/`rx_target_hgei`, mutated MAC, proving zero state mutation).
   - **1 Chaos Determinism & Replay Invariance Test** in `crates/hyperii-sim/tests/chaos_determinism_tests.rs`.
   - **CLI Wiring in `crates/hyperii-cli/src/main.rs`:** module imports, `certify` `CONF-NNN` check + updated conformance counter, `run_*_stageNNN` supporting `init` / `telemetry` / `latch`, command dispatch aliases, and `--help` entry.
4. **Documentation, Changelog & Verification Script Parity:**
   - Update all 9 project references together when completing a Phase (`scripts/verify-all.ps1`, `scripts/verify-all.sh`, `README.md`, `docs/STAGES_OF_IMPLEMENTATION.md`, `specs/adr/ADR-INDEX.md`, `audits/THREAT_MODEL_STRIDE.md`, `docs/MASTER_TRACEABILITY_MATRIX.md`, `docs/WIKI.md`, `docs/SESSION_HANDOFF.md`) plus `CHANGELOG.md`.
   - Run an automated scan across active headers, TOC anchors, Mermaid diagrams (`docs/WIKI.md`), CLI banners, and verifier scripts confirming **zero stale Stage/Phase/ADR/CONF/Test totals** remain.
5. **Project Completion Horizon & Mandatory Remaining-% Reporting (`Stage 400 Horizon`):**
   - Track overall progress against the **Stage 400 Master Horizon** (`Phase 191` | `400 Stages` | `CONF-382` | `ADR-631` | `Ch. 384`).
   - After **every** phase implementation (in both `docs/SESSION_HANDOFF.md` and the final user summary), report exact completion & remaining percentages: e.g. `Stages Completed = S / 400 (P%)` and **`Remaining Implementation = (400 - S) / 400 stages / (191 - Phase) phases (R%)`**.

---

## 3. Mandatory Verification & Final-Answer Accuracy

Never report tests, conformance gates, or builds as passing unless directly observed after the final edit:

1. Run formatting check across all 11 workspace crates (`cargo fmt -p <pkg> -- --check`).
2. Run strict static analysis (`cargo clippy --workspace --all-targets -- -D warnings`).
3. Run the full workspace test suite (`cargo test --workspace --locked`) and verify the exact passed test sum (`0 failed; 0 ignored`) plus explicit pass lines for all newly added stage unit, integration, and chaos tests.
4. Run the full 9-gate enterprise verifier matching the host OS (`powershell -ExecutionPolicy Bypass -File scripts/verify-all.ps1` on Windows; `./scripts/verify-all.sh` on Ubuntu) plus `init` / `telemetry` / `latch` CLI subcommands for every newly added stage.

---

## 4. Mandatory Session-End Git Hygiene & Dual-Remote Push

1. **NEVER run `git add -A` or `git add .`**.
2. **NEVER touch, commit, or push** `edu_doc/` (ignored) or local untracked assets:
   - `HyperII_v3_Academic_Presentation.pptx`
   - `HyperII_v3_Comprehensive_Architecture_and_Roadmap_Report.pdf`
   - `HyperII_v3_Eraser_IO_Architecture_Diagram_Guide.txt`
   - `HyperII_v3_Visual_Demo_and_Studio_UI_Guide.pdf`
   - `docs/HyperII v3.0 (v3.0.0-FINAL) — Unified Identity-First Communication Architecture Diagrm.svg`
   - `docs/hyperii_digrm_code.txt`
   - `docs/hyperii_v3_architecture.drawio`
   - `scratch/`
   - `scripts/generate_report_pdf.py`
3. Update `docs/SESSION_HANDOFF.md` with the new commit summary, verified counts, OS verification results, and next queued phase/stages.
4. Selectively `git add -- <explicit modified & new files>`, verify `git diff --cached --name-only`, commit on `main`, and push to **both** remotes (`origin` and `github`), verifying both remote `main` SHAs match `HEAD`.
