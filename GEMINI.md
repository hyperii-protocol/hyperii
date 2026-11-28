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

## 2. HyperII v3.0 Stage Implementation & Quality Invariants

Before implementing any new Phase or Stage:

1. **Zero-Collision Preflight Check:** Search the codebase and docs (`docs/STAGES_OF_IMPLEMENTATION.md`, `specs/adr/ADR-INDEX.md`, `audits/THREAT_MODEL_STRIDE.md`, `docs/MASTER_TRACEABILITY_MATRIX.md`, `docs/WIKI.md`) to ensure zero collisions for the 4-char subsystem prefix, file names, `Stage NNN`, `Phase NNN`, `Ch. NNN`, `ADR-NNN`, and `CONF-NNN`.
2. **Safety & Wire Descriptor Standard:**
   - Line 1 of every protocol module must be `#![forbid(unsafe_code)]`. Restrict `unsafe` exclusively to `hyperii-ffi` and `hyperii-xdp`.
   - Use a canonical fixed **240-byte** `#[repr(C)]` wire descriptor with compile-time layout assertion (`const _: () = assert!(core::mem::size_of::<...>() == 240);`), 4-byte ASCII magic header, deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root, domain-separated `telemetry_digest` & `latched_post_state_root`, keyed BLAKE3 MAC over bytes `[0..208]` stored in `[208..240]`, strict monotonic epochs (`provided_epoch > last_epoch`), explicit domain bounds/thresholds, and `< 10.00 ms` (`10_000_000 ns`) SLO gating.
   - Implement the 3-step pipeline (`step1_validate_*`, `step2_synthesize_descriptor`, `step3_verify_and_latch`) plus `execute_and_latch`.
3. **Deep Testing & CLI Integration Requirements (Per Stage):**
   - Crate unit tests (`>= 3`) + dedicated integration test file (`>= 3` tests including an exhaustive `0..240` single-byte tamper matrix).
   - Chaos determinism & replay invariance test in `crates/hyperii-sim/tests/chaos_determinism_tests.rs`.
   - CLI wiring in `crates/hyperii-cli/src/main.rs`: imports, `certify` `CONF-NNN` check + updated conformance counter, `run_*_stageNNN` supporting `init` / `telemetry` / `latch`, command dispatch aliases, and `--help` entry.
4. **Documentation & Verification Script Parity:**
   - Update all 9 project references together when completing a Phase: `scripts/verify-all.ps1`, `scripts/verify-all.sh`, `README.md`, `docs/STAGES_OF_IMPLEMENTATION.md`, `specs/adr/ADR-INDEX.md`, `audits/THREAT_MODEL_STRIDE.md`, `docs/MASTER_TRACEABILITY_MATRIX.md`, `docs/WIKI.md`, and `docs/SESSION_HANDOFF.md`.
   - Run a search check confirming no stale Stage/Phase/ADR/CONF/Test totals remain in active headers, banners, or scripts.

---

## 3. Mandatory Verification & Final-Answer Accuracy

Never report tests, conformance gates, or builds as passing unless directly observed after the final edit:

1. Run formatting check across all 11 workspace crates (`cargo fmt -p <pkg> -- --check`).
2. Run strict static analysis (`cargo clippy --workspace --all-targets -- -D warnings`).
3. Run the full workspace test suite (`cargo test --workspace --locked`) and verify the exact passed test sum (`0 failed; 0 ignored`).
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
