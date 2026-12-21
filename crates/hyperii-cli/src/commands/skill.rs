#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

pub const SKILL_VERSION: &str = "3.1.0";

pub const SKILL_MD: &str = include_str!("../../skills/hyperii/SKILL.md");
pub const REF_01: &str =
    include_str!("../../skills/hyperii/references/01-architecture-and-decision-guide.md");
pub const REF_02: &str =
    include_str!("../../skills/hyperii/references/02-rust-server-and-crates-guide.md");
pub const REF_03: &str =
    include_str!("../../skills/hyperii/references/03-client-wasm-ts-and-frontends.md");
pub const REF_04: &str =
    include_str!("../../skills/hyperii/references/04-hcs-contracts-and-binary-framing.md");
pub const REF_05: &str =
    include_str!("../../skills/hyperii/references/05-security-hcap-ccbf-and-l5-ai-agents.md");
pub const REF_06: &str =
    include_str!("../../skills/hyperii/references/06-hybrid-migration-and-legacy-bridges.md");
pub const REF_07: &str =
    include_str!("../../skills/hyperii/references/07-error-triage-testing-and-production.md");
pub const ASSET_HCS: &str = include_str!("../../skills/hyperii/assets/starter-contract.hcs");
pub const ASSET_RUST: &str = include_str!("../../skills/hyperii/assets/rust-service-pattern.rs");
pub const ASSET_TS: &str = include_str!("../../skills/hyperii/assets/ts-client-bridge.ts");
pub const ASSET_AI_L5: &str =
    include_str!("../../skills/hyperii/assets/ai-agent-l5-guard-pattern.ts");
pub const SCRIPT_VERIFY: &str = include_str!("../../skills/hyperii/scripts/verify-workspace.mjs");
pub const SCRIPT_AUDIT: &str =
    include_str!("../../skills/hyperii/scripts/audit-security-invariants.mjs");

pub const CANONICAL_SKILL_FILES: &[(&str, &str)] = &[
    ("SKILL.md", SKILL_MD),
    ("references/01-architecture-and-decision-guide.md", REF_01),
    ("references/02-rust-server-and-crates-guide.md", REF_02),
    ("references/03-client-wasm-ts-and-frontends.md", REF_03),
    ("references/04-hcs-contracts-and-binary-framing.md", REF_04),
    (
        "references/05-security-hcap-ccbf-and-l5-ai-agents.md",
        REF_05,
    ),
    (
        "references/06-hybrid-migration-and-legacy-bridges.md",
        REF_06,
    ),
    (
        "references/07-error-triage-testing-and-production.md",
        REF_07,
    ),
    ("assets/starter-contract.hcs", ASSET_HCS),
    ("assets/rust-service-pattern.rs", ASSET_RUST),
    ("assets/ts-client-bridge.ts", ASSET_TS),
    ("assets/ai-agent-l5-guard-pattern.ts", ASSET_AI_L5),
    ("scripts/verify-workspace.mjs", SCRIPT_VERIFY),
    ("scripts/audit-security-invariants.mjs", SCRIPT_AUDIT),
];

const CURSOR_RULE_MDC: &str = r#"---
description: Full-lifecycle HyperII v3.0 binary protocol, 12 Rust crates, @hyperii/client WASM/TS SDK, .hcs contracts, and 5-layer security invariants.
globs:
  - "**/*.rs"
  - "**/*.ts"
  - "**/*.tsx"
  - "**/*.js"
  - "**/*.jsx"
  - "**/*.vue"
  - "**/*.svelte"
  - "**/*.hcs"
  - "**/hyperii*.json"
alwaysApply: false
---

# HyperII v3.0 Agent Rule (Cursor Adapter)

Load the canonical HyperII Agent Skill at `.cursor/skills/hyperii/SKILL.md` (or `.agents/skills/hyperii/SKILL.md`) before designing, implementing, or debugging HyperII code.

- Never weaken Layer 1-5 wire checks (`AEAD_TAG_FAIL`, `REPLAY_DROPPED`, `FLIP_DEDUPLICATED`, `HCAP_HOLDER_MISMATCH`, `HCAP_REVOKED_CCBF`, `0x05`, `0x04`).
- Preserve `#![forbid(unsafe_code)]` across all protocol crates.
- Verify workspaces with `node .agents/skills/hyperii/scripts/verify-workspace.mjs .` and `node .agents/skills/hyperii/scripts/audit-security-invariants.mjs .`.
"#;

const WINDSURF_RULE_MD: &str = r#"# HyperII v3.0 Agent Rule (Windsurf Adapter)

Before implementing or debugging HyperII v3.0 code, read `.agents/skills/hyperii/SKILL.md` and route to the specific reference under `.agents/skills/hyperii/references/` matching your task:

- `01-architecture-and-decision-guide.md` — Native vs Hybrid vs REST, 1+1+3 wire lifecycle
- `02-rust-server-and-crates-guide.md` — 12 Rust crates, `hyperii::prelude::*`, handlers & DB wiring
- `03-client-wasm-ts-and-frontends.md` — `@hyperii/client` WASM/TS + 6 frontend stacks
- `04-hcs-contracts-and-binary-framing.md` — `.hcs` contracts & `HES-Aligned v3`
- `05-security-hcap-ccbf-and-l5-ai-agents.md` — `X-Wing`, `FLIP`, `HCapTokenV3`, `CCBF`, `0x05`/`0x04`
- `06-hybrid-migration-and-legacy-bridges.md` — REST/Express/Spring Boot bridging
- `07-error-triage-testing-and-production.md` — Wire errors, security tests, Docker, CLI parity

Verify changes with `node .agents/skills/hyperii/scripts/verify-workspace.mjs .` and `node .agents/skills/hyperii/scripts/audit-security-invariants.mjs .`.
"#;

const COPILOT_INSTRUCTIONS_MD: &str = r#"---
applyTo: "**/*.{rs,ts,tsx,js,jsx,vue,svelte,hcs,toml}"
---

# HyperII v3.0 Engineering Instructions (GitHub Copilot Adapter)

Follow the canonical HyperII Agent Skill at `.github/skills/hyperii/SKILL.md` (or `.agents/skills/hyperii/SKILL.md`):

1. Route to the exact deep reference in `references/01..07-*.md` and blueprint in `assets/*` matching the task.
2. Never introduce `unsafe` code outside `hyperii-ffi` or `hyperii-xdp`.
3. Never bypass Layer 1 `X-Wing`+AEAD, Layer 2 `FLIP`/replay window, Layer 3 `HES-Aligned v3`/`CPCP`, Layer 4 `HCapTokenV3`/`CCBF`, or Layer 5 `Tainted<T>` (`0x05`) / Ed25519 Human Enclave (`0x04`).
4. Run `verify-workspace.mjs` and `audit-security-invariants.mjs` before completing workspace edits.
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkillTarget {
    Auto,
    Agents,
    Claude,
    Cursor,
    Codex,
    Agy,
    Gemini,
    Windsurf,
    Copilot,
    OpenClaw,
    All,
    None,
}

impl SkillTarget {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "agents" => Ok(Self::Agents),
            "claude" => Ok(Self::Claude),
            "cursor" => Ok(Self::Cursor),
            "codex" => Ok(Self::Codex),
            "agy" | "antigravity" => Ok(Self::Agy),
            "gemini" => Ok(Self::Gemini),
            "windsurf" => Ok(Self::Windsurf),
            "copilot" => Ok(Self::Copilot),
            "openclaw" => Ok(Self::OpenClaw),
            "all" => Ok(Self::All),
            "none" => Ok(Self::None),
            other => Err(format!(
                "Invalid skill target '{other}'. Supported: auto, agents, claude, cursor, codex, agy, gemini, windsurf, copilot, openclaw, all, none."
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Agents => "agents",
            Self::Claude => "claude",
            Self::Cursor => "cursor",
            Self::Codex => "codex",
            Self::Agy => "agy",
            Self::Gemini => "gemini",
            Self::Windsurf => "windsurf",
            Self::Copilot => "copilot",
            Self::OpenClaw => "openclaw",
            Self::All => "all",
            Self::None => "none",
        }
    }
}

pub fn planned_skill_entries(target: SkillTarget) -> Vec<(String, &'static str)> {
    planned_skill_entries_with_scope(target, false)
}

pub fn planned_skill_entries_with_scope(
    target: SkillTarget,
    is_global: bool,
) -> Vec<(String, &'static str)> {
    if target == SkillTarget::None {
        return Vec::new();
    }

    let mut entries: Vec<(String, &'static str)> = Vec::new();
    let push_bundle = |entries: &mut Vec<(String, &'static str)>, prefix: &str| {
        for (rel, content) in CANONICAL_SKILL_FILES {
            entries.push((format!("{prefix}/{rel}"), *content));
        }
    };

    match target {
        SkillTarget::None => {}
        SkillTarget::Auto | SkillTarget::Agents | SkillTarget::Agy => {
            push_bundle(&mut entries, ".agents/skills/hyperii");
        }
        SkillTarget::Claude => {
            push_bundle(&mut entries, ".claude/skills/hyperii");
        }
        SkillTarget::Gemini => {
            push_bundle(&mut entries, ".gemini/skills/hyperii");
        }
        SkillTarget::Codex => {
            push_bundle(&mut entries, ".agents/skills/hyperii");
            push_bundle(&mut entries, ".codex/skills/hyperii");
        }
        SkillTarget::OpenClaw => {
            push_bundle(&mut entries, ".openclaw/skills/hyperii");
        }
        SkillTarget::Cursor => {
            if is_global {
                // Cursor skills are project-scoped; fall back safely to universal ~/.agents/skills/hyperii.
                push_bundle(&mut entries, ".agents/skills/hyperii");
            } else {
                push_bundle(&mut entries, ".cursor/skills/hyperii");
                entries.push((".cursor/rules/hyperii.mdc".to_string(), CURSOR_RULE_MDC));
            }
        }
        SkillTarget::Copilot => {
            push_bundle(&mut entries, ".github/skills/hyperii");
            if !is_global {
                entries.push((
                    ".github/instructions/hyperii.instructions.md".to_string(),
                    COPILOT_INSTRUCTIONS_MD,
                ));
            }
        }
        SkillTarget::Windsurf => {
            push_bundle(&mut entries, ".agents/skills/hyperii");
            if !is_global {
                entries.push((".windsurf/rules/hyperii.md".to_string(), WINDSURF_RULE_MD));
            }
        }
        SkillTarget::All => {
            push_bundle(&mut entries, ".agents/skills/hyperii");
            entries.push((".claude/skills/hyperii/SKILL.md".to_string(), SKILL_MD));
            entries.push((".codex/skills/hyperii/SKILL.md".to_string(), SKILL_MD));
            entries.push((".gemini/skills/hyperii/SKILL.md".to_string(), SKILL_MD));
            entries.push((".openclaw/skills/hyperii/SKILL.md".to_string(), SKILL_MD));
            if !is_global {
                entries.push((".cursor/skills/hyperii/SKILL.md".to_string(), SKILL_MD));
                entries.push((".cursor/rules/hyperii.mdc".to_string(), CURSOR_RULE_MDC));
                entries.push((".github/skills/hyperii/SKILL.md".to_string(), SKILL_MD));
                entries.push((
                    ".github/instructions/hyperii.instructions.md".to_string(),
                    COPILOT_INSTRUCTIONS_MD,
                ));
                entries.push((".windsurf/rules/hyperii.md".to_string(), WINDSURF_RULE_MD));
            }
        }
    }

    entries
}

fn normalize_lf(s: &str) -> String {
    s.replace("\r\n", "\n")
}

fn resolve_home_dir() -> Result<PathBuf, String> {
    if let Ok(home) = env::var("USERPROFILE") {
        if !home.trim().is_empty() {
            return Ok(PathBuf::from(home));
        }
    }
    if let Ok(home) = env::var("HOME") {
        if !home.trim().is_empty() {
            return Ok(PathBuf::from(home));
        }
    }
    Err("Could not determine user home directory (HOME / USERPROFILE not set).".to_string())
}

pub fn install_skill(
    target_dir: &Path,
    target: SkillTarget,
    dry_run: bool,
    force: bool,
) -> Result<Vec<String>, String> {
    install_skill_with_scope(target_dir, target, dry_run, force, false)
}

pub fn install_skill_with_scope(
    target_dir: &Path,
    target: SkillTarget,
    dry_run: bool,
    force: bool,
    is_global: bool,
) -> Result<Vec<String>, String> {
    if is_global && target == SkillTarget::Cursor {
        eprintln!(
            "[warn] Cursor skills are project-scoped (.cursor/skills/hyperii). Installing universal bundle into ~/.agents/skills/hyperii/ instead; omit --global inside a repo to write .cursor/."
        );
    }

    let entries = planned_skill_entries_with_scope(target, is_global);
    if entries.is_empty() {
        return Ok(Vec::new());
    }

    if !force {
        let mut conflicts = Vec::new();
        for (rel, content) in &entries {
            let dest = target_dir.join(rel);
            if dest.exists() {
                let existing = fs::read_to_string(&dest).unwrap_or_default();
                if normalize_lf(&existing) != normalize_lf(content) {
                    conflicts.push(rel.clone());
                }
            }
        }
        if !conflicts.is_empty() {
            return Err(format!(
                "Refusing to overwrite {} locally modified skill file(s) without --force:\n  - {}\nHint: Pass --force to refresh these files from HyperII v{SKILL_VERSION}.",
                conflicts.len(),
                conflicts.join("\n  - ")
            ));
        }
    }

    let mut written = Vec::with_capacity(entries.len());
    for (rel, content) in entries {
        if !dry_run {
            let dest = target_dir.join(&rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create '{}': {e}", parent.display()))?;
            }
            let normalized = normalize_lf(content);
            let needs_write = match fs::read_to_string(&dest) {
                Ok(existing) => normalize_lf(&existing) != normalized,
                Err(_) => true,
            };
            if needs_write {
                fs::write(&dest, normalized)
                    .map_err(|e| format!("Failed to write '{}': {e}", dest.display()))?;
            }
        }
        written.push(rel);
    }

    Ok(written)
}

pub struct SkillCheckReport {
    pub found_root: Option<PathBuf>,
    pub missing_files: Vec<String>,
    pub version_ok: bool,
}

pub fn check_skill(base_dir: &Path) -> SkillCheckReport {
    let candidates = [
        base_dir.join(".agents/skills/hyperii"),
        base_dir.join(".claude/skills/hyperii"),
        base_dir.join(".cursor/skills/hyperii"),
        base_dir.join(".codex/skills/hyperii"),
        base_dir.join(".gemini/skills/hyperii"),
        base_dir.join(".github/skills/hyperii"),
        base_dir.join(".openclaw/skills/hyperii"),
    ];

    let found_root = candidates.into_iter().find(|p| p.join("SKILL.md").exists());
    let Some(root) = found_root else {
        return SkillCheckReport {
            found_root: None,
            missing_files: CANONICAL_SKILL_FILES
                .iter()
                .map(|(rel, _)| (*rel).to_string())
                .collect(),
            version_ok: false,
        };
    };

    let mut missing = Vec::new();
    for (rel, _) in CANONICAL_SKILL_FILES {
        let p = root.join(rel);
        let non_empty = fs::metadata(&p).map(|m| m.len() > 0).unwrap_or(false);
        if !non_empty {
            missing.push((*rel).to_string());
        }
    }

    let skill_text = normalize_lf(&fs::read_to_string(root.join("SKILL.md")).unwrap_or_default());
    let has_frontmatter = skill_text.starts_with("---\n") && skill_text[4..].contains("\n---\n");
    let version_ok = has_frontmatter
        && skill_text.contains(&format!("version: \"{SKILL_VERSION}\""))
        && skill_text.contains("name: hyperii");

    SkillCheckReport {
        found_root: Some(root),
        missing_files: missing,
        version_ok,
    }
}

pub fn print_skill_help() {
    println!("Usage: hyperii skill <subcommand> [options]\n");
    println!("Manage the official HyperII AI Agent Skill (agentskills.io Open Standard).\n");
    println!("Subcommands:");
    println!("  install [--target <target>] [--dir <path>] [--global] [--dry-run] [--force]");
    println!("                         Install the complete 14-file HyperII Agent Skill offline");
    println!("                         Targets: auto (default), agents, claude, cursor, codex,");
    println!("                                  agy, gemini, windsurf, copilot, openclaw, all");
    println!("  check [--dir <path>] [--global]");
    println!("                         Verify installed skill integrity & version");
    println!("  print                  Print canonical SKILL.md to stdout");
    println!("  -h, --help             Show this help message\n");
    println!("Examples:");
    println!("  hyperii skill install --target all --dir .");
    println!("  hyperii skill install --target claude --global");
    println!("  hyperii skill check --dir .");
}

pub fn cmd_skill(args: &[String]) {
    let sub = args.get(2).map(|s| s.as_str()).unwrap_or("--help");
    match sub {
        "-h" | "--help" | "help" => print_skill_help(),
        "print" => {
            print!("{SKILL_MD}");
        }
        "check" => {
            let mut dir = PathBuf::from(".");
            let mut is_global = false;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--dir" => {
                        i += 1;
                        if let Some(v) = args.get(i) {
                            dir = PathBuf::from(v);
                        } else {
                            eprintln!("[hyperii skill check] Missing value after --dir");
                            process::exit(2);
                        }
                    }
                    "--global" => is_global = true,
                    "-h" | "--help" => {
                        print_skill_help();
                        return;
                    }
                    other => {
                        eprintln!("[hyperii skill check] Unknown argument '{other}'");
                        process::exit(2);
                    }
                }
                i += 1;
            }
            if is_global {
                match resolve_home_dir() {
                    Ok(h) => dir = h,
                    Err(e) => {
                        eprintln!("[hyperii skill check] {e}");
                        process::exit(1);
                    }
                }
            }

            let rep = check_skill(&dir);
            match rep.found_root {
                Some(root) if rep.missing_files.is_empty() && rep.version_ok => {
                    println!(
                        "[OK] HyperII Agent Skill v{SKILL_VERSION} (14 files) verified at {}",
                        root.display()
                    );
                }
                Some(root) => {
                    eprintln!(
                        "[FAIL] HyperII Agent Skill at {} is incomplete (version_ok={}, missing={:?})",
                        root.display(),
                        rep.version_ok,
                        rep.missing_files
                    );
                    process::exit(1);
                }
                None => {
                    eprintln!(
                        "[FAIL] No HyperII Agent Skill found under {} (.agents, .claude, .cursor, .codex, .gemini, .github, or .openclaw).",
                        dir.display()
                    );
                    eprintln!(
                        "       Run: hyperii skill install --target auto --dir {}",
                        dir.display()
                    );
                    process::exit(1);
                }
            }
        }
        "install" => {
            let mut target = SkillTarget::Auto;
            let mut dir = PathBuf::from(".");
            let mut is_global = false;
            let mut dry_run = false;
            let mut force = false;

            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--target" => {
                        i += 1;
                        let val = match args.get(i) {
                            Some(v) => v,
                            None => {
                                eprintln!("[hyperii skill install] Missing value after --target");
                                process::exit(2);
                            }
                        };
                        match SkillTarget::parse(val) {
                            Ok(t) => target = t,
                            Err(err) => {
                                eprintln!("[hyperii skill install] {err}");
                                process::exit(2);
                            }
                        }
                    }
                    "--dir" => {
                        i += 1;
                        let val = match args.get(i) {
                            Some(v) => v,
                            None => {
                                eprintln!("[hyperii skill install] Missing value after --dir");
                                process::exit(2);
                            }
                        };
                        dir = PathBuf::from(val);
                    }
                    "--global" => is_global = true,
                    "--dry-run" => dry_run = true,
                    "--force" => force = true,
                    "-h" | "--help" => {
                        print_skill_help();
                        return;
                    }
                    other => {
                        eprintln!("[hyperii skill install] Unknown argument '{other}'");
                        process::exit(2);
                    }
                }
                i += 1;
            }

            if is_global {
                match resolve_home_dir() {
                    Ok(h) => dir = h,
                    Err(e) => {
                        eprintln!("[hyperii skill install] {e}");
                        process::exit(1);
                    }
                }
            }

            match install_skill_with_scope(&dir, target, dry_run, force, is_global) {
                Ok(files) => {
                    let mode = if dry_run { "DRY-RUN" } else { "INSTALLED" };
                    println!(
                        "[hyperii skill] {mode} (target={}, scope={}, v{}, {} files in {}):",
                        target.as_str(),
                        if is_global { "global" } else { "project" },
                        SKILL_VERSION,
                        files.len(),
                        dir.display()
                    );
                    for f in files {
                        println!("  - {f}");
                    }
                }
                Err(err) => {
                    eprintln!("[hyperii skill install] Error: {err}");
                    process::exit(1);
                }
            }
        }
        other => {
            eprintln!("[hyperii skill] Unknown subcommand '{other}'. Run `hyperii skill --help`.");
            process::exit(2);
        }
    }
}
