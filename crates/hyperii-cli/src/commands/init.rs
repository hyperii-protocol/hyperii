//! Universal Opt-In Project Scaffolder (`hyperii init`).
//!
//! Embeds all 15 heavily-commented starter template files at compile time via
//! `include_str!` so `hyperii init` works 100% offline with zero runtime path lookups.

use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

pub const HYPERII_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplatePreset {
    WebApp,
    ApiService,
    ToolCli,
    AiAgent,
}

impl TemplatePreset {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "web-app" => Ok(Self::WebApp),
            "api-service" => Ok(Self::ApiService),
            "tool-cli" => Ok(Self::ToolCli),
            "ai-agent" => Ok(Self::AiAgent),
            other => Err(format!(
                "Invalid preset '{other}'. Supported presets: web-app, api-service, tool-cli, ai-agent."
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::WebApp => "web-app",
            Self::ApiService => "api-service",
            Self::ToolCli => "tool-cli",
            Self::AiAgent => "ai-agent",
        }
    }

    pub fn includes_backend(self) -> bool {
        matches!(self, Self::WebApp | Self::ApiService | Self::AiAgent)
    }

    pub fn includes_client(self) -> bool {
        matches!(self, Self::WebApp | Self::ToolCli | Self::AiAgent)
    }

    pub fn includes_web_shell(self) -> bool {
        matches!(self, Self::WebApp)
    }
}

#[derive(Debug, Clone)]
pub struct InitOptions {
    pub target_dir: PathBuf,
    pub project_name: String,
    pub preset: TemplatePreset,
    pub dry_run: bool,
    pub force: bool,
}

#[derive(Debug, Clone)]
pub struct ScaffoldReport {
    pub target_dir: PathBuf,
    pub project_name: String,
    pub preset: TemplatePreset,
    pub dry_run: bool,
    pub files: Vec<String>,
}

struct TemplateEntry {
    output_rel_path: &'static str,
    content: &'static str,
    scope: TemplateScope,
}

#[derive(Clone, Copy)]
enum TemplateScope {
    Common,
    Backend,
    Client,
    WebShellOnly,
}

const UNIVERSAL_TEMPLATES: &[TemplateEntry] = &[
    TemplateEntry {
        output_rel_path: "TEMPLATE_NOTICE.md",
        content: include_str!("../../templates/universal/TEMPLATE_NOTICE.md.tmpl"),
        scope: TemplateScope::Common,
    },
    TemplateEntry {
        output_rel_path: "hyperii.template.json",
        content: include_str!("../../templates/universal/hyperii.template.json.tmpl"),
        scope: TemplateScope::Common,
    },
    TemplateEntry {
        output_rel_path: "AGENTS.md",
        content: include_str!("../../templates/universal/AGENTS.md.tmpl"),
        scope: TemplateScope::Common,
    },
    TemplateEntry {
        output_rel_path: "README.md",
        content: include_str!("../../templates/universal/README.md.tmpl"),
        scope: TemplateScope::Common,
    },
    TemplateEntry {
        output_rel_path: ".env.example",
        content: include_str!("../../templates/universal/env.example.tmpl"),
        scope: TemplateScope::Common,
    },
    TemplateEntry {
        output_rel_path: ".gitignore",
        content: include_str!("../../templates/universal/gitignore.tmpl"),
        scope: TemplateScope::Common,
    },
    TemplateEntry {
        output_rel_path: "contracts/app.hcs",
        content: include_str!("../../templates/universal/contracts/app.hcs.tmpl"),
        scope: TemplateScope::Common,
    },
    TemplateEntry {
        output_rel_path: "backend/Cargo.toml",
        content: include_str!("../../templates/universal/backend/Cargo.toml.tmpl"),
        scope: TemplateScope::Backend,
    },
    TemplateEntry {
        output_rel_path: "backend/src/main.rs",
        content: include_str!("../../templates/universal/backend/src/main.rs.tmpl"),
        scope: TemplateScope::Backend,
    },
    TemplateEntry {
        output_rel_path: "backend/src/handlers.rs",
        content: include_str!("../../templates/universal/backend/src/handlers.rs.tmpl"),
        scope: TemplateScope::Backend,
    },
    TemplateEntry {
        output_rel_path: "client/package.json",
        content: include_str!("../../templates/universal/client/package.json.tmpl"),
        scope: TemplateScope::Client,
    },
    TemplateEntry {
        output_rel_path: "client/tsconfig.json",
        content: include_str!("../../templates/universal/client/tsconfig.json.tmpl"),
        scope: TemplateScope::Client,
    },
    TemplateEntry {
        output_rel_path: "client/src/transport/hyperiiAdapter.ts",
        content: include_str!(
            "../../templates/universal/client/src/transport/hyperiiAdapter.ts.tmpl"
        ),
        scope: TemplateScope::Client,
    },
    TemplateEntry {
        output_rel_path: "client/src/app/index.ts",
        content: include_str!("../../templates/universal/client/src/app/index.ts.tmpl"),
        scope: TemplateScope::Client,
    },
    TemplateEntry {
        output_rel_path: "client/index.html",
        content: include_str!("../../templates/universal/client/index.html.tmpl"),
        scope: TemplateScope::WebShellOnly,
    },
];

fn should_include(scope: TemplateScope, preset: TemplatePreset) -> bool {
    match scope {
        TemplateScope::Common => true,
        TemplateScope::Backend => preset.includes_backend(),
        TemplateScope::Client => preset.includes_client(),
        TemplateScope::WebShellOnly => preset.includes_web_shell(),
    }
}

/// Convert any project display name into a valid Cargo/npm slug (`[a-z0-9-]`).
pub fn slugify_project_name(name: &str) -> String {
    let mut slug = String::with_capacity(name.len());
    let mut last_dash = false;
    for ch in name.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            slug.push(lower);
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
    }
    let trimmed = slug.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "hyperii-app".to_string()
    } else if trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("app-{trimmed}")
    } else {
        trimmed
    }
}

/// Compute UTC `YYYY-MM-DD` without pulling external date/time crates.
pub fn current_utc_date() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    // Civil date from Unix day count (Howard Hinnant algorithm)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

fn interpolate(template: &str, opts: &InitOptions, created_date: &str) -> String {
    let slug = slugify_project_name(&opts.project_name);
    template
        .replace("{{PROJECT_NAME}}", &opts.project_name)
        .replace("{{PROJECT_SLUG}}", &slug)
        .replace("{{PRESET}}", opts.preset.as_str())
        .replace("{{HYPERII_VERSION}}", HYPERII_VERSION)
        .replace("{{CREATED_DATE}}", created_date)
}

pub fn scaffold_project(opts: &InitOptions) -> Result<ScaffoldReport, String> {
    let created_date = current_utc_date();
    let selected: Vec<&TemplateEntry> = UNIVERSAL_TEMPLATES
        .iter()
        .filter(|e| should_include(e.scope, opts.preset))
        .collect();

    // Atomic overwrite preflight check before writing a single byte
    if !opts.force {
        let mut conflicts = Vec::new();
        for entry in &selected {
            let dest = opts.target_dir.join(entry.output_rel_path);
            if dest.exists() {
                conflicts.push(entry.output_rel_path.to_string());
            }
        }
        if !conflicts.is_empty() {
            return Err(format!(
                "Refusing to overwrite {} existing file(s) in '{}' without --force:\n  - {}\nRe-run with --force to overwrite or choose an empty target directory.",
                conflicts.len(),
                opts.target_dir.display(),
                conflicts.join("\n  - ")
            ));
        }
    }

    let mut written = Vec::with_capacity(selected.len());
    for entry in &selected {
        let dest = opts.target_dir.join(entry.output_rel_path);
        if !opts.dry_run {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!("Failed to create directory '{}': {e}", parent.display())
                })?;
            }
            let rendered = interpolate(entry.content, opts, &created_date);
            fs::write(&dest, rendered)
                .map_err(|e| format!("Failed to write '{}': {e}", dest.display()))?;
        }
        written.push(entry.output_rel_path.to_string());
    }

    Ok(ScaffoldReport {
        target_dir: opts.target_dir.clone(),
        project_name: opts.project_name.clone(),
        preset: opts.preset,
        dry_run: opts.dry_run,
        files: written,
    })
}

pub fn print_init_help() {
    println!("Usage: hyperii init [TARGET_DIR] [options]\n");
    println!("Scaffold a heavily-commented, customizable HyperII v3.0 starter project.\n");
    println!("Options:");
    println!("  --name <app-name>        Project display name (defaults to target folder name)");
    println!("  --preset <preset>        Starter preset (default: web-app)");
    println!("                             web-app     : Rust backend + WASM/TS adapter + HTML shell + .hcs");
    println!("                             api-service : Headless Rust backend + .hcs contract");
    println!("                             tool-cli    : Client-side TS/WASM tool + .hcs contract");
    println!(
        "                             ai-agent    : Rust + TS/WASM with Layer 5 0x05/0x04 hooks"
    );
    println!("  --dry-run                Preview files to be created without modifying disk");
    println!("  --force                  Allow overwriting existing files in TARGET_DIR");
    println!("  -h, --help               Show this help message");
}

fn infer_project_name(target_dir: &Path) -> String {
    target_dir
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .map(|s| s.to_string())
        .unwrap_or_else(|| "hyperii-starter".to_string())
}

pub fn parse_init_args(args: &[String]) -> Result<Option<InitOptions>, String> {
    let mut target_dir: Option<PathBuf> = None;
    let mut project_name: Option<String> = None;
    let mut preset = TemplatePreset::WebApp;
    let mut dry_run = false;
    let mut force = false;

    let mut i = 2; // skip binary name and "init"
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => return Ok(None),
            "--dry-run" => dry_run = true,
            "--force" => force = true,
            "--name" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "Missing value after --name".to_string())?;
                if val.trim().is_empty() {
                    return Err("--name cannot be empty".to_string());
                }
                project_name = Some(val.trim().to_string());
            }
            "--preset" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "Missing value after --preset".to_string())?;
                preset = TemplatePreset::parse(val)?;
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "Unknown flag '{other}'. Run `hyperii init --help`."
                ));
            }
            positional => {
                if target_dir.is_some() {
                    return Err(format!(
                        "Unexpected extra positional argument '{positional}'."
                    ));
                }
                target_dir = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let resolved_dir = target_dir.unwrap_or_else(|| PathBuf::from("hyperii-app"));
    let resolved_name = project_name.unwrap_or_else(|| infer_project_name(&resolved_dir));

    Ok(Some(InitOptions {
        target_dir: resolved_dir,
        project_name: resolved_name,
        preset,
        dry_run,
        force,
    }))
}

fn print_notice_box(report: &ScaffoldReport) {
    let mode_tag = if report.dry_run {
        "DRY-RUN PREVIEW (no files written)"
    } else {
        "SCAFFOLD COMPLETE"
    };
    println!("================================================================================");
    println!("  HYPERII UNIVERSAL STARTER TEMPLATE — {mode_tag}");
    println!("================================================================================");
    println!("  NOTICE: These files are a CUSTOMIZABLE STARTER TEMPLATE ONLY — not a rigid");
    println!("          framework. Keep [HYPERII-CORE] wire-safety blocks intact, customize");
    println!("          [CUSTOMIZE HERE] handlers/contracts, and replace [REPLACE FREELY]");
    println!("          demo shells with React, Next.js, Vue, Tauri, or any stack you prefer.");
    println!("--------------------------------------------------------------------------------");
    println!("  Project : {}", report.project_name);
    println!("  Preset  : {}", report.preset.as_str());
    println!("  Target  : {}", report.target_dir.display());
    println!("  Version : HyperII {}", HYPERII_VERSION);
    println!("--------------------------------------------------------------------------------");
    println!("  Generated File Tree ({} files):", report.files.len());
    for rel in &report.files {
        println!("    - {rel}");
    }
    println!("--------------------------------------------------------------------------------");
    println!("  Next Steps:");
    println!("    1. cd {}", report.target_dir.display());
    println!("    2. Read TEMPLATE_NOTICE.md & AGENTS.md for boundaries and safe upgrades.");
    if report.preset.includes_backend() {
        println!("    3. Run backend: cd backend && cargo run");
    } else {
        println!("    3. Run client : cd client && npm install && npm run build && npm start");
    }
    println!("================================================================================");
}

pub fn cmd_init(args: &[String]) {
    match parse_init_args(args) {
        Ok(None) => print_init_help(),
        Ok(Some(opts)) => match scaffold_project(&opts) {
            Ok(report) => print_notice_box(&report),
            Err(err) => {
                eprintln!("[hyperii init] Error: {err}");
                process::exit(1);
            }
        },
        Err(err) => {
            eprintln!("[hyperii init] Error: {err}");
            process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::from_secs(0))
            .as_nanos();
        std::env::temp_dir().join(format!(
            "hyperii_cli_init_test_{tag}_{}_{}",
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn scaffolds_all_four_presets_with_zero_unreplaced_placeholders() {
        for preset in [
            TemplatePreset::WebApp,
            TemplatePreset::ApiService,
            TemplatePreset::ToolCli,
            TemplatePreset::AiAgent,
        ] {
            let dir = unique_temp_dir(preset.as_str());
            let opts = InitOptions {
                target_dir: dir.clone(),
                project_name: format!("Demo {}", preset.as_str()),
                preset,
                dry_run: false,
                force: false,
            };

            let report = scaffold_project(&opts).expect("preset scaffold should succeed");
            assert!(dir.join("TEMPLATE_NOTICE.md").exists());
            assert!(dir.join("AGENTS.md").exists());
            assert!(dir.join("hyperii.template.json").exists());
            assert!(dir.join("contracts/app.hcs").exists());

            assert_eq!(
                dir.join("backend/Cargo.toml").exists(),
                preset.includes_backend()
            );
            assert_eq!(
                dir.join("client/package.json").exists(),
                preset.includes_client()
            );
            assert_eq!(
                dir.join("client/index.html").exists(),
                preset.includes_web_shell()
            );

            for rel in &report.files {
                let text = fs::read_to_string(dir.join(rel)).expect("read generated file");
                assert!(
                    !text.contains("{{"),
                    "Unreplaced placeholder found in {rel} for preset {}",
                    preset.as_str()
                );
            }

            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn dry_run_creates_zero_files_on_disk() {
        let dir = unique_temp_dir("dry_run");
        let opts = InitOptions {
            target_dir: dir.clone(),
            project_name: "DryRunApp".to_string(),
            preset: TemplatePreset::WebApp,
            dry_run: true,
            force: false,
        };
        let report = scaffold_project(&opts).expect("dry-run should succeed");
        assert_eq!(report.files.len(), 15);
        assert!(!dir.exists(), "dry-run must not create target directory");
    }

    #[test]
    fn protects_existing_files_unless_force_is_set() {
        let dir = unique_temp_dir("overwrite_guard");
        let opts = InitOptions {
            target_dir: dir.clone(),
            project_name: "GuardApp".to_string(),
            preset: TemplatePreset::ApiService,
            dry_run: false,
            force: false,
        };
        scaffold_project(&opts).expect("first scaffold succeeds");

        // Second run without --force MUST fail
        let err = scaffold_project(&opts).expect_err("second run without --force must fail");
        assert!(err.contains("Refusing to overwrite"));

        // With --force it succeeds cleanly
        let force_opts = InitOptions {
            force: true,
            ..opts
        };
        scaffold_project(&force_opts).expect("--force run succeeds");
        let _ = fs::remove_dir_all(&dir);
    }
}
