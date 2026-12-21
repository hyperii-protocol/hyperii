//! Universal Opt-In Project Scaffolder & Interactive Wizard (`hyperii init`).
//!
//! Achieves 100% configuration parity with the C# Smart Windows Installer across:
//! - Presets (`web-app`, `api-service`, `tool-cli`, `ai-agent`) & Security Profiles (`standard`, `security-demo`)
//! - Component toggles (`--components`, `--no-backend`, `--no-client`, `--demo-meta`)
//! - Optional Database/Storage config stubs (`--db` / `--storage`)
//! - Optional `frontend/` scaffolding across all 6 stacks + styling + TS/JS + Dynamic HyperII Dashboard
//! - Offline HyperII AI Agent Skill installation (`--with-agent-skill`)
//! - Shared `hyperii.install.manifest.json` schema + TTY-only interactive survey mode (`--yes` / CI safe)

use std::env;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::commands::frontend::{
    provision_frontend, FrontendConfig, FrontendLang, FrontendStack, FrontendStyle,
};
use crate::commands::skill::{install_skill, planned_skill_entries, SkillTarget};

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
        match raw.trim().to_ascii_lowercase().as_str() {
            "web-app" => Ok(Self::WebApp),
            "api-service" => Ok(Self::ApiService),
            "tool-cli" => Ok(Self::ToolCli),
            "ai-agent" => Ok(Self::AiAgent),
            other => Err(format!(
                "Invalid --preset '{other}'. Supported presets: web-app, api-service, tool-cli, ai-agent."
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityProfile {
    Standard,
    SecurityDemo,
}

impl SecurityProfile {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "standard" => Ok(Self::Standard),
            "security-demo" | "full-demo" => Ok(Self::SecurityDemo),
            other => Err(format!(
                "Invalid --profile '{other}'. Supported: standard, security-demo."
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::SecurityDemo => "security-demo",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseOption {
    None,
    Sqlite,
    Postgres,
    Mysql,
    Mongodb,
    Redis,
}

impl DatabaseOption {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "sqlite" => Ok(Self::Sqlite),
            "postgres" | "postgresql" => Ok(Self::Postgres),
            "mysql" | "mariadb" => Ok(Self::Mysql),
            "mongodb" | "mongo" => Ok(Self::Mongodb),
            "redis" => Ok(Self::Redis),
            other => Err(format!(
                "Invalid --db/--storage '{other}'. Supported: none, sqlite, postgres, mysql, mongodb, redis."
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Sqlite => "sqlite",
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::Mongodb => "mongodb",
            Self::Redis => "redis",
        }
    }

    pub fn env_block(self, slug: &str) -> Option<String> {
        match self {
            Self::None => None,
            Self::Sqlite => Some(format!(
                "\n# Database configuration (--db sqlite)\nHYPERII_DATABASE=sqlite\nDATABASE_URL=sqlite://./data/{slug}.db\n"
            )),
            Self::Postgres => Some(format!(
                "\n# Database configuration (--db postgres)\nHYPERII_DATABASE=postgres\nDATABASE_URL=postgres://hyperii:change_me_locally@127.0.0.1:5432/{slug}\n"
            )),
            Self::Mysql => Some(format!(
                "\n# Database configuration (--db mysql)\nHYPERII_DATABASE=mysql\nDATABASE_URL=mysql://hyperii:change_me_locally@127.0.0.1:3306/{slug}\n"
            )),
            Self::Mongodb => Some(format!(
                "\n# Database configuration (--db mongodb)\nHYPERII_DATABASE=mongodb\nDATABASE_URL=mongodb://127.0.0.1:27017/{slug}\n"
            )),
            Self::Redis => Some(
                "\n# Storage / cache configuration (--storage redis)\nHYPERII_DATABASE=redis\nREDIS_URL=redis://127.0.0.1:6379/0\n"
                    .to_string(),
            ),
        }
    }
}

#[derive(Debug, Clone)]
pub struct InitOptions {
    pub target_dir: PathBuf,
    pub project_name: String,
    pub preset: TemplatePreset,
    pub profile: SecurityProfile,
    pub include_backend: bool,
    pub include_client: bool,
    pub include_demo_meta: bool,
    pub database: DatabaseOption,
    pub frontend: FrontendStack,
    pub style: FrontendStyle,
    pub lang: FrontendLang,
    pub dashboard: bool,
    pub agent_skill: SkillTarget,
    pub yes: bool,
    pub dry_run: bool,
    pub force: bool,
}

impl InitOptions {
    pub fn default_for(target_dir: PathBuf, project_name: String, preset: TemplatePreset) -> Self {
        Self {
            target_dir,
            project_name,
            preset,
            profile: SecurityProfile::Standard,
            include_backend: preset.includes_backend(),
            include_client: preset.includes_client(),
            include_demo_meta: false,
            database: DatabaseOption::None,
            frontend: FrontendStack::None,
            style: FrontendStyle::Tailwind,
            lang: FrontendLang::TypeScript,
            dashboard: true,
            agent_skill: SkillTarget::Auto,
            yes: false,
            dry_run: false,
            force: false,
        }
    }

    pub fn effective_lang(&self) -> FrontendLang {
        if self.frontend == FrontendStack::Angular {
            FrontendLang::TypeScript
        } else {
            self.lang
        }
    }

    pub fn emits_defense_profile(&self) -> bool {
        self.profile == SecurityProfile::SecurityDemo || self.include_demo_meta
    }
}

#[derive(Debug, Clone)]
pub struct ScaffoldReport {
    pub target_dir: PathBuf,
    pub project_name: String,
    pub preset: TemplatePreset,
    pub profile: SecurityProfile,
    pub database: DatabaseOption,
    pub frontend: FrontendStack,
    pub style: FrontendStyle,
    pub lang: FrontendLang,
    pub dashboard_injected: bool,
    pub agent_skill: SkillTarget,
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

fn should_include(scope: TemplateScope, opts: &InitOptions) -> bool {
    match scope {
        TemplateScope::Common => true,
        TemplateScope::Backend => opts.include_backend,
        TemplateScope::Client => opts.include_client,
        TemplateScope::WebShellOnly => opts.include_client && opts.preset.includes_web_shell(),
    }
}

/// Validate that a project name is safe (no path traversal or invalid special characters).
pub fn validate_project_name(name: &str) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(
            "Invalid --name: project name cannot be empty. Example: --name my-hyperii-app"
                .to_string(),
        );
    }
    if trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(format!(
            "Invalid --name '{trimmed}': path separators ('/', '\\') and '..' are not allowed. Example: --name my-hyperii-app"
        ));
    }
    let valid_chars = trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'));
    let has_alnum = trimmed.chars().any(|c| c.is_ascii_alphanumeric());
    if !valid_chars || !has_alnum {
        return Err(format!(
            "Invalid --name '{trimmed}': use only letters, digits, spaces, '-', '_', or '.'. Example: --name my-hyperii-app"
        ));
    }
    Ok(())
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

fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn build_database_config_toml(opts: &InitOptions, slug: &str) -> String {
    let engine = opts.database.as_str();
    let url_hint = match opts.database {
        DatabaseOption::Sqlite => format!("sqlite://./data/{slug}.db"),
        DatabaseOption::Postgres => {
            format!("postgres://hyperii:change_me_locally@127.0.0.1:5432/{slug}")
        }
        DatabaseOption::Mysql => format!("mysql://hyperii:change_me_locally@127.0.0.1:3306/{slug}"),
        DatabaseOption::Mongodb => format!("mongodb://127.0.0.1:27017/{slug}"),
        DatabaseOption::Redis => "redis://127.0.0.1:6379/0".to_string(),
        DatabaseOption::None => String::new(),
    };
    format!(
        r#"# HyperII v{HYPERII_VERSION} Optional Persistence Configuration Stub
# Copy connection credentials into `.env` locally (never commit real secrets).

[database]
engine = "{engine}"
project = "{slug}"
url_env = "{env_key}"
example_url = "{url_hint}"
pool_max_connections = 16
flip_idempotency_enforced = true
"#,
        env_key = if opts.database == DatabaseOption::Redis {
            "REDIS_URL"
        } else {
            "DATABASE_URL"
        }
    )
}

fn build_defense_profile_json(opts: &InitOptions) -> String {
    format!(
        r#"{{
  "schema": "hyperii.defense-profile/v3",
  "version": "{HYPERII_VERSION}",
  "project": {project},
  "preset": "{preset}",
  "profile": "{profile}",
  "layers": [
    {{ "id": "L1", "name": "Post-Quantum Wire Security", "primitives": "X-Wing (ML-KEM-768 + X25519) + ChaCha20-Poly1305 AEAD", "overheadBytes": 32, "errorCode": "AEAD_TAG_FAIL" }},
    {{ "id": "L2", "name": "Replay & Idempotency Guard", "primitives": "64-packet anti-replay window + BLAKE3 FLIP fenced lease", "errorCode": "REPLAY_DROPPED / FLIP_DEDUPLICATED" }},
    {{ "id": "L3", "name": "Zero-Copy Binary Framing", "primitives": "HES-Aligned v3 + 4-Tier CPCP (P0..P3)", "errorCode": "HES_ALIGN_ERR" }},
    {{ "id": "L4", "name": "Capability Authorization", "primitives": "HgeiV3 holder-of-key HCapTokenV3 + offline WASM attenuation + 512 B CCBF", "errorCode": "HCAP_HOLDER_MISMATCH / HCAP_REVOKED_CCBF" }},
    {{ "id": "L5", "name": "AI Provenance & Human Enclave", "primitives": "Wire Tainted<T> provenance barrier (0x05) + Ed25519 Human Enclave (0x04)", "errorCode": "0x05 / 0x04" }}
  ]
}}
"#,
        project = json_quote(&opts.project_name),
        preset = opts.preset.as_str(),
        profile = opts.profile.as_str(),
    )
}

fn build_install_manifest_json(opts: &InitOptions, created_date: &str) -> String {
    let has_frontend = opts.frontend != FrontendStack::None;
    let effective_lang = opts.effective_lang();
    let frontend_fw = if has_frontend {
        json_quote(opts.frontend.display_name())
    } else {
        "null".to_string()
    };
    let frontend_style = if has_frontend {
        json_quote(opts.style.display_name())
    } else {
        "null".to_string()
    };
    let frontend_lang = if has_frontend {
        json_quote(effective_lang.display_name())
    } else {
        "null".to_string()
    };
    let dashboard_injected = has_frontend && opts.dashboard;
    let skill_installed = opts.agent_skill != SkillTarget::None;

    let target_display = opts.target_dir.to_string_lossy().to_string();

    format!(
        r#"{{
  "installer": "hyperii-cli",
  "protocolVersion": "{HYPERII_VERSION}",
  "hyperIIVersion": "{HYPERII_VERSION}",
  "projectName": {project},
  "projectSlug": {slug},
  "preset": "{preset}",
  "profile": "{profile}",
  "securityProfile": "{profile}",
  "database": "{db}",
  "frontend": "{frontend_slug}",
  "hasRustBackend": {backend},
  "hasClientSdk": {client},
  "hasSecurityDemoProfile": {demo_meta},
  "hasFrontend": {has_frontend},
  "frontendFramework": {frontend_fw},
  "frontendStyling": {frontend_style},
  "frontendLanguage": {frontend_lang},
  "dashboardInjected": {dashboard_injected},
  "customDashboardInjected": {dashboard_injected},
  "agentSkillInstalled": {skill_installed},
  "agentSkillTarget": "{skill_target}",
  "targetDirectory": {target_dir},
  "createdAt": "{created_date}T00:00:00Z",
  "installedAtUtc": "{created_date}T00:00:00Z"
}}
"#,
        project = json_quote(&opts.project_name),
        slug = json_quote(&slugify_project_name(&opts.project_name)),
        preset = opts.preset.as_str(),
        profile = opts.profile.as_str(),
        db = opts.database.as_str(),
        frontend_slug = opts.frontend.as_str(),
        backend = opts.include_backend,
        client = opts.include_client,
        demo_meta = opts.emits_defense_profile(),
        skill_target = opts.agent_skill.as_str(),
        target_dir = json_quote(&target_display),
    )
}

fn target_dir_is_non_empty(dir: &Path) -> bool {
    dir.exists()
        && fs::read_dir(dir)
            .ok()
            .and_then(|mut it| it.next())
            .is_some()
}

pub fn scaffold_project(opts: &InitOptions) -> Result<ScaffoldReport, String> {
    validate_project_name(&opts.project_name)?;
    let created_date = current_utc_date();
    let slug = slugify_project_name(&opts.project_name);
    let effective_lang = opts.effective_lang();

    if opts.frontend == FrontendStack::Angular && opts.lang == FrontendLang::JavaScript {
        println!("  [notice] Angular requires TypeScript; automatically enforcing --lang ts.");
    }

    let selected: Vec<&TemplateEntry> = UNIVERSAL_TEMPLATES
        .iter()
        .filter(|e| should_include(e.scope, opts))
        .collect();

    // Atomic non-empty directory & overwrite preflight check before writing a single byte
    if !opts.force {
        if target_dir_is_non_empty(&opts.target_dir) {
            return Err(format!(
                "Refusing to overwrite existing non-empty directory '{}' without --force. Choose an empty target directory or pass --force.",
                opts.target_dir.display()
            ));
        }

        let mut conflicts = Vec::new();
        for entry in &selected {
            if opts.target_dir.join(entry.output_rel_path).exists() {
                conflicts.push(entry.output_rel_path.to_string());
            }
        }
        if opts
            .target_dir
            .join("hyperii.install.manifest.json")
            .exists()
        {
            conflicts.push("hyperii.install.manifest.json".to_string());
        }
        if !conflicts.is_empty() {
            return Err(format!(
                "Refusing to overwrite {} existing file(s) in '{}' without --force:\n  - {}",
                conflicts.len(),
                opts.target_dir.display(),
                conflicts.join("\n  - ")
            ));
        }
    }

    let mut files = Vec::with_capacity(selected.len() + 12);

    // 1. Write universal starter template files
    for entry in &selected {
        let dest = opts.target_dir.join(entry.output_rel_path);
        if !opts.dry_run {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!("Failed to create directory '{}': {e}", parent.display())
                })?;
            }
            let mut rendered =
                interpolate(entry.content, opts, &created_date).replace("\r\n", "\n");
            if entry.output_rel_path == ".env.example" {
                if let Some(db_block) = opts.database.env_block(&slug) {
                    rendered.push_str(&db_block);
                }
                fs::write(&dest, &rendered)
                    .map_err(|e| format!("Failed to write '{}': {e}", dest.display()))?;
                // Also materialize local starter `.env` (gitignored) with matching DB config.
                fs::write(opts.target_dir.join(".env"), &rendered)
                    .map_err(|e| format!("Failed to write '.env': {e}"))?;
            } else {
                fs::write(&dest, rendered)
                    .map_err(|e| format!("Failed to write '{}': {e}", dest.display()))?;
            }
        }
        files.push(entry.output_rel_path.to_string());
        if entry.output_rel_path == ".env.example" {
            files.push(".env".to_string());
        }
    }

    // 2. Optional database stub
    if opts.database != DatabaseOption::None {
        let rel = "config/database.example.toml";
        if !opts.dry_run {
            let dest = opts.target_dir.join(rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(&dest, build_database_config_toml(opts, &slug))
                .map_err(|e| format!("Failed to write '{rel}': {e}"))?;
        }
        files.push(rel.to_string());
    }

    // 3. Optional 5-layer defense metadata profile
    if opts.emits_defense_profile() {
        let rel = "hyperii.defense.profile.json";
        if !opts.dry_run {
            fs::write(opts.target_dir.join(rel), build_defense_profile_json(opts))
                .map_err(|e| format!("Failed to write '{rel}': {e}"))?;
        }
        files.push(rel.to_string());
    }

    // 4. Shared GUI/CLI install manifest
    let manifest_rel = "hyperii.install.manifest.json";
    if !opts.dry_run {
        fs::create_dir_all(&opts.target_dir).map_err(|e| e.to_string())?;
        fs::write(
            opts.target_dir.join(manifest_rel),
            build_install_manifest_json(opts, &created_date),
        )
        .map_err(|e| format!("Failed to write '{manifest_rel}': {e}"))?;
    }
    files.push(manifest_rel.to_string());

    // 5. Optional AI Agent Skill installation
    if opts.agent_skill != SkillTarget::None {
        if opts.dry_run {
            for (rel, _) in planned_skill_entries(opts.agent_skill) {
                files.push(rel);
            }
        } else {
            let skill_files = install_skill(&opts.target_dir, opts.agent_skill, false, opts.force)?;
            files.extend(skill_files);
        }
    }

    // 6. Optional frontend/ provisioning + @hyperii/client + Dynamic HyperII Dashboard
    if opts.frontend != FrontendStack::None {
        if opts.dry_run {
            files.push(format!(
                "frontend/ ({}, {}, {}{})",
                opts.frontend.display_name(),
                opts.style.display_name(),
                effective_lang.display_name(),
                if opts.dashboard {
                    ", Dynamic HyperII Dashboard"
                } else {
                    ""
                }
            ));
        } else {
            let fe_cfg = FrontendConfig {
                project_name: &opts.project_name,
                preset_slug: opts.preset.as_str(),
                stack: opts.frontend,
                style: opts.style,
                lang: effective_lang,
                inject_dashboard: opts.dashboard,
                created_date: &created_date,
            };
            provision_frontend(&opts.target_dir, &fe_cfg)?;
            files.push(format!(
                "frontend/ ({}, {}, {})",
                opts.frontend.display_name(),
                opts.style.display_name(),
                effective_lang.display_name()
            ));
        }
    }

    Ok(ScaffoldReport {
        target_dir: opts.target_dir.clone(),
        project_name: opts.project_name.clone(),
        preset: opts.preset,
        profile: opts.profile,
        database: opts.database,
        frontend: opts.frontend,
        style: opts.style,
        lang: effective_lang,
        dashboard_injected: opts.frontend != FrontendStack::None && opts.dashboard,
        agent_skill: opts.agent_skill,
        dry_run: opts.dry_run,
        files,
    })
}

pub fn print_init_help() {
    println!("Usage: hyperii init [TARGET_DIR] [options]\n");
    println!(
        "Scaffold a HyperII v3.0 project with full parity to the Windows GUI Smart Installer.\n"
    );
    println!("Options:");
    println!(
        "  --name <slug>              Project display/slug name (defaults to target folder name)"
    );
    println!("  --preset <preset>          Starter preset: web-app (default) | api-service | tool-cli | ai-agent");
    println!("  --profile <profile>        Security profile: standard (default) | security-demo");
    println!("  --components <csv>         Toggle components: backend,client,demo-meta,frontend");
    println!("  --no-backend               Omit backend/ Rust workspace");
    println!("  --no-client                Omit standalone client/ TS adapter");
    println!("  --demo-meta                Emit hyperii.defense.profile.json metadata");
    println!("  --db, --storage <engine>   Optional DB config: none (default) | sqlite | postgres | mysql | mongodb | redis");
    println!("  --frontend <stack>         Scaffold frontend/: none (default) | react-vite | nextjs | vue-vite | nuxt3 | angular | svelte-vite");
    println!(
        "  --style <style>            Frontend styling: tailwind (default) | css | css-modules"
    );
    println!(
        "  --lang <ts|js>             Frontend language: ts (default) | js (angular enforces ts)"
    );
    println!("  --dashboard                Inject Dynamic HyperII Dashboard (default when --frontend is set)");
    println!("  --no-dashboard             Keep framework default landing page");
    println!("  --with-agent-skill <tgt>   Install AI Agent Skill: auto (default) | agents | claude | cursor | codex | agy | gemini | windsurf | copilot | openclaw | all | none");
    println!(
        "  -y, --yes                  Non-interactive mode (accept defaults, zero TTY prompts)"
    );
    println!(
        "  --dry-run                  Preview resolved plan & file list without modifying disk"
    );
    println!("  --force                    Allow overwriting existing files in TARGET_DIR");
    println!("  -h, --help                 Show this help message\n");
    println!("Examples:");
    println!("  # 1. Interactive setup wizard (TTY terminals)");
    println!("  hyperii init my-app\n");
    println!("  # 2. Full-stack non-interactive scaffold (CI / AI agents)");
    println!("  hyperii init my-app --name my-app --preset web-app --profile security-demo \\");
    println!("    --db sqlite --frontend react-vite --style tailwind --lang ts --dashboard --with-agent-skill all --yes\n");
    println!("  # 3. Install or verify the official HyperII AI Agent Skill offline");
    println!("  hyperii skill install --target auto --dir . && hyperii skill check --dir .");
}

fn infer_project_name(target_dir: &Path) -> String {
    target_dir
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .map(|s| s.to_string())
        .unwrap_or_else(|| "hyperii-starter".to_string())
}

pub fn parse_init_args(args: &[String]) -> Result<Option<(InitOptions, bool)>, String> {
    let mut target_dir: Option<PathBuf> = None;
    let mut project_name: Option<String> = None;
    let mut preset = TemplatePreset::WebApp;
    let mut profile = SecurityProfile::Standard;
    let mut override_backend: Option<bool> = None;
    let mut override_client: Option<bool> = None;
    let mut include_demo_meta = false;
    let mut database = DatabaseOption::None;
    let mut frontend = FrontendStack::None;
    let mut style = FrontendStyle::Tailwind;
    let mut lang = FrontendLang::TypeScript;
    let mut dashboard = true;
    let mut agent_skill = SkillTarget::Auto;
    let mut yes = false;
    let mut dry_run = false;
    let mut force = false;
    let mut has_explicit_config = false;

    let mut i = 2;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => return Ok(None),
            "-y" | "--yes" => yes = true,
            "--dry-run" => {
                dry_run = true;
                has_explicit_config = true;
            }
            "--force" => force = true,
            "--no-backend" => {
                override_backend = Some(false);
                has_explicit_config = true;
            }
            "--no-client" => {
                override_client = Some(false);
                has_explicit_config = true;
            }
            "--demo-meta" => {
                include_demo_meta = true;
                has_explicit_config = true;
            }
            "--dashboard" => {
                dashboard = true;
                has_explicit_config = true;
            }
            "--no-dashboard" => {
                dashboard = false;
                has_explicit_config = true;
            }
            "--name" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "Missing value after --name".to_string())?;
                validate_project_name(val)?;
                project_name = Some(val.trim().to_string());
                has_explicit_config = true;
            }
            "--preset" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "Missing value after --preset".to_string())?;
                preset = TemplatePreset::parse(val)?;
                has_explicit_config = true;
            }
            "--profile" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "Missing value after --profile".to_string())?;
                profile = SecurityProfile::parse(val)?;
                has_explicit_config = true;
            }
            "--components" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "Missing value after --components".to_string())?;
                let mut want_be = false;
                let mut want_cl = false;
                for part in val.split(',').map(|s| s.trim().to_ascii_lowercase()) {
                    match part.as_str() {
                        "" => {}
                        "backend" => want_be = true,
                        "client" => want_cl = true,
                        "demo-meta" => include_demo_meta = true,
                        "frontend" => {
                            if frontend == FrontendStack::None {
                                frontend = FrontendStack::ReactVite;
                            }
                        }
                        other => {
                            return Err(format!(
                                "Unknown component '{other}' in --components. Supported: backend, client, demo-meta, frontend."
                            ));
                        }
                    }
                }
                override_backend = Some(want_be);
                override_client = Some(want_cl);
                has_explicit_config = true;
            }
            "--db" | "--storage" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| format!("Missing value after {arg}"))?;
                database = DatabaseOption::parse(val)?;
                has_explicit_config = true;
            }
            "--frontend" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "Missing value after --frontend".to_string())?;
                frontend = FrontendStack::parse(val)?;
                has_explicit_config = true;
            }
            "--style" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "Missing value after --style".to_string())?;
                style = FrontendStyle::parse(val)?;
                has_explicit_config = true;
            }
            "--lang" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "Missing value after --lang".to_string())?;
                lang = FrontendLang::parse(val)?;
                has_explicit_config = true;
            }
            "--with-agent-skill" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "Missing value after --with-agent-skill".to_string())?;
                agent_skill = SkillTarget::parse(val)?;
                has_explicit_config = true;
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
                has_explicit_config = true;
            }
        }
        i += 1;
    }

    let resolved_dir = target_dir.unwrap_or_else(|| {
        if let Some(ref name) = project_name {
            PathBuf::from(slugify_project_name(name))
        } else {
            PathBuf::from("hyperii-app")
        }
    });
    let resolved_name = project_name.unwrap_or_else(|| infer_project_name(&resolved_dir));

    let opts = InitOptions {
        target_dir: resolved_dir,
        project_name: resolved_name,
        preset,
        profile,
        include_backend: override_backend.unwrap_or_else(|| preset.includes_backend()),
        include_client: override_client.unwrap_or_else(|| preset.includes_client()),
        include_demo_meta,
        database,
        frontend,
        style,
        lang,
        dashboard,
        agent_skill,
        yes,
        dry_run,
        force,
    };

    Ok(Some((opts, has_explicit_config)))
}

fn prompt_line(label: &str, default_val: &str) -> Result<String, String> {
    print!("  {label} [{default_val}]: ");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .map_err(|e| e.to_string())?;
    let trimmed = input.trim();
    if trimmed.is_empty() {
        Ok(default_val.to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn run_interactive_survey(mut opts: InitOptions) -> Result<Option<InitOptions>, String> {
    println!("================================================================================");
    println!("  HYPERII v{HYPERII_VERSION} — INTERACTIVE PROJECT SETUP WIZARD");
    println!("================================================================================");

    let name = prompt_line("1. Project Name", &opts.project_name)?;
    opts.project_name = name.clone();
    let default_dir = slugify_project_name(&name);
    let dir_str = prompt_line("   Target Directory", &default_dir)?;
    opts.target_dir = PathBuf::from(dir_str);

    println!("\n2. What are you building?");
    println!("   [1] web-app     — Full-stack Rust + WASM/TS + optional frontend/");
    println!("   [2] api-service — Headless Rust HyperII microservice");
    println!("   [3] ai-agent    — AI Agent + Layer 5 Tainted<T> (0x05) & HITL (0x04)");
    println!("   [4] tool-cli    — Client-side TS/WASM tool");
    let choice = prompt_line("   Select preset (1-4)", "1")?;
    opts.preset = match choice.as_str() {
        "2" | "api-service" => TemplatePreset::ApiService,
        "3" | "ai-agent" => TemplatePreset::AiAgent,
        "4" | "tool-cli" => TemplatePreset::ToolCli,
        _ => TemplatePreset::WebApp,
    };
    opts.include_backend = opts.preset.includes_backend();
    opts.include_client = opts.preset.includes_client();

    let prof = prompt_line(
        "   Security profile (standard / security-demo)",
        "security-demo",
    )?;
    opts.profile = SecurityProfile::parse(&prof).unwrap_or(SecurityProfile::SecurityDemo);

    let db = prompt_line(
        "\n3. Database config stub (none / sqlite / postgres / mysql / mongodb / redis)",
        "none",
    )?;
    opts.database = DatabaseOption::parse(&db).unwrap_or(DatabaseOption::None);

    let want_fe = prompt_line("\n4. Create a modern frontend/ folder? (y/N)", "n")?;
    if want_fe.eq_ignore_ascii_case("y") || want_fe.eq_ignore_ascii_case("yes") {
        let fw = prompt_line(
            "   Framework (react-vite / nextjs / vue-vite / nuxt3 / angular / svelte-vite)",
            "react-vite",
        )?;
        opts.frontend = FrontendStack::parse(&fw).unwrap_or(FrontendStack::ReactVite);
        let st = prompt_line("   Styling (tailwind / css / css-modules)", "tailwind")?;
        opts.style = FrontendStyle::parse(&st).unwrap_or(FrontendStyle::Tailwind);
        if opts.frontend != FrontendStack::Angular {
            let lg = prompt_line("   Language (ts / js)", "ts")?;
            opts.lang = FrontendLang::parse(&lg).unwrap_or(FrontendLang::TypeScript);
        } else {
            opts.lang = FrontendLang::TypeScript;
        }
        let dash = prompt_line("   Inject Dynamic HyperII Dashboard? (Y/n)", "y")?;
        opts.dashboard = !(dash.eq_ignore_ascii_case("n") || dash.eq_ignore_ascii_case("no"));
    }

    let skill_ans = prompt_line(
        "\n5. Install official HyperII AI Agent Skill? (auto / all / claude / cursor / none)",
        "auto",
    )?;
    opts.agent_skill = SkillTarget::parse(&skill_ans).unwrap_or(SkillTarget::Auto);

    println!("\n--- Resolved Plan ---");
    println!(
        "  Project   : {} -> {}",
        opts.project_name,
        opts.target_dir.display()
    );
    println!(
        "  Preset    : {} ({})",
        opts.preset.as_str(),
        opts.profile.as_str()
    );
    println!("  Database  : {}", opts.database.as_str());
    println!(
        "  Frontend  : {} (dashboard={})",
        opts.frontend.display_name(),
        opts.frontend != FrontendStack::None && opts.dashboard
    );
    println!("  AI Skill  : {}", opts.agent_skill.as_str());

    let confirm = prompt_line("\nProceed with installation? (Y/n)", "y")?;
    if confirm.eq_ignore_ascii_case("n") || confirm.eq_ignore_ascii_case("no") {
        return Ok(None);
    }
    Ok(Some(opts))
}

fn print_notice_box(report: &ScaffoldReport) {
    let mode_tag = if report.dry_run {
        "DRY-RUN PREVIEW (no files written)"
    } else {
        "SCAFFOLD COMPLETE"
    };
    println!("================================================================================");
    println!("  HYPERII v{HYPERII_VERSION} PROJECT SCAFFOLDER — {mode_tag}");
    println!("================================================================================");
    println!("  Project   : {}", report.project_name);
    println!(
        "  Preset    : {}  |  Profile: {}  |  DB: {}",
        report.preset.as_str(),
        report.profile.as_str(),
        report.database.as_str()
    );
    println!(
        "  Frontend  : {} ({}, {}, dashboard={})",
        report.frontend.display_name(),
        report.style.display_name(),
        report.lang.display_name(),
        report.dashboard_injected
    );
    println!("  AI Skill  : {}", report.agent_skill.as_str());
    println!("  Target    : {}", report.target_dir.display());
    println!("--------------------------------------------------------------------------------");
    println!("  Generated Files ({}):", report.files.len());
    for rel in &report.files {
        println!("    - {rel}");
    }
    println!("--------------------------------------------------------------------------------");
    println!("  Next Steps:");
    println!("    1. cd \"{}\"", report.target_dir.display());
    if report.frontend != FrontendStack::None {
        println!("    2. Launch frontend: cd frontend && npm run dev");
    }
    if report.preset.includes_backend() {
        println!("    3. Run backend    : cd backend && cargo run");
    }
    if report.agent_skill != SkillTarget::None {
        println!(
            "    4. Verify project : node .agents/skills/hyperii/scripts/verify-workspace.mjs ."
        );
    }
    println!("================================================================================");
}

pub fn cmd_init(args: &[String]) {
    let is_ci = env::var("CI")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);
    let is_tty = io::stdin().is_terminal() && io::stdout().is_terminal();

    match parse_init_args(args) {
        Ok(None) => print_init_help(),
        Ok(Some((mut opts, has_explicit))) => {
            if !opts.yes && !has_explicit && is_tty && !is_ci {
                match run_interactive_survey(opts) {
                    Ok(Some(updated)) => opts = updated,
                    Ok(None) => {
                        println!("[hyperii init] Cancelled.");
                        return;
                    }
                    Err(err) => {
                        eprintln!("[hyperii init] Interactive prompt error: {err}");
                        process::exit(1);
                    }
                }
            }

            match scaffold_project(&opts) {
                Ok(report) => print_notice_box(&report),
                Err(err) => {
                    eprintln!("[hyperii init] Error: {err}");
                    process::exit(1);
                }
            }
        }
        Err(err) => {
            eprintln!("[hyperii init] Error: {err}");
            process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::skill::check_skill;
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
    fn scaffolds_all_four_presets_with_manifest_skill_and_zero_placeholders() {
        for preset in [
            TemplatePreset::WebApp,
            TemplatePreset::ApiService,
            TemplatePreset::ToolCli,
            TemplatePreset::AiAgent,
        ] {
            let dir = unique_temp_dir(preset.as_str());
            let mut opts =
                InitOptions::default_for(dir.clone(), format!("Demo {}", preset.as_str()), preset);
            opts.profile = SecurityProfile::SecurityDemo;
            opts.database = DatabaseOption::Sqlite;
            opts.agent_skill = SkillTarget::All;
            opts.yes = true;

            let report = scaffold_project(&opts).expect("preset scaffold should succeed");
            assert!(dir.join("TEMPLATE_NOTICE.md").exists());
            assert!(dir.join("AGENTS.md").exists());
            assert!(dir.join("hyperii.install.manifest.json").exists());
            assert!(dir.join("hyperii.defense.profile.json").exists());
            assert!(dir.join("config/database.example.toml").exists());
            assert!(dir.join("contracts/app.hcs").exists());
            assert!(dir.join(".agents/skills/hyperii/SKILL.md").exists());
            assert!(dir.join(".claude/skills/hyperii/SKILL.md").exists());
            assert!(dir.join(".cursor/rules/hyperii.mdc").exists());
            assert!(dir
                .join(".github/instructions/hyperii.instructions.md")
                .exists());

            let skill_rep = check_skill(&dir);
            assert!(skill_rep.found_root.is_some());
            assert!(skill_rep.missing_files.is_empty());
            assert!(skill_rep.version_ok);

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
                // Static skill assets (e.g. verify-workspace.mjs) intentionally contain
                // regex patterns referencing `{{PROJECT_*}}` to audit generated workspaces.
                if rel.starts_with(".agents/")
                    || rel.starts_with(".claude/")
                    || rel.starts_with(".codex/")
                    || rel.starts_with(".gemini/")
                    || rel.starts_with(".cursor/")
                    || rel.starts_with(".windsurf/")
                    || rel.starts_with(".openclaw/")
                    || rel.starts_with(".github/")
                {
                    continue;
                }
                let text = fs::read_to_string(dir.join(rel)).expect("read generated file");
                assert!(
                    !text.contains("{{PROJECT_"),
                    "Unreplaced placeholder found in {rel}"
                );
            }

            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn dry_run_creates_zero_files_on_disk() {
        let dir = unique_temp_dir("dry_run");
        let mut opts =
            InitOptions::default_for(dir.clone(), "DryRunApp".to_string(), TemplatePreset::WebApp);
        opts.frontend = FrontendStack::ReactVite;
        opts.database = DatabaseOption::Postgres;
        opts.agent_skill = SkillTarget::All;
        opts.dry_run = true;
        opts.yes = true;

        let report = scaffold_project(&opts).expect("dry-run should succeed");
        assert!(report.files.len() > 20);
        assert!(!dir.exists(), "dry-run must not create target directory");
    }

    #[test]
    fn protects_non_empty_folder_unless_force_is_set() {
        let dir = unique_temp_dir("overwrite_guard");
        let mut opts = InitOptions::default_for(
            dir.clone(),
            "GuardApp".to_string(),
            TemplatePreset::ApiService,
        );
        opts.yes = true;
        scaffold_project(&opts).expect("first scaffold succeeds");

        let err = scaffold_project(&opts).expect_err("second run without --force must fail");
        assert!(err.contains("Refusing to overwrite"));

        opts.force = true;
        scaffold_project(&opts).expect("--force run succeeds");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn angular_automatically_enforces_typescript() {
        let dir = unique_temp_dir("angular_ts");
        let mut opts = InitOptions::default_for(dir, "ng-app".to_string(), TemplatePreset::WebApp);
        opts.frontend = FrontendStack::Angular;
        opts.lang = FrontendLang::JavaScript;
        assert_eq!(opts.effective_lang(), FrontendLang::TypeScript);
    }

    #[test]
    fn rejects_invalid_project_names_without_creating_files() {
        for bad in ["", "   ", "Bad Name!!!", "../escape", "a/b", "a\\b", "---"] {
            let dir = unique_temp_dir("bad_name");
            let mut opts =
                InitOptions::default_for(dir.clone(), bad.to_string(), TemplatePreset::ToolCli);
            opts.yes = true;
            assert!(
                scaffold_project(&opts).is_err(),
                "Expected rejection for invalid name '{bad}'"
            );
            assert!(
                !dir.exists(),
                "Must not create directory for invalid name '{bad}'"
            );
        }
    }

    #[test]
    fn skill_install_is_idempotent_and_check_catches_corruption() {
        let dir = unique_temp_dir("skill_idem");
        let first = install_skill(&dir, SkillTarget::All, false, false)
            .expect("first skill install succeeds");
        assert!(first.len() >= 11);
        // Second identical install without --force must succeed cleanly (idempotent)
        install_skill(&dir, SkillTarget::All, false, false)
            .expect("second identical skill install must be idempotent");
        let ok_rep = check_skill(&dir);
        assert!(
            ok_rep.found_root.is_some() && ok_rep.missing_files.is_empty() && ok_rep.version_ok
        );

        // Corrupt SKILL.md -> check_skill must fail
        fs::write(dir.join(".agents/skills/hyperii/SKILL.md"), "corrupted").expect("corrupt");
        let bad_rep = check_skill(&dir);
        assert!(!bad_rep.version_ok);
        let _ = fs::remove_dir_all(&dir);
    }
}
