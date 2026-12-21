//! Non-Interactive Frontend Stack Provisioner & Dynamic HyperII Dashboard Injector
//! for `hyperii init` — 100% parity with the C# Smart Windows Installer (`FrontendProvisioner.cs`
//! & `DashboardInjector.cs`), zero external Rust crate dependencies, `#![forbid(unsafe_code)]`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::commands::init::HYPERII_VERSION;

pub const DASHBOARD_BANNER: &str =
    "// [REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrontendStack {
    None,
    ReactVite,
    NextJs,
    VueVite,
    Nuxt3,
    Angular,
    SvelteVite,
}

impl FrontendStack {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "react-vite" => Ok(Self::ReactVite),
            "nextjs" | "next" => Ok(Self::NextJs),
            "vue-vite" | "vue" => Ok(Self::VueVite),
            "nuxt3" | "nuxt" => Ok(Self::Nuxt3),
            "angular" => Ok(Self::Angular),
            "svelte-vite" | "svelte" => Ok(Self::SvelteVite),
            other => Err(format!(
                "Invalid --frontend '{other}'. Supported: none, react-vite, nextjs, vue-vite, nuxt3, angular, svelte-vite."
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ReactVite => "react-vite",
            Self::NextJs => "nextjs",
            Self::VueVite => "vue-vite",
            Self::Nuxt3 => "nuxt3",
            Self::Angular => "angular",
            Self::SvelteVite => "svelte-vite",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::ReactVite => "React + Vite",
            Self::NextJs => "React + Next.js",
            Self::VueVite => "Vue 3 + Vite",
            Self::Nuxt3 => "Nuxt 3",
            Self::Angular => "Angular + TypeScript",
            Self::SvelteVite => "Svelte + Vite",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrontendStyle {
    Tailwind,
    Css,
    CssModules,
}

impl FrontendStyle {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tailwind" | "tailwindcss" => Ok(Self::Tailwind),
            "css" | "modern-css" => Ok(Self::Css),
            "css-modules" | "modules" => Ok(Self::CssModules),
            other => Err(format!(
                "Invalid --style '{other}'. Supported: tailwind, css, css-modules."
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tailwind => "tailwind",
            Self::Css => "css",
            Self::CssModules => "css-modules",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Tailwind => "Tailwind CSS",
            Self::Css => "Modern Custom CSS",
            Self::CssModules => "CSS Modules",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrontendLang {
    TypeScript,
    JavaScript,
}

impl FrontendLang {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ts" | "typescript" => Ok(Self::TypeScript),
            "js" | "javascript" => Ok(Self::JavaScript),
            other => Err(format!("Invalid --lang '{other}'. Supported: ts, js.")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::TypeScript => "ts",
            Self::JavaScript => "js",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::TypeScript => "TypeScript",
            Self::JavaScript => "JavaScript",
        }
    }
}

pub struct FrontendConfig<'a> {
    pub project_name: &'a str,
    pub preset_slug: &'a str,
    pub stack: FrontendStack,
    pub style: FrontendStyle,
    pub lang: FrontendLang,
    pub inject_dashboard: bool,
    pub created_date: &'a str,
}

fn run_node_tool(tool: &str, args: &[&str], cwd: &Path) -> Result<(), String> {
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.arg("/C").arg(tool);
        for a in args {
            c.arg(a);
        }
        c
    } else {
        let mut c = Command::new(tool);
        for a in args {
            c.arg(a);
        }
        c
    };

    cmd.current_dir(cwd)
        .env("CI", "true")
        .env("NEXT_TELEMETRY_DISABLED", "1")
        .env("NUXT_TELEMETRY_DISABLED", "1")
        .env("NG_CLI_ANALYTICS", "false")
        .stdin(Stdio::null());

    let status = cmd.status().map_err(|e| {
        format!("Failed to invoke `{tool}` (ensure Node.js 20+ & npm are in PATH): {e}")
    })?;
    if !status.success() {
        return Err(format!(
            "Command `{tool} {}` exited with status {status}",
            args.join(" ")
        ));
    }
    Ok(())
}

pub fn provision_frontend(target_dir: &Path, cfg: &FrontendConfig<'_>) -> Result<PathBuf, String> {
    if cfg.stack == FrontendStack::None {
        return Err("provision_frontend called with FrontendStack::None".to_string());
    }

    let frontend_dir = target_dir.join("frontend");
    if frontend_dir.exists() {
        fs::remove_dir_all(&frontend_dir)
            .map_err(|e| format!("Failed to clean existing '{}': {e}", frontend_dir.display()))?;
    }

    let effective_lang = if cfg.stack == FrontendStack::Angular {
        FrontendLang::TypeScript
    } else {
        cfg.lang
    };
    let is_ts = effective_lang == FrontendLang::TypeScript;
    let use_tailwind = cfg.style == FrontendStyle::Tailwind;

    println!(
        "  [frontend] Scaffolding {} ({}, {}) in {}...",
        cfg.stack.display_name(),
        cfg.style.display_name(),
        effective_lang.display_name(),
        frontend_dir.display()
    );

    match cfg.stack {
        FrontendStack::ReactVite => {
            scaffold_vite(
                target_dir,
                &frontend_dir,
                if is_ts { "react-ts" } else { "react" },
                use_tailwind,
            )?;
        }
        FrontendStack::VueVite => {
            scaffold_vite(
                target_dir,
                &frontend_dir,
                if is_ts { "vue-ts" } else { "vue" },
                use_tailwind,
            )?;
        }
        FrontendStack::SvelteVite => {
            scaffold_vite(
                target_dir,
                &frontend_dir,
                if is_ts { "svelte-ts" } else { "svelte" },
                use_tailwind,
            )?;
        }
        FrontendStack::NextJs => {
            let lang_flag = if is_ts { "--ts" } else { "--js" };
            let tw_flag = if use_tailwind {
                "--tailwind"
            } else {
                "--no-tailwind"
            };
            run_node_tool(
                "npx",
                &[
                    "--yes",
                    "create-next-app@latest",
                    "frontend",
                    lang_flag,
                    tw_flag,
                    "--eslint",
                    "--app",
                    "--src-dir",
                    "--import-alias",
                    "@/*",
                    "--use-npm",
                    "--skip-install",
                    "--disable-git",
                    "--no-agent-feedback",
                    "--yes",
                ],
                target_dir,
            )?;
            run_node_tool(
                "npm",
                &["install", "--no-audit", "--no-fund", "--prefer-offline"],
                &frontend_dir,
            )?;
        }
        FrontendStack::Nuxt3 => {
            run_node_tool(
                "npx",
                &[
                    "--yes",
                    "nuxi@latest",
                    "init",
                    "frontend",
                    "--packageManager",
                    "npm",
                    "--gitInit",
                    "false",
                    "--no-install",
                ],
                target_dir,
            )?;
            run_node_tool(
                "npm",
                &["install", "--no-audit", "--no-fund"],
                &frontend_dir,
            )?;
            if use_tailwind {
                let _ = run_node_tool(
                    "npm",
                    &[
                        "install",
                        "-D",
                        "tailwindcss",
                        "@tailwindcss/vite",
                        "--no-audit",
                        "--no-fund",
                    ],
                    &frontend_dir,
                );
            }
        }
        FrontendStack::Angular => {
            run_node_tool(
                "npx",
                &[
                    "--yes",
                    "@angular/cli@latest",
                    "new",
                    "frontend",
                    "--routing",
                    "--style=css",
                    "--ssr=false",
                    "--defaults",
                    "--skip-git",
                    "--package-manager=npm",
                ],
                target_dir,
            )?;
            if use_tailwind {
                let _ = run_node_tool(
                    "npm",
                    &[
                        "install",
                        "-D",
                        "tailwindcss",
                        "@tailwindcss/postcss",
                        "postcss",
                        "--no-audit",
                        "--no-fund",
                    ],
                    &frontend_dir,
                );
            }
        }
        FrontendStack::None => {}
    }

    println!("  [frontend] Installing official @hyperii/client@{HYPERII_VERSION} SDK...");
    let sdk_spec = format!("@hyperii/client@{HYPERII_VERSION}");
    run_node_tool(
        "npm",
        &["install", &sdk_spec, "--no-audit", "--no-fund"],
        &frontend_dir,
    )?;

    if cfg.inject_dashboard {
        inject_dashboard(&frontend_dir, cfg, effective_lang)?;
        println!(
            "  [frontend] Injected Obsidian Dynamic HyperII Dashboard ({})",
            cfg.stack.display_name()
        );
    }

    Ok(frontend_dir)
}

fn scaffold_vite(
    target_dir: &Path,
    frontend_dir: &Path,
    vite_template: &str,
    use_tailwind: bool,
) -> Result<(), String> {
    run_node_tool(
        "npx",
        &[
            "--yes",
            "create-vite@latest",
            "frontend",
            "--template",
            vite_template,
            "--no-interactive",
            "--no-immediate",
            "--overwrite",
        ],
        target_dir,
    )?;
    run_node_tool("npm", &["install", "--no-audit", "--no-fund"], frontend_dir)?;
    if use_tailwind {
        run_node_tool(
            "npm",
            &[
                "install",
                "-D",
                "tailwindcss",
                "@tailwindcss/vite",
                "--no-audit",
                "--no-fund",
            ],
            frontend_dir,
        )?;
        patch_vite_config_for_tailwind(frontend_dir)?;
    }
    Ok(())
}

fn patch_vite_config_for_tailwind(frontend_dir: &Path) -> Result<(), String> {
    for name in [
        "vite.config.ts",
        "vite.config.js",
        "vite.config.mts",
        "vite.config.mjs",
    ] {
        let p = frontend_dir.join(name);
        if p.exists() {
            let mut content = fs::read_to_string(&p)
                .map_err(|e| format!("Failed reading '{}': {e}", p.display()))?;
            if content.contains("@tailwindcss/vite") {
                return Ok(());
            }
            content = format!("import tailwindcss from '@tailwindcss/vite'\n{content}");
            if let Some(plugins_idx) = content.find("plugins:") {
                if let Some(rel_bracket) = content[plugins_idx..].find('[') {
                    let insert_at = plugins_idx + rel_bracket + 1;
                    content.insert_str(insert_at, "tailwindcss(), ");
                }
            }
            fs::write(&p, content).map_err(|e| format!("Failed writing '{}': {e}", p.display()))?;
            return Ok(());
        }
    }
    Ok(())
}

fn json_escape(s: &str) -> String {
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

fn inject_dashboard(
    frontend_dir: &Path,
    cfg: &FrontendConfig<'_>,
    effective_lang: FrontendLang,
) -> Result<(), String> {
    let is_ts = effective_lang == FrontendLang::TypeScript;
    let use_tailwind = cfg.style == FrontendStyle::Tailwind;
    let ext = if is_ts { "ts" } else { "js" };
    let jsx_ext = if is_ts { "tsx" } else { "jsx" };

    let bridge_dir = if cfg.stack == FrontendStack::Nuxt3 {
        if frontend_dir.join("app").exists() {
            frontend_dir.join("app").join("lib")
        } else {
            frontend_dir.join("lib")
        }
    } else {
        frontend_dir.join("src").join("lib")
    };
    fs::create_dir_all(&bridge_dir)
        .map_err(|e| format!("Failed creating '{}': {e}", bridge_dir.display()))?;
    fs::write(
        bridge_dir.join(format!("hyperiiBridge.{ext}")),
        build_bridge_module(cfg, effective_lang),
    )
    .map_err(|e| format!("Failed writing hyperiiBridge.{ext}: {e}"))?;

    let css = build_dashboard_css(use_tailwind);

    match cfg.stack {
        FrontendStack::ReactVite => {
            let src = frontend_dir.join("src");
            fs::create_dir_all(&src).map_err(|e| e.to_string())?;
            fs::write(src.join("index.css"), &css).map_err(|e| e.to_string())?;
            if src.join("App.css").exists() {
                fs::write(
                    src.join("App.css"),
                    "/* Managed by HyperII Dynamic Dashboard in index.css */\n",
                )
                .map_err(|e| e.to_string())?;
            }
            let alt = src.join(if is_ts { "App.jsx" } else { "App.tsx" });
            if alt.exists() {
                let _ = fs::remove_file(alt);
            }
            fs::write(
                src.join(format!("App.{jsx_ext}")),
                build_react_component(cfg.project_name, false, is_ts),
            )
            .map_err(|e| e.to_string())?;
            update_index_html_title(&frontend_dir.join("index.html"), cfg.project_name)?;
        }
        FrontendStack::NextJs => {
            let app_dir = if frontend_dir.join("src").join("app").exists() {
                frontend_dir.join("src").join("app")
            } else {
                frontend_dir.join("app")
            };
            fs::create_dir_all(&app_dir).map_err(|e| e.to_string())?;
            fs::write(app_dir.join("globals.css"), &css).map_err(|e| e.to_string())?;
            fs::write(
                app_dir.join(format!("page.{jsx_ext}")),
                build_react_component(cfg.project_name, true, is_ts),
            )
            .map_err(|e| e.to_string())?;
        }
        FrontendStack::VueVite => {
            let src = frontend_dir.join("src");
            fs::create_dir_all(&src).map_err(|e| e.to_string())?;
            fs::write(src.join("style.css"), &css).map_err(|e| e.to_string())?;
            fs::write(
                src.join("App.vue"),
                build_vue_component(cfg.project_name, is_ts, "./lib/hyperiiBridge", None),
            )
            .map_err(|e| e.to_string())?;
            update_index_html_title(&frontend_dir.join("index.html"), cfg.project_name)?;
        }
        FrontendStack::Nuxt3 => {
            let root = if frontend_dir.join("app").exists() {
                frontend_dir.join("app")
            } else {
                frontend_dir.to_path_buf()
            };
            let assets_css = root.join("assets").join("css");
            fs::create_dir_all(&assets_css).map_err(|e| e.to_string())?;
            fs::write(assets_css.join("hyperii-dashboard.css"), &css).map_err(|e| e.to_string())?;
            fs::write(
                root.join("app.vue"),
                build_vue_component(
                    cfg.project_name,
                    true,
                    "./lib/hyperiiBridge",
                    Some("./assets/css/hyperii-dashboard.css"),
                ),
            )
            .map_err(|e| e.to_string())?;
        }
        FrontendStack::Angular => {
            let app_dir = frontend_dir.join("src").join("app");
            fs::create_dir_all(&app_dir).map_err(|e| e.to_string())?;
            fs::write(frontend_dir.join("src").join("styles.css"), &css)
                .map_err(|e| e.to_string())?;
            let is_ng20 =
                app_dir.join("app.ts").exists() && !app_dir.join("app.component.ts").exists();
            let (ts_name, html_name, css_name, class_name) = if is_ng20 {
                ("app.ts", "app.html", "app.css", "App")
            } else {
                (
                    "app.component.ts",
                    "app.component.html",
                    "app.component.css",
                    "AppComponent",
                )
            };
            fs::write(
                app_dir.join(css_name),
                "/* Global styles in src/styles.css */\n",
            )
            .map_err(|e| e.to_string())?;
            fs::write(app_dir.join(html_name), build_angular_template())
                .map_err(|e| e.to_string())?;
            fs::write(
                app_dir.join(ts_name),
                build_angular_ts(class_name, html_name, css_name),
            )
            .map_err(|e| e.to_string())?;
        }
        FrontendStack::SvelteVite => {
            let src = frontend_dir.join("src");
            fs::create_dir_all(&src).map_err(|e| e.to_string())?;
            fs::write(src.join("app.css"), &css).map_err(|e| e.to_string())?;
            fs::write(src.join("App.svelte"), build_svelte_component(is_ts))
                .map_err(|e| e.to_string())?;
            update_index_html_title(&frontend_dir.join("index.html"), cfg.project_name)?;
        }
        FrontendStack::None => {}
    }

    Ok(())
}

fn update_index_html_title(html_path: &Path, project_name: &str) -> Result<(), String> {
    if !html_path.exists() {
        return Ok(());
    }
    let html = fs::read_to_string(html_path).map_err(|e| e.to_string())?;
    let lower = html.to_ascii_lowercase();
    if let (Some(start), Some(end)) = (lower.find("<title>"), lower.find("</title>")) {
        if end > start {
            let updated = format!(
                "{}{} - HyperII v{} Engine{}",
                &html[..start + 7],
                project_name,
                HYPERII_VERSION,
                &html[end..]
            );
            fs::write(html_path, updated).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn build_bridge_module(cfg: &FrontendConfig<'_>, effective_lang: FrontendLang) -> String {
    let is_ts = effective_lang == FrontendLang::TypeScript;
    let type_defs = if is_ts {
        r#"export interface HyperIIDefenseLayer {
  id: string;
  code: string;
  title: string;
  subtitle: string;
  primitives: string;
  errorCode: string;
  latencyHint: string;
  summary: string;
}

export interface HyperIIInstallMeta {
  projectName: string;
  stackName: string;
  stylingName: string;
  languageName: string;
  presetName: string;
  hyperiiVersion: string;
  installedAt: string;
  sdkPackage: string;
}

export interface VerificationStepResult {
  layerId: string;
  label: string;
  status: string;
  elapsedUs: number;
}
"#
    } else {
        ""
    };

    let meta_ty = if is_ts { ": HyperIIInstallMeta" } else { "" };
    let layers_ty = if is_ts { ": HyperIIDefenseLayer[]" } else { "" };
    let steps_ty = if is_ts {
        ": VerificationStepResult[]"
    } else {
        ""
    };

    format!(
        r#"{DASHBOARD_BANNER}
// Auto-wired by HyperII v{HYPERII_VERSION} CLI.
// Official browser WASM & TypeScript SDK (@hyperii/client@{HYPERII_VERSION}) is installed in package.json.

{type_defs}
export const HYPERII_INSTALL_META{meta_ty} = {{
  projectName: {project},
  stackName: {stack},
  stylingName: {styling},
  languageName: {lang},
  presetName: {preset},
  hyperiiVersion: "{HYPERII_VERSION}",
  installedAt: {date},
  sdkPackage: "@hyperii/client@{HYPERII_VERSION}"
}};

export const HYPERII_DEFENSE_LAYERS{layers_ty} = [
  {{
    id: "L1",
    code: "AEAD_TAG_FAIL",
    title: "Post-Quantum Wire Security",
    subtitle: "X-Wing (ML-KEM-768 + X25519) + ChaCha20-Poly1305",
    primitives: "32 B total overhead (16 B header + 16 B Poly1305 tag)",
    errorCode: "AEAD_TAG_FAIL",
    latencyHint: "18 us",
    summary: "Hybrid post-quantum key encapsulation paired with constant-time authenticated encryption seals every wire frame end-to-end."
  }},
  {{
    id: "L2",
    code: "REPLAY_DROPPED",
    title: "Anti-Replay & FLIP Idempotency",
    subtitle: "64-Packet Sliding Window + BLAKE3 Fenced Lease",
    primitives: "Zero duplicate side-effects under retry storms",
    errorCode: "REPLAY_DROPPED / FLIP_DEDUPLICATED",
    latencyHint: "6 us",
    summary: "Rejects stale replayed packets in O(1) bitmask time and coalesces concurrent mutation retries via BLAKE3 fenced leases."
  }},
  {{
    id: "L3",
    code: "CPCP_P0_P3",
    title: "Zero-Copy Binary Framing & CPCP",
    subtitle: "HES-Aligned v3 Wire Layout + 4-Tier Priority Scheduler",
    primitives: "P0 Control · P1 Realtime RPC · P2 Interactive · P3 Bulk",
    errorCode: "HES_ALIGN_ERR",
    latencyHint: "9 us",
    summary: "Eliminates JSON parse churn with 8-byte aligned zero-copy binary frames while protecting critical control lanes from bulk streams."
  }},
  {{
    id: "L4",
    code: "HCAP_REVOKED_CCBF",
    title: "Holder-of-Key Capabilities & CCBF",
    subtitle: "HgeiV3 Self-Certifying Identity + HCapTokenV3",
    primitives: "Offline WASM Attenuation + 512 B Cascading Bloom Filter",
    errorCode: "HCAP_HOLDER_MISMATCH / HCAP_REVOKED_CCBF",
    latencyHint: "24 us",
    summary: "Binds tokens cryptographically to caller keys, enables offline least-privilege delegation, and enforces instant 512-byte revocation."
  }},
  {{
    id: "L5",
    code: "0x04 / 0x05",
    title: "AI Taint Barrier & Human Enclave",
    subtitle: "Wire Tainted<T> Quarantine + Ed25519 Approval Gate",
    primitives: "Untrusted input barrier (0x05) · Parameter-committed HITL (0x04)",
    errorCode: "TAINT_VIOLATION (0x05) / HITL_REQUIRED (0x04)",
    latencyHint: "31 us",
    summary: "Prevents prompt-injected untrusted payloads from reaching privileged sinks and mandates cryptographic human approval on sensitive ops."
  }}
];

export const WIRE_VERIFICATION_SEQUENCE{steps_ty} = [
  {{ layerId: "L1", label: "X-Wing KEM handshake + ChaCha20-Poly1305 tag check", status: "SEALED (32 B overhead)", elapsedUs: 18 }},
  {{ layerId: "L2", label: "64-packet anti-replay window + BLAKE3 FLIP lease", status: "MONOTONIC OK", elapsedUs: 6 }},
  {{ layerId: "L3", label: "HES-Aligned v3 zero-copy frame + CPCP P1 lane", status: "ZERO-COPY ALIGNED", elapsedUs: 9 }},
  {{ layerId: "L4", label: "HgeiV3 holder-of-key HCapTokenV3 + 512 B CCBF", status: "CAPABILITY VERIFIED", elapsedUs: 24 }},
  {{ layerId: "L5", label: "Tainted<T> provenance (0x05) + Human Enclave (0x04)", status: "PROVENANCE CLEAN", elapsedUs: 31 }}
];
"#,
        project = json_escape(cfg.project_name),
        stack = json_escape(cfg.stack.display_name()),
        styling = json_escape(cfg.style.display_name()),
        lang = json_escape(effective_lang.display_name()),
        preset = json_escape(cfg.preset_slug),
        date = json_escape(cfg.created_date),
    )
}

fn build_dashboard_css(include_tailwind: bool) -> String {
    let tw = if include_tailwind {
        "@import \"tailwindcss\";\n\n"
    } else {
        ""
    };
    format!(
        r##"{tw}/* [REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD STYLES] */
:root {{
  --hii-bg: #040407;
  --hii-surface: rgba(11, 15, 26, 0.84);
  --hii-border: rgba(148, 163, 184, 0.16);
  --hii-blue: #1d6bff;
  --hii-cyan: #38bdf8;
  --hii-purple: #7c3aed;
  --hii-text: #f1f5f9;
  --hii-muted: #94a3b8;
  --hii-ok: #22c55e;
}}
*, *::before, *::after {{ box-sizing: border-box; }}
html, body {{ margin: 0; padding: 0; min-height: 100%; background: var(--hii-bg); color: var(--hii-text); font-family: "Inter", "Segoe UI", system-ui, sans-serif; }}
.hii-shell {{ position: relative; min-height: 100vh; overflow-x: hidden; padding: 28px 20px 56px; background: radial-gradient(900px 480px at 14% -8%, rgba(29,107,255,.24), transparent 62%), radial-gradient(860px 460px at 88% 4%, rgba(124,58,237,.24), transparent 64%), linear-gradient(180deg, #040407 0%, #070a14 100%); }}
.hii-grid-bg {{ position: fixed; inset: 0; pointer-events: none; background-image: linear-gradient(rgba(148,163,184,.045) 1px, transparent 1px), linear-gradient(90deg, rgba(148,163,184,.045) 1px, transparent 1px); background-size: 44px 44px; mask-image: radial-gradient(circle at 50% 24%, black 28%, transparent 82%); }}
.hii-container {{ position: relative; z-index: 1; max-width: 1120px; margin: 0 auto; display: flex; flex-direction: column; gap: 20px; }}
.hii-topbar {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding: 12px 16px; background: var(--hii-surface); border: 1px solid var(--hii-border); }}
.hii-pill {{ display: inline-flex; align-items: center; gap: 10px; font-size: 12px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; color: #e2e8f0; }}
.hii-dot {{ width: 9px; height: 9px; border-radius: 999px; background: var(--hii-ok); box-shadow: 0 0 12px rgba(34,197,94,.85); }}
.hii-version-tag {{ font-family: "Cascadia Code", Consolas, monospace; font-size: 12px; padding: 4px 10px; border: 1px solid rgba(56,189,248,.45); background: linear-gradient(135deg, rgba(29,107,255,.2), rgba(124,58,237,.22)); color: #bae6fd; }}
.hii-hero {{ padding: 28px; background: var(--hii-surface); border: 1px solid var(--hii-border); border-top: 2px solid var(--hii-blue); }}
.hii-hero-head {{ display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 18px; }}
.hii-brand-row {{ display: flex; align-items: center; gap: 14px; margin-bottom: 10px; }}
.hii-title {{ margin: 0; font-size: clamp(24px, 3.2vw, 34px); font-weight: 800; background: linear-gradient(135deg, #fff 0%, #bae6fd 52%, #d8b4fe 100%); -webkit-background-clip: text; background-clip: text; color: transparent; }}
.hii-subtitle {{ margin: 8px 0 0; max-width: 720px; color: var(--hii-muted); font-size: 14.5px; line-height: 1.6; }}
.hii-meta-strip {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 10px; margin-top: 22px; }}
.hii-meta-card {{ padding: 11px 13px; background: rgba(6,9,18,.85); border: 1px solid var(--hii-border); }}
.hii-meta-label {{ font-size: 11px; text-transform: uppercase; letter-spacing: .08em; color: #64748b; margin-bottom: 4px; }}
.hii-meta-value {{ font-family: "Cascadia Code", Consolas, monospace; font-size: 13px; font-weight: 600; color: #f8fafc; }}
.hii-grid-2 {{ display: grid; grid-template-columns: 1.35fr 1fr; gap: 20px; }}
@media (max-width: 880px) {{ .hii-grid-2 {{ grid-template-columns: 1fr; }} }}
.hii-panel {{ padding: 22px; background: var(--hii-surface); border: 1px solid var(--hii-border); }}
.hii-panel-title {{ margin: 0 0 6px; font-size: 16px; font-weight: 700; color: #f8fafc; }}
.hii-panel-desc {{ margin: 0 0 16px; font-size: 13px; color: var(--hii-muted); }}
.hii-layer-tabs {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin-bottom: 14px; }}
.hii-layer-btn {{ cursor: pointer; padding: 10px 8px; background: rgba(8,12,24,.9); border: 1px solid var(--hii-border); color: #cbd5e1; font-family: "Cascadia Code", Consolas, monospace; font-size: 12.5px; font-weight: 700; }}
.hii-layer-btn.active {{ border-color: var(--hii-cyan); background: linear-gradient(135deg, rgba(29,107,255,.34), rgba(124,58,237,.34)); color: #fff; }}
.hii-layer-detail {{ padding: 16px; background: rgba(6,9,18,.9); border: 1px solid rgba(56,189,248,.28); }}
.hii-layer-head {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 8px; }}
.hii-badge-code {{ font-family: "Cascadia Code", Consolas, monospace; font-size: 11.5px; padding: 3px 8px; border: 1px solid rgba(168,85,247,.5); background: rgba(124,58,237,.16); color: #e9d5ff; }}
.hii-btn-primary {{ cursor: pointer; display: inline-flex; align-items: center; gap: 8px; padding: 10px 18px; border: 1px solid rgba(56,189,248,.6); background: linear-gradient(135deg, var(--hii-blue) 0%, var(--hii-purple) 100%); color: #fff; font-size: 13.5px; font-weight: 700; }}
.hii-progress-track {{ height: 6px; width: 100%; background: rgba(148,163,184,.14); margin: 14px 0; overflow: hidden; }}
.hii-progress-fill {{ height: 100%; background: linear-gradient(90deg, var(--hii-blue), var(--hii-cyan), var(--hii-purple)); transition: width .28s ease; }}
.hii-step-list {{ list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }}
.hii-step-row {{ display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 9px 11px; background: rgba(6,9,18,.85); border: 1px solid var(--hii-border); font-size: 12.5px; }}
.hii-step-row.done {{ border-color: rgba(34,197,94,.45); }}
.hii-step-status {{ font-family: "Cascadia Code", Consolas, monospace; font-size: 11px; color: #86efac; white-space: nowrap; }}
.hii-cmd-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; }}
.hii-cmd-box {{ display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 11px 13px; background: rgba(6,9,18,.92); border: 1px solid var(--hii-border); }}
.hii-cmd-code {{ font-family: "Cascadia Code", Consolas, monospace; font-size: 12.5px; color: #bae6fd; }}
.hii-copy-btn {{ cursor: pointer; padding: 5px 10px; background: rgba(29,107,255,.16); border: 1px solid rgba(56,189,248,.45); color: #e0f2fe; font-size: 11.5px; font-weight: 600; }}
.hii-footer {{ display: flex; flex-wrap: wrap; justify-content: space-between; gap: 10px; padding-top: 8px; border-top: 1px solid var(--hii-border); font-size: 12px; color: #64748b; }}
"##
    )
}

fn build_react_component(project_name: &str, is_nextjs: bool, is_ts: bool) -> String {
    let directive = if is_nextjs { "\"use client\";\n\n" } else { "" };
    let bridge = if is_nextjs {
        "../lib/hyperiiBridge"
    } else {
        "./lib/hyperiiBridge"
    };
    let st_str = if is_ts { "<string>" } else { "" };
    let st_num = if is_ts { "<number>" } else { "" };
    let st_bool = if is_ts { "<boolean>" } else { "" };
    let copy_param = if is_ts { "(cmd: string)" } else { "(cmd)" };

    format!(
        r##"{directive}{DASHBOARD_BANNER}
// Edit or replace this component freely to start building {project_name}.

import {{ useState }} from "react";
import {{
  HYPERII_DEFENSE_LAYERS,
  HYPERII_INSTALL_META,
  WIRE_VERIFICATION_SEQUENCE
}} from "{bridge}";

const QUICK_COMMANDS = [
  {{ label: "Start Rust HyperII Backend", cmd: "cargo run --manifest-path ../backend/Cargo.toml" }},
  {{ label: "Run Frontend Dev Server", cmd: "npm run dev" }},
  {{ label: "Verify 5-Layer Conformance", cmd: "hyperii certify" }}
];

export default function App() {{
  const [activeLayerId, setActiveLayerId] = useState{st_str}("L1");
  const [simStep, setSimStep] = useState{st_num}(0);
  const [isSimulating, setIsSimulating] = useState{st_bool}(false);
  const [copiedCmd, setCopiedCmd] = useState{st_str}("");

  const activeLayer =
    HYPERII_DEFENSE_LAYERS.find((l) => l.id === activeLayerId) ?? HYPERII_DEFENSE_LAYERS[0];

  const runWireSimulation = async () => {{
    if (isSimulating) return;
    setIsSimulating(true);
    setSimStep(0);
    for (let i = 1; i <= WIRE_VERIFICATION_SEQUENCE.length; i++) {{
      await new Promise((r) => setTimeout(r, 240));
      setSimStep(i);
      setActiveLayerId(WIRE_VERIFICATION_SEQUENCE[i - 1].layerId);
    }}
    setIsSimulating(false);
  }};

  const copyCommand = async {copy_param} => {{
    try {{
      await navigator.clipboard.writeText(cmd);
    }} catch {{
      // clipboard fallback
    }}
    setCopiedCmd(cmd);
    setTimeout(() => setCopiedCmd(""), 1800);
  }};

  const progressPct = Math.round((simStep / WIRE_VERIFICATION_SEQUENCE.length) * 100);

  return (
    <div className="hii-shell">
      <div className="hii-grid-bg" aria-hidden="true" />
      <main className="hii-container">
        <header className="hii-topbar">
          <div className="hii-pill">
            <span className="hii-dot" />
            <span>HYPERII v{{HYPERII_INSTALL_META.hyperiiVersion}} ENGINE READY • HYPERII DYNAMIC DASHBOARD</span>
          </div>
          <span className="hii-version-tag">
            {{HYPERII_INSTALL_META.sdkPackage}} · {{HYPERII_INSTALL_META.presetName}}
          </span>
        </header>

        <section className="hii-hero">
          <div className="hii-hero-head">
            <div>
              <div className="hii-brand-row">
                <svg width="38" height="38" viewBox="0 0 40 40" fill="none" aria-hidden="true">
                  <rect x="1.5" y="1.5" width="37" height="37" stroke="#38bdf8" strokeWidth="2.5" fill="#06070d" />
                  <path d="M11 11V29M29 11V29M11 20H29" stroke="#f8fafc" strokeWidth="2.6" strokeLinecap="square" />
                  <circle cx="20" cy="20" r="3.5" fill="#7c3aed" />
                </svg>
                <h1 className="hii-title">{{HYPERII_INSTALL_META.projectName}}</h1>
              </div>
              <p className="hii-subtitle">
                Unified Identity-First, Post-Quantum, Capability-Secured Binary Communication workspace —
                provisioned and wired to <strong>@hyperii/client</strong>.
              </p>
            </div>
            <button type="button" className="hii-btn-primary" onClick={{runWireSimulation}} disabled={{isSimulating}}>
              {{isSimulating ? "Verifying 5-Layer Wire..." : "Simulate Wire Verification"}}
            </button>
          </div>

          <div className="hii-meta-strip">
            <div className="hii-meta-card"><div className="hii-meta-label">Frontend Stack</div><div className="hii-meta-value">{{HYPERII_INSTALL_META.stackName}}</div></div>
            <div className="hii-meta-card"><div className="hii-meta-label">Styling &amp; Language</div><div className="hii-meta-value">{{HYPERII_INSTALL_META.stylingName}} ({{HYPERII_INSTALL_META.languageName}})</div></div>
            <div className="hii-meta-card"><div className="hii-meta-label">Protocol Baseline</div><div className="hii-meta-value">HyperII v{{HYPERII_INSTALL_META.hyperiiVersion}} GA</div></div>
            <div className="hii-meta-card"><div className="hii-meta-label">Provisioned</div><div className="hii-meta-value">{{HYPERII_INSTALL_META.installedAt}}</div></div>
          </div>
        </section>

        <section className="hii-grid-2">
          <article className="hii-panel">
            <h2 className="hii-panel-title">Five-Layer Defense Explorer</h2>
            <div className="hii-layer-tabs" role="tablist">
              {{HYPERII_DEFENSE_LAYERS.map((layer) => (
                <button
                  key={{layer.id}}
                  type="button"
                  role="tab"
                  aria-selected={{layer.id === activeLayer.id}}
                  className={{`hii-layer-btn ${{layer.id === activeLayer.id ? "active" : ""}}`}}
                  onClick={{() => setActiveLayerId(layer.id)}}
                >
                  {{layer.id}}
                </button>
              ))}}
            </div>
            <div className="hii-layer-detail">
              <div className="hii-layer-head">
                <strong>{{activeLayer.id}} · {{activeLayer.title}}</strong>
                <span className="hii-badge-code">{{activeLayer.errorCode}}</span>
              </div>
              <p style={{{{ margin: "6px 0", fontSize: "13.5px", color: "#cbd5e1" }}}}>{{activeLayer.summary}}</p>
              <div style={{{{ fontSize: "12px", color: "#94a3b8", fontFamily: "Consolas, monospace" }}}}>{{activeLayer.primitives}}</div>
            </div>
          </article>

          <article className="hii-panel">
            <h2 className="hii-panel-title">Live Wire Diagnostics</h2>
            <div className="hii-progress-track">
              <div className="hii-progress-fill" style={{{{ width: `${{progressPct}}%` }}}} />
            </div>
            <ul className="hii-step-list">
              {{WIRE_VERIFICATION_SEQUENCE.map((step, idx) => {{
                const done = idx < simStep;
                return (
                  <li key={{step.layerId}} className={{`hii-step-row ${{done ? "done" : ""}}`}}>
                    <span><strong style={{{{ color: "#38bdf8", marginRight: "6px" }}}}>{{step.layerId}}</strong>{{step.label}}</span>
                    <span className="hii-step-status">{{done ? `${{step.status}} · ${{step.elapsedUs}}us` : "STANDBY"}}</span>
                  </li>
                );
              }})}}
            </ul>
          </article>
        </section>

        <section className="hii-panel">
          <h2 className="hii-panel-title">Quick Developer Next Steps</h2>
          <div className="hii-cmd-grid">
            {{QUICK_COMMANDS.map((item) => (
              <div key={{item.cmd}} className="hii-cmd-box">
                <div>
                  <div style={{{{ fontSize: "11.5px", color: "#94a3b8", marginBottom: "4px" }}}}>{{item.label}}</div>
                  <code className="hii-cmd-code">{{item.cmd}}</code>
                </div>
                <button type="button" className="hii-copy-btn" onClick={{() => copyCommand(item.cmd)}}>
                  {{copiedCmd === item.cmd ? "Copied" : "Copy"}}
                </button>
              </div>
            ))}}
          </div>
        </section>

        <footer className="hii-footer">
          <span>Generated by HyperII v{{HYPERII_INSTALL_META.hyperiiVersion}} CLI</span>
          <span>Docs: https://hyperii.pages.dev/ · Replace this page freely</span>
        </footer>
      </main>
    </div>
  );
}}
"##
    )
}

fn build_vue_component(
    project_name: &str,
    is_ts: bool,
    bridge_import: &str,
    inline_css: Option<&str>,
) -> String {
    let lang_attr = if is_ts { " lang=\"ts\"" } else { "" };
    let css_line = inline_css
        .map(|p| format!("import \"{p}\";\n"))
        .unwrap_or_default();
    let copy_param = if is_ts { "(cmd: string)" } else { "(cmd)" };

    format!(
        r##"<!-- [REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD] -->
<script setup{lang_attr}>
import {{ computed, ref }} from "vue";
{css_line}import {{
  HYPERII_DEFENSE_LAYERS,
  HYPERII_INSTALL_META,
  WIRE_VERIFICATION_SEQUENCE
}} from "{bridge_import}";

const quickCommands = [
  {{ label: "Start Rust HyperII Backend", cmd: "cargo run --manifest-path ../backend/Cargo.toml" }},
  {{ label: "Run Frontend Dev Server", cmd: "npm run dev" }},
  {{ label: "Verify 5-Layer Conformance", cmd: "hyperii certify" }}
];

const activeLayerId = ref("L1");
const simStep = ref(0);
const isSimulating = ref(false);
const copiedCmd = ref("");

const activeLayer = computed(
  () => HYPERII_DEFENSE_LAYERS.find((l) => l.id === activeLayerId.value) ?? HYPERII_DEFENSE_LAYERS[0]
);
const progressPct = computed(() => Math.round((simStep.value / WIRE_VERIFICATION_SEQUENCE.length) * 100));

async function runWireSimulation() {{
  if (isSimulating.value) return;
  isSimulating.value = true;
  simStep.value = 0;
  for (let i = 1; i <= WIRE_VERIFICATION_SEQUENCE.length; i++) {{
    await new Promise((r) => setTimeout(r, 240));
    simStep.value = i;
    activeLayerId.value = WIRE_VERIFICATION_SEQUENCE[i - 1].layerId;
  }}
  isSimulating.value = false;
}}

async function copyCommand{copy_param} {{
  try {{ await navigator.clipboard.writeText(cmd); }} catch {{ /* ignore */ }}
  copiedCmd.value = cmd;
  setTimeout(() => (copiedCmd.value = ""), 1800);
}}
</script>

<template>
  <div class="hii-shell">
    <div class="hii-grid-bg" aria-hidden="true"></div>
    <main class="hii-container">
      <header class="hii-topbar">
        <div class="hii-pill">
          <span class="hii-dot"></span>
          <span>HYPERII v{{{{ HYPERII_INSTALL_META.hyperiiVersion }}}} ENGINE READY • HYPERII DYNAMIC DASHBOARD</span>
        </div>
        <span class="hii-version-tag">{{{{ HYPERII_INSTALL_META.sdkPackage }}}} · {{{{ HYPERII_INSTALL_META.presetName }}}}</span>
      </header>
      <section class="hii-hero">
        <div class="hii-hero-head">
          <div>
            <h1 class="hii-title">{{{{ HYPERII_INSTALL_META.projectName }}}}</h1>
            <p class="hii-subtitle">Unified Identity-First, Post-Quantum, Capability-Secured Binary Communication workspace wired to <strong>@hyperii/client</strong>.</p>
          </div>
          <button type="button" class="hii-btn-primary" :disabled="isSimulating" @click="runWireSimulation">
            {{{{ isSimulating ? "Verifying 5-Layer Wire..." : "Simulate Wire Verification" }}}}
          </button>
        </div>
        <div class="hii-meta-strip">
          <div class="hii-meta-card"><div class="hii-meta-label">Frontend Stack</div><div class="hii-meta-value">{{{{ HYPERII_INSTALL_META.stackName }}}}</div></div>
          <div class="hii-meta-card"><div class="hii-meta-label">Styling &amp; Language</div><div class="hii-meta-value">{{{{ HYPERII_INSTALL_META.stylingName }}}} ({{{{ HYPERII_INSTALL_META.languageName }}}})</div></div>
          <div class="hii-meta-card"><div class="hii-meta-label">Protocol Baseline</div><div class="hii-meta-value">HyperII v{{{{ HYPERII_INSTALL_META.hyperiiVersion }}}} GA</div></div>
          <div class="hii-meta-card"><div class="hii-meta-label">Provisioned</div><div class="hii-meta-value">{{{{ HYPERII_INSTALL_META.installedAt }}}}</div></div>
        </div>
      </section>
      <section class="hii-grid-2">
        <article class="hii-panel">
          <h2 class="hii-panel-title">Five-Layer Defense Explorer</h2>
          <div class="hii-layer-tabs" role="tablist">
            <button v-for="layer in HYPERII_DEFENSE_LAYERS" :key="layer.id" type="button" class="hii-layer-btn" :class="{{ active: layer.id === activeLayer.id }}" @click="activeLayerId = layer.id">{{{{ layer.id }}}}</button>
          </div>
          <div class="hii-layer-detail">
            <div class="hii-layer-head"><strong>{{{{ activeLayer.id }}}} · {{{{ activeLayer.title }}}}</strong><span class="hii-badge-code">{{{{ activeLayer.errorCode }}}}</span></div>
            <p style="margin:6px 0;font-size:13.5px;color:#cbd5e1;">{{{{ activeLayer.summary }}}}</p>
            <div style="font-size:12px;color:#94a3b8;font-family:Consolas,monospace;">{{{{ activeLayer.primitives }}}}</div>
          </div>
        </article>
        <article class="hii-panel">
          <h2 class="hii-panel-title">Live Wire Diagnostics</h2>
          <div class="hii-progress-track"><div class="hii-progress-fill" :style="{{ width: progressPct + '%' }}"></div></div>
          <ul class="hii-step-list">
            <li v-for="(step, idx) in WIRE_VERIFICATION_SEQUENCE" :key="step.layerId" class="hii-step-row" :class="{{ done: idx < simStep }}">
              <span><strong style="color:#38bdf8;margin-right:6px;">{{{{ step.layerId }}}}</strong>{{{{ step.label }}}}</span>
              <span class="hii-step-status">{{{{ idx < simStep ? `${{step.status}} · ${{step.elapsedUs}}us` : "STANDBY" }}}}</span>
            </li>
          </ul>
        </article>
      </section>
      <section class="hii-panel">
        <h2 class="hii-panel-title">Quick Developer Next Steps</h2>
        <div class="hii-cmd-grid">
          <div v-for="item in quickCommands" :key="item.cmd" class="hii-cmd-box">
            <div><div style="font-size:11.5px;color:#94a3b8;margin-bottom:4px;">{{{{ item.label }}}}</div><code class="hii-cmd-code">{{{{ item.cmd }}}}</code></div>
            <button type="button" class="hii-copy-btn" @click="copyCommand(item.cmd)">{{{{ copiedCmd === item.cmd ? "Copied" : "Copy" }}}}</button>
          </div>
        </div>
      </section>
      <footer class="hii-footer">
        <span>Generated by HyperII v{{{{ HYPERII_INSTALL_META.hyperiiVersion }}}} CLI</span>
        <span>Docs: https://hyperii.pages.dev/ · Replace freely for {project_name}</span>
      </footer>
    </main>
  </div>
</template>
"##
    )
}

fn build_angular_ts(class_name: &str, html_name: &str, css_name: &str) -> String {
    format!(
        r#"{DASHBOARD_BANNER}
import {{ Component }} from "@angular/core";
import {{ CommonModule }} from "@angular/common";
import {{ HYPERII_DEFENSE_LAYERS, HYPERII_INSTALL_META, WIRE_VERIFICATION_SEQUENCE, HyperIIDefenseLayer }} from "../lib/hyperiiBridge";

@Component({{
  selector: "app-root",
  standalone: true,
  imports: [CommonModule],
  templateUrl: "./{html_name}",
  styleUrl: "./{css_name}"
}})
export class {class_name} {{
  readonly meta = HYPERII_INSTALL_META;
  readonly layers = HYPERII_DEFENSE_LAYERS;
  readonly sequence = WIRE_VERIFICATION_SEQUENCE;
  activeLayerId = "L1";
  simStep = 0;
  isSimulating = false;
  get activeLayer(): HyperIIDefenseLayer {{ return this.layers.find((l) => l.id === this.activeLayerId) ?? this.layers[0]; }}
  get progressPct(): number {{ return Math.round((this.simStep / this.sequence.length) * 100); }}
  selectLayer(id: string): void {{ this.activeLayerId = id; }}
  async runWireSimulation(): Promise<void> {{
    if (this.isSimulating) return;
    this.isSimulating = true;
    this.simStep = 0;
    for (let i = 1; i <= this.sequence.length; i++) {{
      await new Promise((r) => setTimeout(r, 240));
      this.simStep = i;
      this.activeLayerId = this.sequence[i - 1].layerId;
    }}
    this.isSimulating = false;
  }}
}}
"#
    )
}

fn build_angular_template() -> &'static str {
    r##"<!-- [REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD] -->
<div class="hii-shell">
  <div class="hii-grid-bg" aria-hidden="true"></div>
  <main class="hii-container">
    <header class="hii-topbar">
      <div class="hii-pill"><span class="hii-dot"></span><span>HYPERII v{{ meta.hyperiiVersion }} ENGINE READY • HYPERII DYNAMIC DASHBOARD</span></div>
      <span class="hii-version-tag">{{ meta.sdkPackage }} · {{ meta.presetName }}</span>
    </header>
    <section class="hii-hero">
      <div class="hii-hero-head">
        <div><h1 class="hii-title">{{ meta.projectName }}</h1><p class="hii-subtitle">Unified Identity-First, Post-Quantum, Capability-Secured Binary Communication workspace wired to <strong>@hyperii/client</strong>.</p></div>
        <button type="button" class="hii-btn-primary" [disabled]="isSimulating" (click)="runWireSimulation()">{{ isSimulating ? "Verifying 5-Layer Wire..." : "Simulate Wire Verification" }}</button>
      </div>
      <div class="hii-meta-strip">
        <div class="hii-meta-card"><div class="hii-meta-label">Frontend Stack</div><div class="hii-meta-value">{{ meta.stackName }}</div></div>
        <div class="hii-meta-card"><div class="hii-meta-label">Styling</div><div class="hii-meta-value">{{ meta.stylingName }}</div></div>
        <div class="hii-meta-card"><div class="hii-meta-label">Protocol Baseline</div><div class="hii-meta-value">HyperII v{{ meta.hyperiiVersion }} GA</div></div>
        <div class="hii-meta-card"><div class="hii-meta-label">Provisioned</div><div class="hii-meta-value">{{ meta.installedAt }}</div></div>
      </div>
    </section>
    <section class="hii-grid-2">
      <article class="hii-panel">
        <h2 class="hii-panel-title">Five-Layer Defense Explorer</h2>
        <div class="hii-layer-tabs"><button *ngFor="let layer of layers" type="button" class="hii-layer-btn" [class.active]="layer.id === activeLayer.id" (click)="selectLayer(layer.id)">{{ layer.id }}</button></div>
        <div class="hii-layer-detail"><div class="hii-layer-head"><strong>{{ activeLayer.id }} · {{ activeLayer.title }}</strong><span class="hii-badge-code">{{ activeLayer.errorCode }}</span></div><p style="margin:6px 0;font-size:13.5px;color:#cbd5e1;">{{ activeLayer.summary }}</p></div>
      </article>
      <article class="hii-panel">
        <h2 class="hii-panel-title">Live Wire Diagnostics</h2>
        <div class="hii-progress-track"><div class="hii-progress-fill" [style.width.%]="progressPct"></div></div>
        <ul class="hii-step-list"><li *ngFor="let step of sequence; let i = index" class="hii-step-row" [class.done]="i < simStep"><span><strong style="color:#38bdf8;margin-right:6px;">{{ step.layerId }}</strong>{{ step.label }}</span><span class="hii-step-status">{{ i < simStep ? (step.status + " · " + step.elapsedUs + "us") : "STANDBY" }}</span></li></ul>
      </article>
    </section>
  </main>
</div>
"##
}

fn build_svelte_component(is_ts: bool) -> String {
    let lang_attr = if is_ts { " lang=\"ts\"" } else { "" };
    format!(
        r##"<!-- [REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD] -->
<script{lang_attr}>
  import {{ HYPERII_DEFENSE_LAYERS, HYPERII_INSTALL_META, WIRE_VERIFICATION_SEQUENCE }} from "./lib/hyperiiBridge";
  let activeLayerId = $state("L1");
  let simStep = $state(0);
  let isSimulating = $state(false);
  const activeLayer = $derived(
    HYPERII_DEFENSE_LAYERS.find((l) => l.id === activeLayerId) ?? HYPERII_DEFENSE_LAYERS[0]
  );
  const progressPct = $derived(Math.round((simStep / WIRE_VERIFICATION_SEQUENCE.length) * 100));
  async function runWireSimulation() {{
    if (isSimulating) return;
    isSimulating = true;
    simStep = 0;
    for (let i = 1; i <= WIRE_VERIFICATION_SEQUENCE.length; i++) {{
      await new Promise((r) => setTimeout(r, 240));
      simStep = i;
      activeLayerId = WIRE_VERIFICATION_SEQUENCE[i - 1].layerId;
    }}
    isSimulating = false;
  }}
</script>
<div class="hii-shell">
  <div class="hii-grid-bg" aria-hidden="true"></div>
  <main class="hii-container">
    <header class="hii-topbar">
      <div class="hii-pill"><span class="hii-dot"></span><span>HYPERII v{{HYPERII_INSTALL_META.hyperiiVersion}} ENGINE READY • HYPERII DYNAMIC DASHBOARD</span></div>
      <span class="hii-version-tag">{{HYPERII_INSTALL_META.sdkPackage}} · {{HYPERII_INSTALL_META.presetName}}</span>
    </header>
    <section class="hii-hero">
      <div class="hii-hero-head">
        <div><h1 class="hii-title">{{HYPERII_INSTALL_META.projectName}}</h1><p class="hii-subtitle">Unified Identity-First, Post-Quantum, Capability-Secured Binary Communication workspace wired to <strong>@hyperii/client</strong>.</p></div>
        <button type="button" class="hii-btn-primary" disabled={{isSimulating}} onclick={{runWireSimulation}}>{{isSimulating ? "Verifying 5-Layer Wire..." : "Simulate Wire Verification"}}</button>
      </div>
      <div class="hii-meta-strip">
        <div class="hii-meta-card"><div class="hii-meta-label">Frontend Stack</div><div class="hii-meta-value">{{HYPERII_INSTALL_META.stackName}}</div></div>
        <div class="hii-meta-card"><div class="hii-meta-label">Styling &amp; Language</div><div class="hii-meta-value">{{HYPERII_INSTALL_META.stylingName}} ({{HYPERII_INSTALL_META.languageName}})</div></div>
        <div class="hii-meta-card"><div class="hii-meta-label">Protocol Baseline</div><div class="hii-meta-value">HyperII v{{HYPERII_INSTALL_META.hyperiiVersion}} GA</div></div>
        <div class="hii-meta-card"><div class="hii-meta-label">Provisioned</div><div class="hii-meta-value">{{HYPERII_INSTALL_META.installedAt}}</div></div>
      </div>
    </section>
    <section class="hii-grid-2">
      <article class="hii-panel">
        <h2 class="hii-panel-title">Five-Layer Defense Explorer</h2>
        <div class="hii-layer-tabs">{{#each HYPERII_DEFENSE_LAYERS as layer}}<button type="button" class={{layer.id === activeLayer.id ? "hii-layer-btn active" : "hii-layer-btn"}} onclick={{() => (activeLayerId = layer.id)}}>{{layer.id}}</button>{{/each}}</div>
        <div class="hii-layer-detail"><div class="hii-layer-head"><strong>{{activeLayer.id}} · {{activeLayer.title}}</strong><span class="hii-badge-code">{{activeLayer.errorCode}}</span></div><p style="margin:6px 0;font-size:13.5px;color:#cbd5e1;">{{activeLayer.summary}}</p></div>
      </article>
      <article class="hii-panel">
        <h2 class="hii-panel-title">Live Wire Diagnostics</h2>
        <div class="hii-progress-track"><div class="hii-progress-fill" style="width: {{progressPct}}%"></div></div>
        <ul class="hii-step-list">{{#each WIRE_VERIFICATION_SEQUENCE as step, i}}<li class={{i < simStep ? "hii-step-row done" : "hii-step-row"}}><span><strong style="color:#38bdf8;margin-right:6px;">{{step.layerId}}</strong>{{step.label}}</span><span class="hii-step-status">{{i < simStep ? `${{step.status}} · ${{step.elapsedUs}}us` : "STANDBY"}}</span></li>{{/each}}</ul>
      </article>
    </section>
  </main>
</div>
"##
    )
}
