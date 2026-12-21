#!/usr/bin/env node
/**
 * Official opt-in project scaffolder & AI Agent Skill CLI for `@hyperii/client`.
 * 100% flag, manifest, frontend, dashboard & skill parity with Rust `hyperii-cli`
 * and the Windows C# Smart Installer.
 *
 * Usage:
 *   npx @hyperii/client init [TARGET_DIR] [options]
 *   npx @hyperii/client skill <install|check|print> [options]
 *   npx hyperii-init [TARGET_DIR] [options]
 */

import fs from "node:fs";
import path from "node:path";
import readline from "node:readline/promises";
import { fileURLToPath } from "node:url";

import {
  frontendDisplayName,
  parseFrontendLang,
  parseFrontendStack,
  parseFrontendStyle,
  provisionFrontend,
  styleDisplayName,
  type FrontendLang,
  type FrontendStack,
  type FrontendStyle,
} from "./cli-frontend.js";
import {
  installSkill,
  parseSkillTarget,
  plannedSkillFiles,
  runSkillCli,
  type SkillTarget,
} from "./cli-skill.js";

export type TemplatePreset = "web-app" | "api-service" | "tool-cli" | "ai-agent";
export type SecurityProfile = "standard" | "security-demo";
export type DatabaseOption = "none" | "sqlite" | "postgres" | "mysql" | "mongodb" | "redis";

const VALID_PRESETS: readonly TemplatePreset[] = [
  "web-app",
  "api-service",
  "tool-cli",
  "ai-agent",
];

type TemplateScope = "common" | "backend" | "client" | "web-shell";

interface TemplateDescriptor {
  templateRelPath: string;
  outputRelPath: string;
  scope: TemplateScope;
}

const TEMPLATE_MANIFEST: readonly TemplateDescriptor[] = [
  { templateRelPath: "TEMPLATE_NOTICE.md.tmpl", outputRelPath: "TEMPLATE_NOTICE.md", scope: "common" },
  { templateRelPath: "hyperii.template.json.tmpl", outputRelPath: "hyperii.template.json", scope: "common" },
  { templateRelPath: "AGENTS.md.tmpl", outputRelPath: "AGENTS.md", scope: "common" },
  { templateRelPath: "README.md.tmpl", outputRelPath: "README.md", scope: "common" },
  { templateRelPath: "env.example.tmpl", outputRelPath: ".env.example", scope: "common" },
  { templateRelPath: "gitignore.tmpl", outputRelPath: ".gitignore", scope: "common" },
  { templateRelPath: "contracts/app.hcs.tmpl", outputRelPath: "contracts/app.hcs", scope: "common" },
  { templateRelPath: "backend/Cargo.toml.tmpl", outputRelPath: "backend/Cargo.toml", scope: "backend" },
  { templateRelPath: "backend/src/main.rs.tmpl", outputRelPath: "backend/src/main.rs", scope: "backend" },
  { templateRelPath: "backend/src/handlers.rs.tmpl", outputRelPath: "backend/src/handlers.rs", scope: "backend" },
  { templateRelPath: "client/package.json.tmpl", outputRelPath: "client/package.json", scope: "client" },
  { templateRelPath: "client/tsconfig.json.tmpl", outputRelPath: "client/tsconfig.json", scope: "client" },
  {
    templateRelPath: "client/src/transport/hyperiiAdapter.ts.tmpl",
    outputRelPath: "client/src/transport/hyperiiAdapter.ts",
    scope: "client",
  },
  {
    templateRelPath: "client/src/app/index.ts.tmpl",
    outputRelPath: "client/src/app/index.ts",
    scope: "client",
  },
  { templateRelPath: "client/index.html.tmpl", outputRelPath: "client/index.html", scope: "web-shell" },
];

export interface InitOptions {
  targetDir: string;
  projectName: string;
  preset: TemplatePreset;
  profile?: SecurityProfile;
  includeBackend?: boolean;
  includeClient?: boolean;
  includeDemoMeta?: boolean;
  database?: DatabaseOption;
  frontend?: FrontendStack;
  style?: FrontendStyle;
  lang?: FrontendLang;
  dashboard?: boolean;
  agentSkill?: SkillTarget;
  yes?: boolean;
  dryRun: boolean;
  force: boolean;
}

export interface ScaffoldReport {
  targetDir: string;
  projectName: string;
  preset: TemplatePreset;
  profile: SecurityProfile;
  database: DatabaseOption;
  frontend: FrontendStack;
  style: FrontendStyle;
  lang: FrontendLang;
  dashboardInjected: boolean;
  agentSkill: SkillTarget;
  dryRun: boolean;
  version: string;
  files: string[];
}

function getPackageRoot(): string {
  const thisFile = fileURLToPath(import.meta.url);
  return path.resolve(path.dirname(thisFile), "..");
}

function getPackageVersion(): string {
  const pkgPath = path.join(getPackageRoot(), "package.json");
  const raw = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as { version?: string };
  return raw.version ?? "3.1.0";
}

function defaultIncludesBackend(preset: TemplatePreset): boolean {
  return preset === "web-app" || preset === "api-service" || preset === "ai-agent";
}

function defaultIncludesClient(preset: TemplatePreset): boolean {
  return preset === "web-app" || preset === "tool-cli" || preset === "ai-agent";
}

function parseProfile(raw: string): SecurityProfile {
  const norm = raw.trim().toLowerCase();
  if (norm === "standard") return "standard";
  if (norm === "security-demo" || norm === "full-demo") return "security-demo";
  throw new Error(`Invalid --profile '${raw}'. Supported: standard, security-demo.`);
}

function parseDatabase(raw: string): DatabaseOption {
  const norm = raw.trim().toLowerCase();
  if (norm === "postgresql") return "postgres";
  if (norm === "mariadb") return "mysql";
  if (norm === "mongo") return "mongodb";
  const valid: readonly DatabaseOption[] = ["none", "sqlite", "postgres", "mysql", "mongodb", "redis"];
  if ((valid as readonly string[]).includes(norm)) return norm as DatabaseOption;
  throw new Error(`Invalid --db/--storage '${raw}'. Supported: ${valid.join(", ")}.`);
}

function dbEnvBlock(db: DatabaseOption, slug: string): string | null {
  switch (db) {
    case "none": return null;
    case "sqlite": return `\n# Database configuration (--db sqlite)\nHYPERII_DATABASE=sqlite\nDATABASE_URL=sqlite://./data/${slug}.db\n`;
    case "postgres": return `\n# Database configuration (--db postgres)\nHYPERII_DATABASE=postgres\nDATABASE_URL=postgres://hyperii:change_me_locally@127.0.0.1:5432/${slug}\n`;
    case "mysql": return `\n# Database configuration (--db mysql)\nHYPERII_DATABASE=mysql\nDATABASE_URL=mysql://hyperii:change_me_locally@127.0.0.1:3306/${slug}\n`;
    case "mongodb": return `\n# Database configuration (--db mongodb)\nHYPERII_DATABASE=mongodb\nDATABASE_URL=mongodb://127.0.0.1:27017/${slug}\n`;
    case "redis": return "\n# Storage / cache configuration (--storage redis)\nHYPERII_DATABASE=redis\nREDIS_URL=redis://127.0.0.1:6379/0\n";
  }
}

function buildDatabaseToml(db: DatabaseOption, slug: string, version: string): string {
  const urlHint =
    db === "sqlite" ? `sqlite://./data/${slug}.db`
    : db === "postgres" ? `postgres://hyperii:change_me_locally@127.0.0.1:5432/${slug}`
    : db === "mysql" ? `mysql://hyperii:change_me_locally@127.0.0.1:3306/${slug}`
    : db === "mongodb" ? `mongodb://127.0.0.1:27017/${slug}`
    : "redis://127.0.0.1:6379/0";
  return `# HyperII v${version} Optional Persistence Configuration Stub
# Copy connection credentials into \`.env\` locally (never commit real secrets).

[database]
engine = "${db}"
project = "${slug}"
url_env = "${db === "redis" ? "REDIS_URL" : "DATABASE_URL"}"
example_url = "${urlHint}"
pool_max_connections = 16
flip_idempotency_enforced = true
`;
}

export function validateProjectName(name: string): void {
  const trimmed = name.trim();
  if (!trimmed) {
    throw new Error(
      "Invalid --name: project name cannot be empty. Example: --name my-hyperii-app",
    );
  }
  if (trimmed.includes("..") || trimmed.includes("/") || trimmed.includes("\\")) {
    throw new Error(
      `Invalid --name '${trimmed}': path separators ('/', '\\') and '..' are not allowed. Example: --name my-hyperii-app`,
    );
  }
  if (!/^[A-Za-z0-9 _.-]+$/.test(trimmed) || !/[A-Za-z0-9]/.test(trimmed)) {
    throw new Error(
      `Invalid --name '${trimmed}': use only letters, digits, spaces, '-', '_', or '.'. Example: --name my-hyperii-app`,
    );
  }
}

export function slugifyProjectName(name: string): string {
  const cleaned = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  if (!cleaned) return "hyperii-app";
  return /^[0-9]/.test(cleaned) ? `app-${cleaned}` : cleaned;
}

function currentUtcDate(): string {
  return new Date().toISOString().slice(0, 10);
}

function inferProjectName(targetDir: string): string {
  const base = path.basename(path.resolve(targetDir));
  return base && base !== "." && base !== ".." ? base : "hyperii-starter";
}

function interpolate(content: string, projectName: string, preset: TemplatePreset, version: string, createdDate: string): string {
  const slug = slugifyProjectName(projectName);
  return content
    .replaceAll("{{PROJECT_NAME}}", projectName)
    .replaceAll("{{PROJECT_SLUG}}", slug)
    .replaceAll("{{PRESET}}", preset)
    .replaceAll("{{HYPERII_VERSION}}", version)
    .replaceAll("{{CREATED_DATE}}", createdDate);
}

function targetDirIsNonEmpty(dir: string): boolean {
  return fs.existsSync(dir) && fs.readdirSync(dir).length > 0;
}

export function scaffoldProject(opts: InitOptions): ScaffoldReport {
  validateProjectName(opts.projectName);
  const pkgRoot = getPackageRoot();
  const templateRoot = path.join(pkgRoot, "templates", "universal");
  const version = getPackageVersion();
  const createdDate = currentUtcDate();
  const resolvedTarget = path.resolve(opts.targetDir);
  const slug = slugifyProjectName(opts.projectName);

  const profile: SecurityProfile = opts.profile ?? "standard";
  const includeBackend = opts.includeBackend ?? defaultIncludesBackend(opts.preset);
  const includeClient = opts.includeClient ?? defaultIncludesClient(opts.preset);
  const includeDemoMeta = (opts.includeDemoMeta ?? false) || profile === "security-demo";
  const database: DatabaseOption = opts.database ?? "none";
  const frontend: FrontendStack = opts.frontend ?? "none";
  const style: FrontendStyle = opts.style ?? "tailwind";
  const requestedLang: FrontendLang = opts.lang ?? "ts";
  const effectiveLang: FrontendLang = frontend === "angular" ? "ts" : requestedLang;
  const dashboard = opts.dashboard ?? true;
  const agentSkill: SkillTarget = opts.agentSkill ?? "auto";

  if (frontend === "angular" && requestedLang === "js") {
    console.log("  [notice] Angular requires TypeScript; automatically enforcing --lang ts.");
  }

  const selected = TEMPLATE_MANIFEST.filter((entry) => {
    switch (entry.scope) {
      case "common": return true;
      case "backend": return includeBackend;
      case "client": return includeClient;
      case "web-shell": return includeClient && opts.preset === "web-app";
    }
  });

  if (!opts.force) {
    if (targetDirIsNonEmpty(resolvedTarget)) {
      throw new Error(
        `Refusing to overwrite existing non-empty directory '${resolvedTarget}' without --force. Choose an empty target directory or pass --force.`,
      );
    }
    const conflicts = selected
      .map((e) => e.outputRelPath)
      .filter((rel) => fs.existsSync(path.join(resolvedTarget, rel)));
    if (conflicts.length > 0) {
      throw new Error(
        `Refusing to overwrite ${conflicts.length} existing file(s) in '${resolvedTarget}' without --force:\n  - ${conflicts.join("\n  - ")}`,
      );
    }
  }

  const files: string[] = [];

  for (const entry of selected) {
    const srcPath = path.join(templateRoot, entry.templateRelPath);
    const destPath = path.join(resolvedTarget, entry.outputRelPath);
    if (!opts.dryRun) {
      let rendered = interpolate(fs.readFileSync(srcPath, "utf8"), opts.projectName, opts.preset, version, createdDate).replaceAll("\r\n", "\n");
      if (entry.outputRelPath === ".env.example") {
        const block = dbEnvBlock(database, slug);
        if (block) rendered += block;
        fs.mkdirSync(path.dirname(destPath), { recursive: true });
        fs.writeFileSync(destPath, rendered, "utf8");
        // Also materialize local starter `.env` (gitignored) with matching DB config.
        fs.writeFileSync(path.join(resolvedTarget, ".env"), rendered, "utf8");
      } else {
        fs.mkdirSync(path.dirname(destPath), { recursive: true });
        fs.writeFileSync(destPath, rendered, "utf8");
      }
    }
    files.push(entry.outputRelPath);
    if (entry.outputRelPath === ".env.example") {
      files.push(".env");
    }
  }

  if (database !== "none") {
    const rel = "config/database.example.toml";
    if (!opts.dryRun) {
      const dest = path.join(resolvedTarget, rel);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, buildDatabaseToml(database, slug, version), "utf8");
    }
    files.push(rel);
  }

  if (includeDemoMeta) {
    const rel = "hyperii.defense.profile.json";
    if (!opts.dryRun) {
      const defenseProfile = {
        schema: "hyperii.defense-profile/v3",
        version,
        project: opts.projectName,
        preset: opts.preset,
        profile,
        layers: [
          { id: "L1", name: "Post-Quantum Wire Security", primitives: "X-Wing (ML-KEM-768 + X25519) + ChaCha20-Poly1305 AEAD", overheadBytes: 32, errorCode: "AEAD_TAG_FAIL" },
          { id: "L2", name: "Replay & Idempotency Guard", primitives: "64-packet anti-replay window + BLAKE3 FLIP fenced lease", errorCode: "REPLAY_DROPPED / FLIP_DEDUPLICATED" },
          { id: "L3", name: "Zero-Copy Binary Framing", primitives: "HES-Aligned v3 + 4-Tier CPCP (P0..P3)", errorCode: "HES_ALIGN_ERR" },
          { id: "L4", name: "Capability Authorization", primitives: "HgeiV3 holder-of-key HCapTokenV3 + offline WASM attenuation + 512 B CCBF", errorCode: "HCAP_HOLDER_MISMATCH / HCAP_REVOKED_CCBF" },
          { id: "L5", name: "AI Provenance & Human Enclave", primitives: "Wire Tainted<T> provenance barrier (0x05) + Ed25519 Human Enclave (0x04)", errorCode: "0x05 / 0x04" },
        ],
      };
      fs.writeFileSync(path.join(resolvedTarget, rel), `${JSON.stringify(defenseProfile, null, 2)}\n`, "utf8");
    }
    files.push(rel);
  }

  const manifestRel = "hyperii.install.manifest.json";
  const hasFrontend = frontend !== "none";
  const dashboardInjected = hasFrontend && dashboard;
  if (!opts.dryRun) {
    fs.mkdirSync(resolvedTarget, { recursive: true });
    const manifestObj = {
      installer: "npx-@hyperii/client",
      protocolVersion: version,
      hyperIIVersion: version,
      projectName: opts.projectName,
      projectSlug: slug,
      preset: opts.preset,
      profile,
      securityProfile: profile,
      database,
      frontend,
      hasRustBackend: includeBackend,
      hasClientSdk: includeClient,
      hasSecurityDemoProfile: includeDemoMeta,
      hasFrontend,
      frontendFramework: hasFrontend ? frontendDisplayName(frontend) : null,
      frontendStyling: hasFrontend ? styleDisplayName(style) : null,
      frontendLanguage: hasFrontend ? (effectiveLang === "ts" ? "TypeScript" : "JavaScript") : null,
      dashboardInjected,
      customDashboardInjected: dashboardInjected,
      agentSkillInstalled: agentSkill !== "none",
      agentSkillTarget: agentSkill,
      targetDirectory: resolvedTarget,
      createdAt: `${createdDate}T00:00:00Z`,
      installedAtUtc: `${createdDate}T00:00:00Z`,
    };
    fs.writeFileSync(path.join(resolvedTarget, manifestRel), `${JSON.stringify(manifestObj, null, 2)}\n`, "utf8");
  }
  files.push(manifestRel);

  if (agentSkill !== "none") {
    if (opts.dryRun) {
      files.push(...plannedSkillFiles(pkgRoot, agentSkill).map((e) => e.relPath));
    } else {
      files.push(...installSkill(pkgRoot, resolvedTarget, agentSkill, false, opts.force));
    }
  }

  if (hasFrontend) {
    if (opts.dryRun) {
      files.push(
        `frontend/ (${frontendDisplayName(frontend)}, ${styleDisplayName(style)}, ${effectiveLang === "ts" ? "TypeScript" : "JavaScript"}${dashboard ? ", Dynamic HyperII Dashboard" : ""})`,
      );
    } else {
      provisionFrontend(resolvedTarget, {
        projectName: opts.projectName,
        presetSlug: opts.preset,
        version,
        stack: frontend,
        style,
        lang: effectiveLang,
        injectDashboard: dashboard,
        createdDate,
      });
      files.push(`frontend/ (${frontendDisplayName(frontend)}, ${styleDisplayName(style)}, ${effectiveLang === "ts" ? "TypeScript" : "JavaScript"})`);
    }
  }

  return {
    targetDir: resolvedTarget,
    projectName: opts.projectName,
    preset: opts.preset,
    profile,
    database,
    frontend,
    style,
    lang: effectiveLang,
    dashboardInjected,
    agentSkill,
    dryRun: opts.dryRun,
    version,
    files,
  };
}

export function printHelp(): void {
  const version = getPackageVersion();
  console.log(`HyperII Universal Project Scaffolder & Skill CLI (@hyperii/client v${version})\n`);
  console.log("Usage:");
  console.log("  npx @hyperii/client init [TARGET_DIR] [options]");
  console.log("  npx @hyperii/client skill <install|check|print> [options]");
  console.log("  npx hyperii-init [TARGET_DIR] [options]\n");
  console.log("Init Options (100% Parity with hyperii-cli & Windows GUI Installer):");
  console.log("  --name <slug>              Project display/slug name (defaults to target folder name)");
  console.log("  --preset <preset>          Starter preset: web-app (default) | api-service | tool-cli | ai-agent");
  console.log("  --profile <profile>        Security profile: standard (default) | security-demo");
  console.log("  --components <csv>         Toggle components: backend,client,demo-meta,frontend");
  console.log("  --no-backend               Omit backend/ Rust workspace");
  console.log("  --no-client                Omit standalone client/ TS adapter");
  console.log("  --demo-meta                Emit hyperii.defense.profile.json metadata");
  console.log("  --db, --storage <engine>   Optional DB config: none (default) | sqlite | postgres | mysql | mongodb | redis");
  console.log("  --frontend <stack>         Scaffold frontend/: none (default) | react-vite | nextjs | vue-vite | nuxt3 | angular | svelte-vite");
  console.log("  --style <style>            Frontend styling: tailwind (default) | css | css-modules");
  console.log("  --lang <ts|js>             Frontend language: ts (default) | js (angular enforces ts)");
  console.log("  --dashboard                Inject Dynamic HyperII Dashboard (default when --frontend is set)");
  console.log("  --no-dashboard             Keep framework default landing page");
  console.log("  --with-agent-skill <tgt>   Install AI Agent Skill: auto (default) | agents | claude | cursor | codex | agy | gemini | windsurf | copilot | openclaw | all | none");
  console.log("  -y, --yes                  Non-interactive mode (accept defaults, zero TTY prompts)");
  console.log("  --dry-run                  Preview resolved plan & file list without writing to disk");
  console.log("  --force                    Allow overwriting existing files in TARGET_DIR");
  console.log("  -v, --version              Show CLI / SDK version");
  console.log("  -h, --help                 Show this help message\n");
  console.log("Examples:");
  console.log("  # 1. Interactive setup wizard (TTY terminals)");
  console.log("  npx @hyperii/client init my-app\n");
  console.log("  # 2. Full-stack non-interactive scaffold (CI / AI agents)");
  console.log("  npx @hyperii/client init my-app --name my-app --preset web-app --profile security-demo \\");
  console.log("    --db sqlite --frontend vue-vite --style css --lang ts --dashboard --with-agent-skill all --yes\n");
  console.log("  # 3. Install or verify the official HyperII AI Agent Skill offline");
  console.log("  npx @hyperii/client skill install --target auto --dir . && npx @hyperii/client skill check --dir .");
}

function printNoticeBox(report: ScaffoldReport): void {
  const modeTag = report.dryRun ? "DRY-RUN PREVIEW (no files written)" : "SCAFFOLD COMPLETE";
  console.log("================================================================================");
  console.log(`  HYPERII v${report.version} PROJECT SCAFFOLDER — ${modeTag}`);
  console.log("================================================================================");
  console.log(`  Project   : ${report.projectName}`);
  console.log(`  Preset    : ${report.preset}  |  Profile: ${report.profile}  |  DB: ${report.database}`);
  console.log(`  Frontend  : ${frontendDisplayName(report.frontend)} (${styleDisplayName(report.style)}, ${report.lang}, dashboard=${report.dashboardInjected})`);
  console.log(`  AI Skill  : ${report.agentSkill}`);
  console.log(`  Target    : ${report.targetDir}`);
  console.log("--------------------------------------------------------------------------------");
  console.log(`  Generated Files (${report.files.length}):`);
  for (const rel of report.files) console.log(`    - ${rel}`);
  console.log("--------------------------------------------------------------------------------");
  console.log("  Next Steps:");
  console.log(`    1. cd "${report.targetDir}"`);
  if (report.frontend !== "none") console.log("    2. Launch frontend: cd frontend && npm run dev");
  if (defaultIncludesBackend(report.preset)) console.log("    3. Run backend    : cd backend && cargo run");
  if (report.agentSkill !== "none") console.log("    4. Verify project : node .agents/skills/hyperii/scripts/verify-workspace.mjs .");
  console.log("================================================================================");
}

export type ParsedCliAction =
  | { kind: "help" }
  | { kind: "version" }
  | { kind: "skill"; args: string[] }
  | { kind: "init"; options: InitOptions; hasExplicitConfig: boolean };

export function parseCliArgs(argv: readonly string[]): ParsedCliAction {
  const args = [...argv];
  if (args.length === 0) return { kind: "help" };
  if (args[0] === "-h" || args[0] === "--help" || args[0] === "help") return { kind: "help" };
  if (args[0] === "-v" || args[0] === "--version") return { kind: "version" };
  if (args[0] === "skill") return { kind: "skill", args: args.slice(1) };

  let idx = args[0] === "init" ? 1 : 0;
  let targetDir: string | undefined;
  let projectName: string | undefined;
  let preset: TemplatePreset = "web-app";
  let profile: SecurityProfile = "standard";
  let overrideBackend: boolean | undefined;
  let overrideClient: boolean | undefined;
  let includeDemoMeta = false;
  let database: DatabaseOption = "none";
  let frontend: FrontendStack = "none";
  let style: FrontendStyle = "tailwind";
  let lang: FrontendLang = "ts";
  let dashboard = true;
  let agentSkill: SkillTarget = "auto";
  let yes = false;
  let dryRun = false;
  let force = false;
  let hasExplicitConfig = false;

  while (idx < args.length) {
    const token = args[idx];
    if (token === "-h" || token === "--help") return { kind: "help" };
    if (token === "-v" || token === "--version") return { kind: "version" };
    if (token === "-y" || token === "--yes") {
      yes = true;
    } else if (token === "--dry-run") {
      dryRun = true;
      hasExplicitConfig = true;
    } else if (token === "--force") {
      force = true;
    } else if (token === "--no-backend") {
      overrideBackend = false;
      hasExplicitConfig = true;
    } else if (token === "--no-client") {
      overrideClient = false;
      hasExplicitConfig = true;
    } else if (token === "--demo-meta") {
      includeDemoMeta = true;
      hasExplicitConfig = true;
    } else if (token === "--dashboard") {
      dashboard = true;
      hasExplicitConfig = true;
    } else if (token === "--no-dashboard") {
      dashboard = false;
      hasExplicitConfig = true;
    } else if (token === "--name") {
      const val = args[++idx];
      if (!val || !val.trim()) throw new Error("Missing or empty value after --name");
      validateProjectName(val);
      projectName = val.trim();
      hasExplicitConfig = true;
    } else if (token === "--preset") {
      const val = args[++idx] as TemplatePreset | undefined;
      if (!val || !VALID_PRESETS.includes(val)) {
        throw new Error(`Invalid --preset '${val ?? ""}'. Supported presets: ${VALID_PRESETS.join(", ")}.`);
      }
      preset = val;
      hasExplicitConfig = true;
    } else if (token === "--profile") {
      const val = args[++idx];
      if (!val) throw new Error("Missing value after --profile");
      profile = parseProfile(val);
      hasExplicitConfig = true;
    } else if (token === "--components") {
      const val = args[++idx];
      if (!val) throw new Error("Missing value after --components");
      let wantBe = false;
      let wantCl = false;
      for (const part of val.split(",").map((s) => s.trim().toLowerCase())) {
        if (!part) continue;
        if (part === "backend") wantBe = true;
        else if (part === "client") wantCl = true;
        else if (part === "demo-meta") includeDemoMeta = true;
        else if (part === "frontend") { if (frontend === "none") frontend = "react-vite"; }
        else throw new Error(`Unknown component '${part}' in --components.`);
      }
      overrideBackend = wantBe;
      overrideClient = wantCl;
      hasExplicitConfig = true;
    } else if (token === "--db" || token === "--storage") {
      const val = args[++idx];
      if (!val) throw new Error(`Missing value after ${token}`);
      database = parseDatabase(val);
      hasExplicitConfig = true;
    } else if (token === "--frontend") {
      const val = args[++idx];
      if (!val) throw new Error("Missing value after --frontend");
      frontend = parseFrontendStack(val);
      hasExplicitConfig = true;
    } else if (token === "--style") {
      const val = args[++idx];
      if (!val) throw new Error("Missing value after --style");
      style = parseFrontendStyle(val);
      hasExplicitConfig = true;
    } else if (token === "--lang") {
      const val = args[++idx];
      if (!val) throw new Error("Missing value after --lang");
      lang = parseFrontendLang(val);
      hasExplicitConfig = true;
    } else if (token === "--with-agent-skill") {
      const val = args[++idx];
      if (!val) throw new Error("Missing value after --with-agent-skill");
      agentSkill = parseSkillTarget(val);
      hasExplicitConfig = true;
    } else if (token.startsWith("-")) {
      throw new Error(`Unknown flag '${token}'. Run with --help for usage.`);
    } else {
      if (targetDir !== undefined) throw new Error(`Unexpected extra positional argument '${token}'.`);
      targetDir = token;
      hasExplicitConfig = true;
    }
    idx += 1;
  }

  const finalDir = targetDir ?? (projectName ? slugifyProjectName(projectName) : "hyperii-app");
  return {
    kind: "init",
    hasExplicitConfig,
    options: {
      targetDir: finalDir,
      projectName: projectName ?? inferProjectName(finalDir),
      preset,
      profile,
      includeBackend: overrideBackend,
      includeClient: overrideClient,
      includeDemoMeta,
      database,
      frontend,
      style,
      lang,
      dashboard,
      agentSkill,
      yes,
      dryRun,
      force,
    },
  };
}

async function runInteractiveSurvey(opts: InitOptions): Promise<InitOptions | null> {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const ask = async (label: string, def: string): Promise<string> => {
    const ans = (await rl.question(`  ${label} [${def}]: `)).trim();
    return ans || def;
  };
  try {
    console.log("================================================================================");
    console.log(`  HYPERII v${getPackageVersion()} — INTERACTIVE PROJECT SETUP WIZARD`);
    console.log("================================================================================");
    const name = await ask("1. Project Name", opts.projectName);
    const targetDir = await ask("   Target Directory", slugifyProjectName(name));
    console.log("\n2. What are you building? [1] web-app  [2] api-service  [3] ai-agent  [4] tool-cli");
    const c = await ask("   Select preset (1-4)", "1");
    const preset: TemplatePreset = c === "2" || c === "api-service" ? "api-service" : c === "3" || c === "ai-agent" ? "ai-agent" : c === "4" || c === "tool-cli" ? "tool-cli" : "web-app";
    const profile = parseProfile(await ask("   Security profile (standard / security-demo)", "security-demo"));
    const database = parseDatabase(await ask("\n3. Database config stub (none/sqlite/postgres/mysql/mongodb/redis)", "none"));
    let frontend: FrontendStack = "none";
    let style: FrontendStyle = "tailwind";
    let lang: FrontendLang = "ts";
    let dashboard = true;
    const wantFe = (await ask("\n4. Create a modern frontend/ folder? (y/N)", "n")).toLowerCase();
    if (wantFe === "y" || wantFe === "yes") {
      frontend = parseFrontendStack(await ask("   Framework (react-vite/nextjs/vue-vite/nuxt3/angular/svelte-vite)", "react-vite"));
      style = parseFrontendStyle(await ask("   Styling (tailwind/css/css-modules)", "tailwind"));
      lang = frontend === "angular" ? "ts" : parseFrontendLang(await ask("   Language (ts/js)", "ts"));
      const d = (await ask("   Inject Dynamic HyperII Dashboard? (Y/n)", "y")).toLowerCase();
      dashboard = d !== "n" && d !== "no";
    }
    const agentSkill = parseSkillTarget(await ask("\n5. Install AI Agent Skill? (auto/all/claude/cursor/none)", "auto"));
    const ok = (await ask("\nProceed with installation? (Y/n)", "y")).toLowerCase();
    if (ok === "n" || ok === "no") return null;
    return { ...opts, projectName: name, targetDir, preset, profile, database, frontend, style, lang, dashboard, agentSkill };
  } finally {
    rl.close();
  }
}

export async function runCliAsync(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  try {
    const action = parseCliArgs(argv);
    if (action.kind === "help") {
      printHelp();
      return 0;
    }
    if (action.kind === "version") {
      console.log(`@hyperii/client v${getPackageVersion()}`);
      return 0;
    }
    if (action.kind === "skill") {
      return runSkillCli(getPackageRoot(), getPackageVersion(), action.args);
    }

    let opts = action.options;
    const isCi = process.env.CI === "true" || process.env.CI === "1";
    const isTty = Boolean(process.stdin.isTTY && process.stdout.isTTY);
    if (!opts.yes && !action.hasExplicitConfig && isTty && !isCi) {
      const updated = await runInteractiveSurvey(opts);
      if (!updated) {
        console.log("[@hyperii/client init] Cancelled.");
        return 0;
      }
      opts = updated;
    }

    const report = scaffoldProject(opts);
    printNoticeBox(report);
    return 0;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`[@hyperii/client] Error: ${msg}`);
    return 1;
  }
}

export function runCli(argv: readonly string[] = process.argv.slice(2)): number {
  try {
    const action = parseCliArgs(argv);
    if (action.kind === "help") { printHelp(); return 0; }
    if (action.kind === "version") { console.log(`@hyperii/client v${getPackageVersion()}`); return 0; }
    if (action.kind === "skill") return runSkillCli(getPackageRoot(), getPackageVersion(), action.args);
    const report = scaffoldProject(action.options);
    printNoticeBox(report);
    return 0;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`[@hyperii/client] Error: ${msg}`);
    return 1;
  }
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectExecution) {
  runCliAsync(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
