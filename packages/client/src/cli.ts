#!/usr/bin/env node
/**
 * Official opt-in project scaffolder for `@hyperii/client`.
 *
 * Usage:
 *   npx @hyperii/client init [TARGET_DIR] [--name <app-name>] [--preset web-app|api-service|tool-cli|ai-agent] [--dry-run] [--force]
 *   npx hyperii-init [TARGET_DIR] [options]
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export type TemplatePreset = "web-app" | "api-service" | "tool-cli" | "ai-agent";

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
  dryRun: boolean;
  force: boolean;
}

export interface ScaffoldReport {
  targetDir: string;
  projectName: string;
  preset: TemplatePreset;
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
  return raw.version ?? "3.0.0-rc.1";
}

function includesBackend(preset: TemplatePreset): boolean {
  return preset === "web-app" || preset === "api-service" || preset === "ai-agent";
}

function includesClient(preset: TemplatePreset): boolean {
  return preset === "web-app" || preset === "tool-cli" || preset === "ai-agent";
}

function shouldInclude(scope: TemplateScope, preset: TemplatePreset): boolean {
  switch (scope) {
    case "common":
      return true;
    case "backend":
      return includesBackend(preset);
    case "client":
      return includesClient(preset);
    case "web-shell":
      return preset === "web-app";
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

function interpolate(content: string, opts: InitOptions, version: string, createdDate: string): string {
  const slug = slugifyProjectName(opts.projectName);
  return content
    .replaceAll("{{PROJECT_NAME}}", opts.projectName)
    .replaceAll("{{PROJECT_SLUG}}", slug)
    .replaceAll("{{PRESET}}", opts.preset)
    .replaceAll("{{HYPERII_VERSION}}", version)
    .replaceAll("{{CREATED_DATE}}", createdDate);
}

export function scaffoldProject(opts: InitOptions): ScaffoldReport {
  const pkgRoot = getPackageRoot();
  const templateRoot = path.join(pkgRoot, "templates", "universal");
  const version = getPackageVersion();
  const createdDate = currentUtcDate();
  const resolvedTarget = path.resolve(opts.targetDir);

  const selected = TEMPLATE_MANIFEST.filter((entry) => shouldInclude(entry.scope, opts.preset));

  // Atomic overwrite preflight check before modifying disk
  if (!opts.force) {
    const conflicts: string[] = [];
    for (const entry of selected) {
      const destPath = path.join(resolvedTarget, entry.outputRelPath);
      if (fs.existsSync(destPath)) {
        conflicts.push(entry.outputRelPath);
      }
    }
    if (conflicts.length > 0) {
      throw new Error(
        `Refusing to overwrite ${conflicts.length} existing file(s) in '${resolvedTarget}' without --force:\n  - ${conflicts.join("\n  - ")}\nRe-run with --force to overwrite or choose an empty target directory.`,
      );
    }
  }

  const files: string[] = [];
  for (const entry of selected) {
    const srcPath = path.join(templateRoot, entry.templateRelPath);
    const destPath = path.join(resolvedTarget, entry.outputRelPath);

    if (!opts.dryRun) {
      const raw = fs.readFileSync(srcPath, "utf8");
      const rendered = interpolate(raw, opts, version, createdDate);
      fs.mkdirSync(path.dirname(destPath), { recursive: true });
      fs.writeFileSync(destPath, rendered, "utf8");
    }
    files.push(entry.outputRelPath);
  }

  return {
    targetDir: resolvedTarget,
    projectName: opts.projectName,
    preset: opts.preset,
    dryRun: opts.dryRun,
    version,
    files,
  };
}

export function printHelp(): void {
  const version = getPackageVersion();
  console.log(`HyperII Universal Project Scaffolder (@hyperii/client v${version})\n`);
  console.log("Usage:");
  console.log("  npx @hyperii/client init [TARGET_DIR] [options]");
  console.log("  npx hyperii-init [TARGET_DIR] [options]\n");
  console.log("Options:");
  console.log("  --name <app-name>        Project display name (defaults to target folder name)");
  console.log("  --preset <preset>        Starter preset (default: web-app)");
  console.log("                             web-app     : Rust backend + WASM/TS adapter + HTML shell + .hcs");
  console.log("                             api-service : Headless Rust backend + .hcs contract");
  console.log("                             tool-cli    : Client-side TS/WASM tool + .hcs contract");
  console.log("                             ai-agent    : Rust + TS/WASM with Layer 5 0x05/0x04 hooks");
  console.log("  --dry-run                Preview files to be created without writing to disk");
  console.log("  --force                  Allow overwriting existing files in TARGET_DIR");
  console.log("  -v, --version            Show CLI / SDK version");
  console.log("  -h, --help               Show this help message");
}

function printNoticeBox(report: ScaffoldReport): void {
  const modeTag = report.dryRun ? "DRY-RUN PREVIEW (no files written)" : "SCAFFOLD COMPLETE";
  console.log("================================================================================");
  console.log(`  HYPERII UNIVERSAL STARTER TEMPLATE — ${modeTag}`);
  console.log("================================================================================");
  console.log("  NOTICE: These files are a CUSTOMIZABLE STARTER TEMPLATE ONLY — not a rigid");
  console.log("          framework. Keep [HYPERII-CORE] wire-safety blocks intact, customize");
  console.log("          [CUSTOMIZE HERE] handlers/contracts, and replace [REPLACE FREELY]");
  console.log("          demo shells with React, Next.js, Vue, Tauri, or any stack you prefer.");
  console.log("--------------------------------------------------------------------------------");
  console.log(`  Project : ${report.projectName}`);
  console.log(`  Preset  : ${report.preset}`);
  console.log(`  Target  : ${report.targetDir}`);
  console.log(`  Version : HyperII ${report.version}`);
  console.log("--------------------------------------------------------------------------------");
  console.log(`  Generated File Tree (${report.files.length} files):`);
  for (const rel of report.files) {
    console.log(`    - ${rel}`);
  }
  console.log("--------------------------------------------------------------------------------");
  console.log("  Next Steps:");
  console.log(`    1. cd "${report.targetDir}"`);
  console.log("    2. Read TEMPLATE_NOTICE.md & AGENTS.md for boundaries and safe upgrades.");
  if (includesClient(report.preset)) {
    console.log("    3. Run client : cd client && npm install && npm run build && npm start");
  } else {
    console.log("    3. Run backend: cd backend && cargo run");
  }
  console.log("================================================================================");
}

export type ParsedCliAction =
  | { kind: "help" }
  | { kind: "version" }
  | { kind: "init"; options: InitOptions };

export function parseCliArgs(argv: readonly string[]): ParsedCliAction {
  const args = [...argv];
  if (args.length === 0) {
    return { kind: "help" };
  }

  let idx = 0;
  if (args[0] === "-h" || args[0] === "--help" || args[0] === "help") {
    return { kind: "help" };
  }
  if (args[0] === "-v" || args[0] === "--version") {
    return { kind: "version" };
  }
  if (args[0] === "init") {
    idx = 1;
  }

  let targetDir: string | undefined;
  let projectName: string | undefined;
  let preset: TemplatePreset = "web-app";
  let dryRun = false;
  let force = false;

  while (idx < args.length) {
    const token = args[idx];
    if (token === "-h" || token === "--help") {
      return { kind: "help" };
    }
    if (token === "-v" || token === "--version") {
      return { kind: "version" };
    }
    if (token === "--dry-run") {
      dryRun = true;
    } else if (token === "--force") {
      force = true;
    } else if (token === "--name") {
      idx += 1;
      const val = args[idx];
      if (!val || !val.trim()) {
        throw new Error("Missing or empty value after --name");
      }
      projectName = val.trim();
    } else if (token === "--preset") {
      idx += 1;
      const val = args[idx] as TemplatePreset | undefined;
      if (!val || !VALID_PRESETS.includes(val)) {
        throw new Error(
          `Invalid preset '${val ?? ""}'. Supported presets: ${VALID_PRESETS.join(", ")}.`,
        );
      }
      preset = val;
    } else if (token.startsWith("-")) {
      throw new Error(`Unknown flag '${token}'. Run with --help for usage.`);
    } else {
      if (targetDir !== undefined) {
        throw new Error(`Unexpected extra positional argument '${token}'.`);
      }
      targetDir = token;
    }
    idx += 1;
  }

  const finalDir = targetDir ?? "hyperii-app";
  return {
    kind: "init",
    options: {
      targetDir: finalDir,
      projectName: projectName ?? inferProjectName(finalDir),
      preset,
      dryRun,
      force,
    },
  };
}

export function runCli(argv: readonly string[] = process.argv.slice(2)): number {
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
    const report = scaffoldProject(action.options);
    printNoticeBox(report);
    return 0;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`[@hyperii/client init] Error: ${msg}`);
    return 1;
  }
}

// Execute when invoked directly as a CLI script
const isDirectExecution =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectExecution) {
  process.exitCode = runCli(process.argv.slice(2));
}
