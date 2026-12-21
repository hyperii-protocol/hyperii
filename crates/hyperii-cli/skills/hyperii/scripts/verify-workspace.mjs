#!/usr/bin/env node
/**
 * Zero-dependency deterministic workspace verifier for HyperII v3.0 projects.
 *
 * Usage:
 *   node .agents/skills/hyperii/scripts/verify-workspace.mjs [project-dir] [--json]
 *
 * Exits 0 if all applicable checks pass, 1 on any failure.
 */

import fs from "node:fs";
import path from "node:path";

const rawArgs = process.argv.slice(2);
const jsonOnly = rawArgs.includes("--json");
const dirArg = rawArgs.find((a) => !a.startsWith("-"));
const targetDir = path.resolve(dirArg ?? process.cwd());
const checks = [];

const IGNORED_DIRS = new Set([
  "node_modules",
  "target",
  "dist",
  ".git",
  ".next",
  ".nuxt",
  ".angular",
  ".svelte-kit",
  ".agents",
  ".claude",
  ".gemini",
  ".cursor",
  ".codex",
  ".windsurf",
  ".openclaw",
  ".github",
]);

const TEXT_EXTENSIONS = new Set([
  ".rs",
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".vue",
  ".svelte",
  ".html",
  ".css",
  ".scss",
  ".json",
  ".toml",
  ".md",
  ".hcs",
  ".env",
  ".example",
  ".yaml",
  ".yml",
]);

function record(name, pass, detail, fixHint = null) {
  checks.push({ name, pass, detail, ...(fixHint && !pass ? { fixHint } : {}) });
  if (!jsonOnly) {
    const badge = pass ? "PASS" : "FAIL";
    console.log(`[${badge}] ${name}: ${detail}`);
    if (!pass && fixHint) console.log(`       Fix: ${fixHint}`);
  }
}

function fileText(relPath) {
  const full = path.join(targetDir, relPath);
  if (!fs.existsSync(full)) return null;
  return fs.readFileSync(full, "utf8");
}

function findUnreplacedPlaceholders(content) {
  const matches = content.match(
    /\{\{(PROJECT_NAME|PROJECT_SLUG|PRESET|HYPERII_VERSION|CREATED_DATE)\}\}/g,
  );
  return matches ?? [];
}

function scanWorkspaceForPlaceholders(rootDir) {
  const leaks = [];
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        walk(path.join(dir, entry.name));
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (!TEXT_EXTENSIONS.has(ext) && !entry.name.startsWith(".env")) continue;
        const full = path.join(dir, entry.name);
        const rel = path.relative(rootDir, full).replaceAll("\\", "/");
        try {
          const stat = fs.statSync(full);
          if (stat.size > 1024 * 1024) continue;
          const text = fs.readFileSync(full, "utf8");
          const found = findUnreplacedPlaceholders(text);
          if (found.length > 0) {
            leaks.push(`${rel} (${[...new Set(found)].join(", ")})`);
          }
        } catch {
          // ignore transient files
        }
      }
    }
  }
  walk(rootDir);
  return leaks;
}

function emitSummary() {
  const allPassed = checks.every((c) => c.pass);
  const summary = {
    ok: allPassed,
    tool: "verify-workspace",
    targetDir,
    passedCount: checks.filter((c) => c.pass).length,
    totalChecks: checks.length,
    checks,
  };
  console.log(JSON.stringify(summary, null, 2));
  process.exit(allPassed ? 0 : 1);
}

// 1. Directory exists
if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
  record(
    "workspace-dir",
    false,
    `Target directory does not exist: ${targetDir}`,
    "Pass a valid scaffolded HyperII project path.",
  );
  emitSummary();
}
record("workspace-dir", true, targetDir);

// 2. hyperii.install.manifest.json validity
const manifestRaw = fileText("hyperii.install.manifest.json");
let manifest = null;
if (!manifestRaw) {
  record(
    "install-manifest",
    false,
    "Missing hyperii.install.manifest.json",
    "Scaffold the project with `hyperii init` or `npx @hyperii/client init`.",
  );
} else {
  try {
    manifest = JSON.parse(manifestRaw);
    const hasCoreFields =
      typeof manifest.projectName === "string" &&
      manifest.projectName.length > 0 &&
      typeof (manifest.protocolVersion ?? manifest.hyperIIVersion) === "string" &&
      typeof manifest.preset === "string";
    record(
      "install-manifest",
      hasCoreFields,
      hasCoreFields
        ? `Valid manifest (project=${manifest.projectName}, preset=${manifest.preset}, db=${manifest.database ?? "none"}, installer=${manifest.installer ?? "unknown"})`
        : "Manifest JSON missing required projectName/protocolVersion/preset fields",
      "Ensure hyperii.install.manifest.json contains projectName, protocolVersion, and preset.",
    );
  } catch (err) {
    record(
      "install-manifest",
      false,
      `Invalid JSON in hyperii.install.manifest.json: ${err instanceof Error ? err.message : String(err)}`,
      "Fix syntax errors in hyperii.install.manifest.json so it parses as valid JSON.",
    );
  }
}

// 3. contracts/app.hcs (or contracts/*.hcs) presence & basic syntax check
let hcsRel = "contracts/app.hcs";
let hcsRaw = fileText(hcsRel);
if (hcsRaw === null && fs.existsSync(path.join(targetDir, "contracts"))) {
  const alt = fs
    .readdirSync(path.join(targetDir, "contracts"))
    .find((f) => f.endsWith(".hcs"));
  if (alt) {
    hcsRel = `contracts/${alt}`;
    hcsRaw = fileText(hcsRel);
  }
}
if (!hcsRaw) {
  record(
    "hcs-contract",
    false,
    "Missing .hcs contract file (expected contracts/app.hcs)",
    "Restore contracts/app.hcs from `assets/starter-contract.hcs` and run `hyperii contract lint`.",
  );
} else {
  const isStarterFormat =
    /\bservice\s+[a-zA-Z0-9_-]+\s+v3\.0\s*\{/.test(hcsRaw) &&
    /\bop\s+[a-zA-Z0-9_]+\s*\(\s*op_id\s*=\s*\d+\s*\)/.test(hcsRaw);
  const isNormativeFormat =
    /\bcontract\s+[a-zA-Z0-9_.-]+\s+@version\("3\./.test(hcsRaw) &&
    /\bentity\s+[a-zA-Z0-9_]+\s*\{/.test(hcsRaw);
  const unreplaced = findUnreplacedPlaceholders(hcsRaw).length;
  const ok = (isStarterFormat || isNormativeFormat) && unreplaced === 0;
  record(
    "hcs-contract",
    ok,
    ok
      ? `Valid v3.0 ${isNormativeFormat ? "normative contract" : "service"} declarations in ${hcsRel}`
      : `Invalid ${hcsRel} (isNormativeFormat=${isNormativeFormat}, isStarterFormat=${isStarterFormat}, unreplaced=${unreplaced})`,
    "Declare either normative `contract <id> @version(\"3.0.0\") ... entity <Name> { ... }` or starter `service <Name> v3.0 { op <name>(op_id = 1) { ... } }`.",
  );
}

// 4. .env.example & .env hygiene & database consistency
const envExample = fileText(".env.example");
const envLocal = fileText(".env");
if (!envExample) {
  record(
    "env-config",
    false,
    "Missing .env.example",
    "Add `.env.example` with non-secret placeholder keys (never commit real `.env` secrets).",
  );
} else {
  const unreplaced =
    findUnreplacedPlaceholders(envExample).length +
    (envLocal ? findUnreplacedPlaceholders(envLocal).length : 0);
  const hasProject = /HYPERII_PROJECT_NAME=/.test(envExample);
  const dbSetting = manifest?.database;
  const dbNeeded = Boolean(dbSetting && dbSetting !== "none");
  const exampleDbOk = !dbNeeded || /DATABASE_URL=|REDIS_URL=/.test(envExample);
  const localDbOk = !envLocal || !dbNeeded || /DATABASE_URL=|REDIS_URL=/.test(envLocal);
  const ok = unreplaced === 0 && hasProject && exampleDbOk && localDbOk;
  record(
    "env-config",
    ok,
    ok
      ? `Clean .env.example${envLocal ? " + .env" : ""} (db=${dbSetting ?? "none"})`
      : `Env config check failed (hasProject=${hasProject}, exampleDbOk=${exampleDbOk}, localDbOk=${localDbOk}, unreplaced=${unreplaced})`,
    "Ensure `.env.example` and `.env` contain `HYPERII_PROJECT_NAME` and matching `DATABASE_URL`/`REDIS_URL`.",
  );
}

// 5. Recursive unreplaced template placeholder scan across workspace + frontend/
const leaks = scanWorkspaceForPlaceholders(targetDir);
record(
  "placeholder-scan",
  leaks.length === 0,
  leaks.length === 0
    ? "Zero unreplaced {{PROJECT_*}} / {{HYPERII_*}} placeholders across workspace"
    : `Unreplaced placeholder(s) detected in: ${leaks.join("; ")}`,
  "Replace all remaining `{{PROJECT_*}}` / `{{HYPERII_*}}` tokens in the listed files.",
);

// 6. Rust backend Cargo.toml check (if backend/ exists)
const backendCargo = fileText("backend/Cargo.toml");
if (backendCargo !== null) {
  const hasHyperiiDep = /\bhyperii\b/.test(backendCargo);
  const mainRs = fileText("backend/src/main.rs") ?? "";
  const forbidsUnsafe = mainRs.includes("#![forbid(unsafe_code)]");
  const ok = hasHyperiiDep && forbidsUnsafe;
  record(
    "rust-backend",
    ok,
    ok
      ? "backend/Cargo.toml wires hyperii and backend/src/main.rs enforces #![forbid(unsafe_code)]"
      : `Backend check failed (hasHyperiiDep=${hasHyperiiDep}, forbidsUnsafe=${forbidsUnsafe})`,
    "Add `hyperii = \"3.1.0\"` to backend/Cargo.toml and `#![forbid(unsafe_code)]` at top of backend/src/main.rs.",
  );
}

// 7. Frontend package.json & @hyperii/client wiring check (if frontend/ exists)
const frontendPkgRaw = fileText("frontend/package.json");
if (frontendPkgRaw !== null) {
  try {
    const pkg = JSON.parse(frontendPkgRaw);
    const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
    const hasSdk = typeof deps["@hyperii/client"] === "string";
    const bridgeCandidates = [
      "frontend/src/lib/hyperiiBridge.ts",
      "frontend/src/lib/hyperiiBridge.js",
      "frontend/app/lib/hyperiiBridge.ts",
      "frontend/lib/hyperiiBridge.ts",
    ];
    const foundBridge = bridgeCandidates.find((rel) => fileText(rel) !== null);
    record(
      "frontend-wiring",
      hasSdk,
      hasSdk
        ? `frontend/package.json wires @hyperii/client@${deps["@hyperii/client"]}${foundBridge ? ` + ${foundBridge}` : ""}`
        : "Missing required '@hyperii/client' dependency in frontend/package.json",
      "Run `npm install @hyperii/client` inside frontend/.",
    );
  } catch (err) {
    record(
      "frontend-wiring",
      false,
      `Invalid frontend/package.json: ${err instanceof Error ? err.message : String(err)}`,
      "Fix JSON syntax errors in frontend/package.json.",
    );
  }
}

// 8. Standalone client/ package.json check (if client/ exists)
const clientPkgRaw = fileText("client/package.json");
if (clientPkgRaw !== null) {
  try {
    const pkg = JSON.parse(clientPkgRaw);
    const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
    const hasSdk = typeof deps["@hyperii/client"] === "string";
    record(
      "client-sdk",
      hasSdk,
      hasSdk
        ? `client/package.json wires @hyperii/client@${deps["@hyperii/client"]}`
        : "Missing required '@hyperii/client' dependency in client/package.json",
      "Run `npm install @hyperii/client` inside client/.",
    );
  } catch (err) {
    record(
      "client-sdk",
      false,
      `Invalid client/package.json: ${err instanceof Error ? err.message : String(err)}`,
      "Fix JSON syntax errors in client/package.json.",
    );
  }
}

emitSummary();
