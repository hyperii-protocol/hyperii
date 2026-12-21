/**
 * Official HyperII AI Agent Skill installer, verifier & printer for `@hyperii/client`.
 * 100% parity with `crates/hyperii-cli/src/commands/skill.rs` (agentskills.io Open Standard).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export type SkillTarget =
  | "auto"
  | "agents"
  | "claude"
  | "cursor"
  | "codex"
  | "agy"
  | "gemini"
  | "windsurf"
  | "copilot"
  | "openclaw"
  | "all"
  | "none";

const CANONICAL_FILES = [
  "SKILL.md",
  "references/01-architecture-and-decision-guide.md",
  "references/02-rust-server-and-crates-guide.md",
  "references/03-client-wasm-ts-and-frontends.md",
  "references/04-hcs-contracts-and-binary-framing.md",
  "references/05-security-hcap-ccbf-and-l5-ai-agents.md",
  "references/06-hybrid-migration-and-legacy-bridges.md",
  "references/07-error-triage-testing-and-production.md",
  "assets/starter-contract.hcs",
  "assets/rust-service-pattern.rs",
  "assets/ts-client-bridge.ts",
  "assets/ai-agent-l5-guard-pattern.ts",
  "scripts/verify-workspace.mjs",
  "scripts/audit-security-invariants.mjs",
] as const;

const CURSOR_RULE_MDC = `---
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

Load the canonical HyperII Agent Skill at \`.cursor/skills/hyperii/SKILL.md\` (or \`.agents/skills/hyperii/SKILL.md\`) before designing, implementing, or debugging HyperII code.

- Never weaken Layer 1-5 wire checks (\`AEAD_TAG_FAIL\`, \`REPLAY_DROPPED\`, \`FLIP_DEDUPLICATED\`, \`HCAP_HOLDER_MISMATCH\`, \`HCAP_REVOKED_CCBF\`, \`0x05\`, \`0x04\`).
- Preserve \`#![forbid(unsafe_code)]\` across all protocol crates.
- Verify workspaces with \`node .agents/skills/hyperii/scripts/verify-workspace.mjs .\` and \`node .agents/skills/hyperii/scripts/audit-security-invariants.mjs .\`.
`;

const WINDSURF_RULE_MD = `# HyperII v3.0 Agent Rule (Windsurf Adapter)

Before implementing or debugging HyperII v3.0 code, read \`.agents/skills/hyperii/SKILL.md\` and route to the specific reference under \`.agents/skills/hyperii/references/\` matching your task:

- \`01-architecture-and-decision-guide.md\` — Native vs Hybrid vs REST, 1+1+3 wire lifecycle
- \`02-rust-server-and-crates-guide.md\` — 12 Rust crates, \`hyperii::prelude::*\`, handlers & DB wiring
- \`03-client-wasm-ts-and-frontends.md\` — \`@hyperii/client\` WASM/TS + 6 frontend stacks
- \`04-hcs-contracts-and-binary-framing.md\` — \`.hcs\` contracts & \`HES-Aligned v3\`
- \`05-security-hcap-ccbf-and-l5-ai-agents.md\` — \`X-Wing\`, \`FLIP\`, \`HCapTokenV3\`, \`CCBF\`, \`0x05\`/\`0x04\`
- \`06-hybrid-migration-and-legacy-bridges.md\` — REST/Express/Spring Boot bridging
- \`07-error-triage-testing-and-production.md\` — Wire errors, security tests, Docker, CLI parity

Verify changes with \`node .agents/skills/hyperii/scripts/verify-workspace.mjs .\` and \`node .agents/skills/hyperii/scripts/audit-security-invariants.mjs .\`.
`;

const COPILOT_INSTRUCTIONS_MD = `---
applyTo: "**/*.{rs,ts,tsx,js,jsx,vue,svelte,hcs,toml}"
---

# HyperII v3.0 Engineering Instructions (GitHub Copilot Adapter)

Follow the canonical HyperII Agent Skill at \`.github/skills/hyperii/SKILL.md\` (or \`.agents/skills/hyperii/SKILL.md\`):

1. Route to the exact deep reference in \`references/01..07-*.md\` and blueprint in \`assets/*\` matching the task.
2. Never introduce \`unsafe\` code outside \`hyperii-ffi\` or \`hyperii-xdp\`.
3. Never bypass Layer 1 \`X-Wing\`+AEAD, Layer 2 \`FLIP\`/replay window, Layer 3 \`HES-Aligned v3\`/\`CPCP\`, Layer 4 \`HCapTokenV3\`/\`CCBF\`, or Layer 5 \`Tainted<T>\` (\`0x05\`) / Ed25519 Human Enclave (\`0x04\`).
4. Run \`verify-workspace.mjs\` and \`audit-security-invariants.mjs\` before completing workspace edits.
`;

export function parseSkillTarget(raw: string): SkillTarget {
  const norm = raw.trim().toLowerCase();
  if (norm === "antigravity") return "agy";
  const valid: readonly SkillTarget[] = [
    "auto",
    "agents",
    "claude",
    "cursor",
    "codex",
    "agy",
    "gemini",
    "windsurf",
    "copilot",
    "openclaw",
    "all",
    "none",
  ];
  if ((valid as readonly string[]).includes(norm)) {
    return norm as SkillTarget;
  }
  throw new Error(`Invalid skill target '${raw}'. Supported: ${valid.join(", ")}.`);
}

function loadSkillSourceFile(pkgRoot: string, rel: string): string {
  return fs.readFileSync(path.join(pkgRoot, "skills", "hyperii", rel), "utf8");
}

export function plannedSkillFiles(
  pkgRoot: string,
  target: SkillTarget,
  isGlobal = false,
): Array<{ relPath: string; content: string }> {
  if (target === "none") return [];

  const entries: Array<{ relPath: string; content: string }> = [];
  const pushBundle = (prefix: string) => {
    for (const rel of CANONICAL_FILES) {
      entries.push({
        relPath: `${prefix}/${rel}`,
        content: loadSkillSourceFile(pkgRoot, rel),
      });
    }
  };
  const skillMd = loadSkillSourceFile(pkgRoot, "SKILL.md");

  switch (target) {
    case "auto":
    case "agents":
    case "agy":
      pushBundle(".agents/skills/hyperii");
      break;
    case "claude":
      pushBundle(".claude/skills/hyperii");
      break;
    case "gemini":
      pushBundle(".gemini/skills/hyperii");
      break;
    case "codex":
      pushBundle(".agents/skills/hyperii");
      pushBundle(".codex/skills/hyperii");
      break;
    case "openclaw":
      pushBundle(".openclaw/skills/hyperii");
      break;
    case "cursor":
      if (isGlobal) {
        pushBundle(".agents/skills/hyperii");
      } else {
        pushBundle(".cursor/skills/hyperii");
        entries.push({ relPath: ".cursor/rules/hyperii.mdc", content: CURSOR_RULE_MDC });
      }
      break;
    case "copilot":
      pushBundle(".github/skills/hyperii");
      if (!isGlobal) {
        entries.push({
          relPath: ".github/instructions/hyperii.instructions.md",
          content: COPILOT_INSTRUCTIONS_MD,
        });
      }
      break;
    case "windsurf":
      pushBundle(".agents/skills/hyperii");
      if (!isGlobal) {
        entries.push({ relPath: ".windsurf/rules/hyperii.md", content: WINDSURF_RULE_MD });
      }
      break;
    case "all":
      pushBundle(".agents/skills/hyperii");
      entries.push({ relPath: ".claude/skills/hyperii/SKILL.md", content: skillMd });
      entries.push({ relPath: ".codex/skills/hyperii/SKILL.md", content: skillMd });
      entries.push({ relPath: ".gemini/skills/hyperii/SKILL.md", content: skillMd });
      entries.push({ relPath: ".openclaw/skills/hyperii/SKILL.md", content: skillMd });
      if (!isGlobal) {
        entries.push({ relPath: ".cursor/skills/hyperii/SKILL.md", content: skillMd });
        entries.push({ relPath: ".cursor/rules/hyperii.mdc", content: CURSOR_RULE_MDC });
        entries.push({ relPath: ".github/skills/hyperii/SKILL.md", content: skillMd });
        entries.push({
          relPath: ".github/instructions/hyperii.instructions.md",
          content: COPILOT_INSTRUCTIONS_MD,
        });
        entries.push({ relPath: ".windsurf/rules/hyperii.md", content: WINDSURF_RULE_MD });
      }
      break;
  }

  return entries;
}

function normalizeLf(s: string): string {
  return s.replaceAll("\r\n", "\n");
}

export function installSkill(
  pkgRoot: string,
  targetDir: string,
  target: SkillTarget,
  dryRun: boolean,
  force: boolean,
  isGlobal = false,
): string[] {
  if (isGlobal && target === "cursor") {
    console.warn(
      "[warn] Cursor skills are project-scoped (.cursor/skills/hyperii). Installing universal bundle into ~/.agents/skills/hyperii/ instead; omit --global inside a repo to write .cursor/.",
    );
  }

  const entries = plannedSkillFiles(pkgRoot, target, isGlobal);
  if (entries.length === 0) return [];

  if (!force) {
    const conflicts: string[] = [];
    for (const entry of entries) {
      const dest = path.join(targetDir, entry.relPath);
      if (fs.existsSync(dest)) {
        const existing = fs.readFileSync(dest, "utf8");
        if (normalizeLf(existing) !== normalizeLf(entry.content)) {
          conflicts.push(entry.relPath);
        }
      }
    }
    if (conflicts.length > 0) {
      throw new Error(
        `Refusing to overwrite ${conflicts.length} locally modified skill file(s) without --force:\n  - ${conflicts.join("\n  - ")}\nHint: Pass --force to refresh these files.`,
      );
    }
  }

  for (const entry of entries) {
    if (!dryRun) {
      const dest = path.join(targetDir, entry.relPath);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      const normalized = normalizeLf(entry.content);
      const needsWrite =
        !fs.existsSync(dest) || normalizeLf(fs.readFileSync(dest, "utf8")) !== normalized;
      if (needsWrite) {
        fs.writeFileSync(dest, normalized, "utf8");
      }
    }
  }

  return entries.map((e) => e.relPath);
}

export interface SkillCheckResult {
  foundRoot: string | null;
  missingFiles: string[];
  versionOk: boolean;
}

export function checkSkill(baseDir: string, expectedVersion: string): SkillCheckResult {
  const resolved = path.resolve(baseDir);
  const candidates = [
    path.join(resolved, ".agents", "skills", "hyperii"),
    path.join(resolved, ".claude", "skills", "hyperii"),
    path.join(resolved, ".cursor", "skills", "hyperii"),
    path.join(resolved, ".codex", "skills", "hyperii"),
    path.join(resolved, ".gemini", "skills", "hyperii"),
    path.join(resolved, ".github", "skills", "hyperii"),
    path.join(resolved, ".openclaw", "skills", "hyperii"),
  ];
  const foundRoot = candidates.find((p) => fs.existsSync(path.join(p, "SKILL.md"))) ?? null;
  if (!foundRoot) {
    return {
      foundRoot: null,
      missingFiles: [...CANONICAL_FILES],
      versionOk: false,
    };
  }

  const missingFiles = CANONICAL_FILES.filter((rel) => {
    const full = path.join(foundRoot, rel);
    return !fs.existsSync(full) || fs.statSync(full).size === 0;
  });
  const text = normalizeLf(fs.readFileSync(path.join(foundRoot, "SKILL.md"), "utf8"));
  const hasFrontmatter = text.startsWith("---\n") && text.slice(4).includes("\n---\n");
  const versionOk =
    hasFrontmatter &&
    text.includes(`version: "${expectedVersion}"`) &&
    text.includes("name: hyperii");

  return { foundRoot, missingFiles, versionOk };
}

export function printSkillHelp(): void {
  console.log("Usage: npx @hyperii/client skill <subcommand> [options]\n");
  console.log("Manage the official HyperII AI Agent Skill (agentskills.io Open Standard).\n");
  console.log("Subcommands:");
  console.log("  install [--target <target>] [--dir <path>] [--global] [--dry-run] [--force]");
  console.log("                         Install the complete 14-file HyperII Agent Skill offline");
  console.log("                         Targets: auto (default), agents, claude, cursor, codex,");
  console.log("                                  agy, gemini, windsurf, copilot, openclaw, all");
  console.log("  check [--dir <path>] [--global]");
  console.log("                         Verify installed skill integrity & version");
  console.log("  print                  Print canonical SKILL.md to stdout");
  console.log("  -h, --help             Show this help message\n");
  console.log("Examples:");
  console.log("  npx @hyperii/client skill install --target all --dir .");
  console.log("  npx @hyperii/client skill install --target claude --global");
  console.log("  npx @hyperii/client skill check --dir .");
}

export function runSkillCli(
  pkgRoot: string,
  expectedVersion: string,
  args: readonly string[],
): number {
  const sub = args[0] ?? "--help";
  if (sub === "-h" || sub === "--help" || sub === "help") {
    printSkillHelp();
    return 0;
  }
  if (sub === "print") {
    process.stdout.write(loadSkillSourceFile(pkgRoot, "SKILL.md"));
    return 0;
  }
  if (sub === "check") {
    let dir = ".";
    let isGlobal = false;
    for (let i = 1; i < args.length; i++) {
      if (args[i] === "--dir") {
        const v = args[++i];
        if (!v) throw new Error("Missing value after --dir");
        dir = v;
      } else if (args[i] === "--global") {
        isGlobal = true;
      } else if (args[i] === "-h" || args[i] === "--help") {
        printSkillHelp();
        return 0;
      } else {
        throw new Error(`Unknown argument '${args[i]}' for skill check`);
      }
    }
    if (isGlobal) dir = os.homedir();
    const rep = checkSkill(dir, expectedVersion);
    if (rep.foundRoot && rep.missingFiles.length === 0 && rep.versionOk) {
      console.log(
        `[OK] HyperII Agent Skill v${expectedVersion} (14 files) verified at ${rep.foundRoot}`,
      );
      return 0;
    }
    if (rep.foundRoot) {
      console.error(
        `[FAIL] HyperII Agent Skill at ${rep.foundRoot} is incomplete (versionOk=${rep.versionOk}, missing=${rep.missingFiles.join(", ")})`,
      );
      return 1;
    }
    console.error(
      `[FAIL] No HyperII Agent Skill found under ${path.resolve(dir)} (.agents, .claude, .cursor, .codex, .gemini, .github, or .openclaw).`,
    );
    console.error(`       Run: npx @hyperii/client skill install --target auto --dir "${dir}"`);
    return 1;
  }
  if (sub === "install") {
    let target: SkillTarget = "auto";
    let dir = ".";
    let isGlobal = false;
    let dryRun = false;
    let force = false;
    for (let i = 1; i < args.length; i++) {
      if (args[i] === "--target") {
        const v = args[++i];
        if (!v) throw new Error("Missing value after --target");
        target = parseSkillTarget(v);
      } else if (args[i] === "--dir") {
        const v = args[++i];
        if (!v) throw new Error("Missing value after --dir");
        dir = v;
      } else if (args[i] === "--global") {
        isGlobal = true;
      } else if (args[i] === "--dry-run") {
        dryRun = true;
      } else if (args[i] === "--force") {
        force = true;
      } else if (args[i] === "-h" || args[i] === "--help") {
        printSkillHelp();
        return 0;
      } else {
        throw new Error(`Unknown argument '${args[i]}' for skill install`);
      }
    }
    if (isGlobal) dir = os.homedir();
    const files = installSkill(pkgRoot, path.resolve(dir), target, dryRun, force, isGlobal);
    console.log(
      `[@hyperii/client skill] ${dryRun ? "DRY-RUN" : "INSTALLED"} (target=${target}, scope=${isGlobal ? "global" : "project"}, v${expectedVersion}, ${files.length} files in ${path.resolve(dir)}):`,
    );
    for (const f of files) {
      console.log(`  - ${f}`);
    }
    return 0;
  }
  throw new Error(`Unknown skill subcommand '${sub}'. Run 'npx @hyperii/client skill --help'.`);
}
