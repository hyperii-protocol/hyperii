import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { scaffoldProject, type TemplatePreset } from "../src/cli.js";
import { checkSkill, installSkill } from "../src/cli-skill.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLIENT_ROOT = path.resolve(THIS_DIR, "..");
const REPO_ROOT = path.resolve(CLIENT_ROOT, "..", "..");

function listFilesRecursive(root: string, base = root): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const full = path.join(root, entry.name);
    if (entry.isDirectory()) {
      out.push(...listFilesRecursive(full, base));
    } else {
      out.push(path.relative(base, full).replaceAll("\\", "/"));
    }
  }
  return out.sort();
}

function isStaticSkillFile(rel: string): boolean {
  return (
    rel.startsWith(".agents/") ||
    rel.startsWith(".claude/") ||
    rel.startsWith(".codex/") ||
    rel.startsWith(".gemini/") ||
    rel.startsWith(".cursor/") ||
    rel.startsWith(".windsurf/") ||
    rel.startsWith(".openclaw/") ||
    rel.startsWith(".github/")
  );
}

describe("@hyperii/client universal starter scaffolder & skill parity", () => {
  it("scaffolds all 4 presets with manifest, profile, database, agent skills, and zero placeholders", () => {
    const presets: TemplatePreset[] = ["web-app", "api-service", "tool-cli", "ai-agent"];

    for (const preset of presets) {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), `hyperii-npm-init-${preset}-`));
      try {
        const report = scaffoldProject({
          targetDir: dir,
          projectName: `Starter ${preset}`,
          preset,
          profile: "security-demo",
          database: "sqlite",
          agentSkill: "all",
          yes: true,
          dryRun: false,
          force: false,
        });

        expect(fs.existsSync(path.join(dir, "TEMPLATE_NOTICE.md"))).toBe(true);
        expect(fs.existsSync(path.join(dir, "AGENTS.md"))).toBe(true);
        expect(fs.existsSync(path.join(dir, "hyperii.template.json"))).toBe(true);
        expect(fs.existsSync(path.join(dir, "hyperii.install.manifest.json"))).toBe(true);
        expect(fs.existsSync(path.join(dir, "hyperii.defense.profile.json"))).toBe(true);
        expect(fs.existsSync(path.join(dir, "config/database.example.toml"))).toBe(true);
        expect(fs.existsSync(path.join(dir, "contracts/app.hcs"))).toBe(true);

        // Multi-agent skill adapters
        expect(fs.existsSync(path.join(dir, ".agents/skills/hyperii/SKILL.md"))).toBe(true);
        expect(fs.existsSync(path.join(dir, ".claude/skills/hyperii/SKILL.md"))).toBe(true);
        expect(fs.existsSync(path.join(dir, ".codex/skills/hyperii/SKILL.md"))).toBe(true);
        expect(fs.existsSync(path.join(dir, ".cursor/skills/hyperii/SKILL.md"))).toBe(true);
        expect(fs.existsSync(path.join(dir, ".gemini/skills/hyperii/SKILL.md"))).toBe(true);
        expect(fs.existsSync(path.join(dir, ".github/skills/hyperii/SKILL.md"))).toBe(true);
        expect(fs.existsSync(path.join(dir, ".openclaw/skills/hyperii/SKILL.md"))).toBe(true);
        expect(fs.existsSync(path.join(dir, ".cursor/rules/hyperii.mdc"))).toBe(true);
        expect(fs.existsSync(path.join(dir, ".windsurf/rules/hyperii.md"))).toBe(true);
        expect(fs.existsSync(path.join(dir, ".github/instructions/hyperii.instructions.md"))).toBe(
          true,
        );

        const skillCheck = checkSkill(dir, report.version);
        expect(skillCheck.foundRoot).not.toBeNull();
        expect(skillCheck.missingFiles).toEqual([]);
        expect(skillCheck.versionOk).toBe(true);

        const manifest = JSON.parse(
          fs.readFileSync(path.join(dir, "hyperii.install.manifest.json"), "utf8"),
        ) as Record<string, unknown>;
        expect(manifest.installer).toBe("npx-@hyperii/client");
        expect(manifest.preset).toBe(preset);
        expect(manifest.profile).toBe("security-demo");
        expect(manifest.database).toBe("sqlite");

        expect(fs.existsSync(path.join(dir, "backend/Cargo.toml"))).toBe(preset !== "tool-cli");
        expect(fs.existsSync(path.join(dir, "client/package.json"))).toBe(preset !== "api-service");
        expect(fs.existsSync(path.join(dir, "client/index.html"))).toBe(preset === "web-app");

        for (const rel of report.files) {
          if (isStaticSkillFile(rel)) continue;
          const content = fs.readFileSync(path.join(dir, rel), "utf8");
          expect(content.includes("{{PROJECT_"), `Unreplaced placeholder in ${rel}`).toBe(false);
        }
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it("supports --dry-run without creating any files on disk", () => {
    const dir = path.join(os.tmpdir(), `hyperii-npm-dryrun-${Date.now()}`);
    const report = scaffoldProject({
      targetDir: dir,
      projectName: "DryRunClient",
      preset: "web-app",
      database: "postgres",
      frontend: "react-vite",
      style: "tailwind",
      lang: "ts",
      dashboard: true,
      agentSkill: "all",
      yes: true,
      dryRun: true,
      force: false,
    });
    expect(report.files.length).toBeGreaterThan(20);
    expect(fs.existsSync(dir)).toBe(false);
  });

  it("automatically enforces TypeScript when --frontend angular is selected", () => {
    const dir = path.join(os.tmpdir(), `hyperii-npm-ng-${Date.now()}`);
    const report = scaffoldProject({
      targetDir: dir,
      projectName: "AngularApp",
      preset: "web-app",
      frontend: "angular",
      lang: "js",
      yes: true,
      dryRun: true,
      force: false,
    });
    expect(report.lang).toBe("ts");
    expect(fs.existsSync(dir)).toBe(false);
  });

  it("refuses to overwrite existing files unless --force is passed", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hyperii-npm-overwrite-"));
    try {
      const opts = {
        targetDir: dir,
        projectName: "GuardClient",
        preset: "tool-cli" as const,
        yes: true,
        dryRun: false,
        force: false,
      };
      scaffoldProject(opts);
      expect(() => scaffoldProject(opts)).toThrow(/Refusing to overwrite/);
      expect(() => scaffoldProject({ ...opts, force: true })).not.toThrow();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps packages/client/templates/universal 100% in sync with crates/hyperii-cli/templates/universal", () => {
    const rustTemplates = path.join(REPO_ROOT, "crates", "hyperii-cli", "templates", "universal");
    const npmTemplates = path.join(CLIENT_ROOT, "templates", "universal");

    const rustFiles = listFilesRecursive(rustTemplates);
    const npmFiles = listFilesRecursive(npmTemplates);
    expect(npmFiles).toEqual(rustFiles);

    for (const rel of rustFiles) {
      const rustText = fs
        .readFileSync(path.join(rustTemplates, rel), "utf8")
        .replaceAll("\r\n", "\n");
      const npmText = fs
        .readFileSync(path.join(npmTemplates, rel), "utf8")
        .replaceAll("\r\n", "\n");
      expect(npmText, `Template mismatch in ${rel}`).toBe(rustText);
    }
  });

  it("rejects invalid project names and path traversal without creating files", () => {
    for (const bad of ["", "   ", "Bad Name!!!", "../escape", "a/b", "a\\b", "---"]) {
      const dir = path.join(os.tmpdir(), `hyperii-npm-badname-${Date.now()}-${Math.random().toString(16).slice(2)}`);
      expect(() =>
        scaffoldProject({
          targetDir: dir,
          projectName: bad,
          preset: "tool-cli",
          yes: true,
          dryRun: false,
          force: false,
        }),
      ).toThrow(/Invalid --name/);
      expect(fs.existsSync(dir)).toBe(false);
    }
  });

  it("supports idempotent repeated skill install and detects corrupted SKILL.md", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hyperii-npm-skill-idem-"));
    try {
      const first = installSkill(CLIENT_ROOT, dir, "all", false, false);
      expect(first.length).toBeGreaterThanOrEqual(11);
      // Repeated identical install without --force must succeed cleanly
      expect(() => installSkill(CLIENT_ROOT, dir, "all", false, false)).not.toThrow();
      const ok = checkSkill(dir, "3.1.0");
      expect(ok.foundRoot).not.toBeNull();
      expect(ok.missingFiles).toEqual([]);
      expect(ok.versionOk).toBe(true);

      // Corrupt SKILL.md -> checkSkill must flag failure
      fs.writeFileSync(path.join(dir, ".agents/skills/hyperii/SKILL.md"), "corrupted", "utf8");
      const bad = checkSkill(dir, "3.1.0");
      expect(bad.versionOk).toBe(false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps skills/hyperii, .agents/skills/hyperii, crates/hyperii-cli/skills/hyperii, and packages/client/skills/hyperii 100% byte-identical", () => {
    const repoSkill = path.join(REPO_ROOT, "skills", "hyperii");
    const canonicalSkill = path.join(REPO_ROOT, ".agents", "skills", "hyperii");
    const rustSkill = path.join(REPO_ROOT, "crates", "hyperii-cli", "skills", "hyperii");
    const npmSkill = path.join(CLIENT_ROOT, "skills", "hyperii");

    const repoFiles = listFilesRecursive(repoSkill);
    expect(repoFiles.length).toBe(14);
    expect(listFilesRecursive(canonicalSkill)).toEqual(repoFiles);
    expect(listFilesRecursive(rustSkill)).toEqual(repoFiles);
    expect(listFilesRecursive(npmSkill)).toEqual(repoFiles);

    for (const rel of repoFiles) {
      const repoText = fs
        .readFileSync(path.join(repoSkill, rel), "utf8")
        .replaceAll("\r\n", "\n");
      const canonicalText = fs
        .readFileSync(path.join(canonicalSkill, rel), "utf8")
        .replaceAll("\r\n", "\n");
      const rustText = fs
        .readFileSync(path.join(rustSkill, rel), "utf8")
        .replaceAll("\r\n", "\n");
      const npmText = fs
        .readFileSync(path.join(npmSkill, rel), "utf8")
        .replaceAll("\r\n", "\n");

      expect(canonicalText, `.agents skill mismatch in ${rel}`).toBe(repoText);
      expect(rustText, `Rust CLI skill mismatch in ${rel}`).toBe(repoText);
      expect(npmText, `npm CLI skill mismatch in ${rel}`).toBe(repoText);
    }
  });
});
