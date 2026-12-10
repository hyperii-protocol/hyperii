import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { scaffoldProject, type TemplatePreset } from "../src/cli.js";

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

describe("@hyperii/client universal starter scaffolder", () => {
  it("scaffolds all 4 presets cleanly with zero unreplaced placeholders", () => {
    const presets: TemplatePreset[] = ["web-app", "api-service", "tool-cli", "ai-agent"];

    for (const preset of presets) {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), `hyperii-npm-init-${preset}-`));
      try {
        const report = scaffoldProject({
          targetDir: dir,
          projectName: `Starter ${preset}`,
          preset,
          dryRun: false,
          force: false,
        });

        expect(fs.existsSync(path.join(dir, "TEMPLATE_NOTICE.md"))).toBe(true);
        expect(fs.existsSync(path.join(dir, "AGENTS.md"))).toBe(true);
        expect(fs.existsSync(path.join(dir, "hyperii.template.json"))).toBe(true);
        expect(fs.existsSync(path.join(dir, "contracts/app.hcs"))).toBe(true);

        expect(fs.existsSync(path.join(dir, "backend/Cargo.toml"))).toBe(preset !== "tool-cli");
        expect(fs.existsSync(path.join(dir, "client/package.json"))).toBe(preset !== "api-service");
        expect(fs.existsSync(path.join(dir, "client/index.html"))).toBe(preset === "web-app");

        for (const rel of report.files) {
          const content = fs.readFileSync(path.join(dir, rel), "utf8");
          expect(content.includes("{{")).toBe(false);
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
      dryRun: true,
      force: false,
    });
    expect(report.files.length).toBe(15);
    expect(fs.existsSync(dir)).toBe(false);
  });

  it("refuses to overwrite existing files unless --force is passed", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hyperii-npm-overwrite-"));
    try {
      const opts = {
        targetDir: dir,
        projectName: "GuardClient",
        preset: "tool-cli" as const,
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
      const rustText = fs.readFileSync(path.join(rustTemplates, rel), "utf8").replaceAll("\r\n", "\n");
      const npmText = fs.readFileSync(path.join(npmTemplates, rel), "utf8").replaceAll("\r\n", "\n");
      expect(npmText, `Template mismatch in ${rel}`).toBe(rustText);
    }
  });
});
