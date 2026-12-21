/**
 * Non-Interactive Frontend Stack Provisioner & Dynamic HyperII Dashboard Injector
 * for `@hyperii/client` CLI — 100% parity with `crates/hyperii-cli/src/commands/frontend.rs`
 * and C# `FrontendProvisioner.cs` / `DashboardInjector.cs`.
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export type FrontendStack =
  | "none"
  | "react-vite"
  | "nextjs"
  | "vue-vite"
  | "nuxt3"
  | "angular"
  | "svelte-vite";

export type FrontendStyle = "tailwind" | "css" | "css-modules";
export type FrontendLang = "ts" | "js";

const DASHBOARD_BANNER = "// [REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD]";

export function parseFrontendStack(raw: string): FrontendStack {
  const norm = raw.trim().toLowerCase();
  if (norm === "next") return "nextjs";
  if (norm === "vue") return "vue-vite";
  if (norm === "nuxt") return "nuxt3";
  if (norm === "svelte") return "svelte-vite";
  const valid: readonly FrontendStack[] = [
    "none",
    "react-vite",
    "nextjs",
    "vue-vite",
    "nuxt3",
    "angular",
    "svelte-vite",
  ];
  if ((valid as readonly string[]).includes(norm)) return norm as FrontendStack;
  throw new Error(`Invalid --frontend '${raw}'. Supported: ${valid.join(", ")}.`);
}

export function parseFrontendStyle(raw: string): FrontendStyle {
  const norm = raw.trim().toLowerCase();
  if (norm === "tailwindcss") return "tailwind";
  if (norm === "modern-css") return "css";
  if (norm === "modules") return "css-modules";
  if (norm === "tailwind" || norm === "css" || norm === "css-modules") return norm;
  throw new Error(`Invalid --style '${raw}'. Supported: tailwind, css, css-modules.`);
}

export function parseFrontendLang(raw: string): FrontendLang {
  const norm = raw.trim().toLowerCase();
  if (norm === "ts" || norm === "typescript") return "ts";
  if (norm === "js" || norm === "javascript") return "js";
  throw new Error(`Invalid --lang '${raw}'. Supported: ts, js.`);
}

export function frontendDisplayName(stack: FrontendStack): string {
  switch (stack) {
    case "none": return "None";
    case "react-vite": return "React + Vite";
    case "nextjs": return "React + Next.js";
    case "vue-vite": return "Vue 3 + Vite";
    case "nuxt3": return "Nuxt 3";
    case "angular": return "Angular + TypeScript";
    case "svelte-vite": return "Svelte + Vite";
  }
}

export function styleDisplayName(style: FrontendStyle): string {
  switch (style) {
    case "tailwind": return "Tailwind CSS";
    case "css": return "Modern Custom CSS";
    case "css-modules": return "CSS Modules";
  }
}

export interface FrontendProvisionConfig {
  projectName: string;
  presetSlug: string;
  version: string;
  stack: FrontendStack;
  style: FrontendStyle;
  lang: FrontendLang;
  injectDashboard: boolean;
  createdDate: string;
}

function runNodeTool(tool: string, args: string[], cwd: string): void {
  const isWin = process.platform === "win32";
  const res = isWin
    ? spawnSync("cmd.exe", ["/C", tool, ...args], {
        cwd,
        stdio: ["ignore", "inherit", "inherit"],
        env: {
          ...process.env,
          CI: "true",
          NEXT_TELEMETRY_DISABLED: "1",
          NUXT_TELEMETRY_DISABLED: "1",
          NG_CLI_ANALYTICS: "false",
        },
      })
    : spawnSync(tool, args, {
        cwd,
        stdio: ["ignore", "inherit", "inherit"],
        env: {
          ...process.env,
          CI: "true",
          NEXT_TELEMETRY_DISABLED: "1",
          NUXT_TELEMETRY_DISABLED: "1",
          NG_CLI_ANALYTICS: "false",
        },
      });

  if (res.error) {
    throw new Error(`Failed to invoke '${tool}': ${res.error.message}`);
  }
  if (res.status !== 0) {
    throw new Error(`Command '${tool} ${args.join(" ")}' exited with status ${res.status}`);
  }
}

function patchViteConfigForTailwind(frontendDir: string): void {
  for (const name of ["vite.config.ts", "vite.config.js", "vite.config.mts", "vite.config.mjs"]) {
    const p = path.join(frontendDir, name);
    if (fs.existsSync(p)) {
      let content = fs.readFileSync(p, "utf8");
      if (content.includes("@tailwindcss/vite")) return;
      content = `import tailwindcss from '@tailwindcss/vite'\n${content}`;
      const pluginsIdx = content.indexOf("plugins:");
      if (pluginsIdx >= 0) {
        const bracketIdx = content.indexOf("[", pluginsIdx);
        if (bracketIdx >= 0) {
          content = `${content.slice(0, bracketIdx + 1)}tailwindcss(), ${content.slice(bracketIdx + 1)}`;
        }
      }
      fs.writeFileSync(p, content, "utf8");
      return;
    }
  }
}

function scaffoldVite(targetDir: string, frontendDir: string, template: string, useTailwind: boolean): void {
  runNodeTool(
    "npx",
    ["--yes", "create-vite@latest", "frontend", "--template", template, "--no-interactive", "--no-immediate", "--overwrite"],
    targetDir,
  );
  runNodeTool("npm", ["install", "--no-audit", "--no-fund"], frontendDir);
  if (useTailwind) {
    runNodeTool("npm", ["install", "-D", "tailwindcss", "@tailwindcss/vite", "--no-audit", "--no-fund"], frontendDir);
    patchViteConfigForTailwind(frontendDir);
  }
}

export function provisionFrontend(targetDir: string, cfg: FrontendProvisionConfig): string {
  if (cfg.stack === "none") throw new Error("provisionFrontend called with stack=none");

  const frontendDir = path.join(targetDir, "frontend");
  if (fs.existsSync(frontendDir)) {
    fs.rmSync(frontendDir, { recursive: true, force: true });
  }

  const effectiveLang: FrontendLang = cfg.stack === "angular" ? "ts" : cfg.lang;
  const isTs = effectiveLang === "ts";
  const useTailwind = cfg.style === "tailwind";

  console.log(
    `  [frontend] Scaffolding ${frontendDisplayName(cfg.stack)} (${styleDisplayName(cfg.style)}, ${isTs ? "TypeScript" : "JavaScript"}) in ${frontendDir}...`,
  );

  switch (cfg.stack) {
    case "react-vite":
      scaffoldVite(targetDir, frontendDir, isTs ? "react-ts" : "react", useTailwind);
      break;
    case "vue-vite":
      scaffoldVite(targetDir, frontendDir, isTs ? "vue-ts" : "vue", useTailwind);
      break;
    case "svelte-vite":
      scaffoldVite(targetDir, frontendDir, isTs ? "svelte-ts" : "svelte", useTailwind);
      break;
    case "nextjs":
      runNodeTool(
        "npx",
        [
          "--yes",
          "create-next-app@latest",
          "frontend",
          isTs ? "--ts" : "--js",
          useTailwind ? "--tailwind" : "--no-tailwind",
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
        targetDir,
      );
      runNodeTool("npm", ["install", "--no-audit", "--no-fund", "--prefer-offline"], frontendDir);
      break;
    case "nuxt3":
      runNodeTool(
        "npx",
        ["--yes", "nuxi@latest", "init", "frontend", "--packageManager", "npm", "--gitInit", "false", "--no-install"],
        targetDir,
      );
      runNodeTool("npm", ["install", "--no-audit", "--no-fund"], frontendDir);
      if (useTailwind) {
        try {
          runNodeTool("npm", ["install", "-D", "tailwindcss", "@tailwindcss/vite", "--no-audit", "--no-fund"], frontendDir);
        } catch {
          // non-fatal for nuxt
        }
      }
      break;
    case "angular":
      runNodeTool(
        "npx",
        [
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
        targetDir,
      );
      if (useTailwind) {
        try {
          runNodeTool("npm", ["install", "-D", "tailwindcss", "@tailwindcss/postcss", "postcss", "--no-audit", "--no-fund"], frontendDir);
        } catch {
          // non-fatal
        }
      }
      break;
  }

  console.log(`  [frontend] Installing official @hyperii/client@${cfg.version} SDK...`);
  runNodeTool("npm", ["install", `@hyperii/client@${cfg.version}`, "--no-audit", "--no-fund"], frontendDir);

  if (cfg.injectDashboard) {
    injectDashboard(frontendDir, cfg, effectiveLang);
    console.log(`  [frontend] Injected Obsidian Dynamic HyperII Dashboard (${frontendDisplayName(cfg.stack)})`);
  }

  return frontendDir;
}

function updateHtmlTitle(htmlPath: string, projectName: string, version: string): void {
  if (!fs.existsSync(htmlPath)) return;
  const html = fs.readFileSync(htmlPath, "utf8");
  const updated = html.replace(/<title>[\s\S]*?<\/title>/i, `<title>${projectName} - HyperII v${version} Engine</title>`);
  fs.writeFileSync(htmlPath, updated, "utf8");
}

function buildBridge(cfg: FrontendProvisionConfig, effectiveLang: FrontendLang): string {
  const isTs = effectiveLang === "ts";
  const types = isTs
    ? `export interface HyperIIDefenseLayer { id: string; code: string; title: string; subtitle: string; primitives: string; errorCode: string; latencyHint: string; summary: string; }
export interface HyperIIInstallMeta { projectName: string; stackName: string; stylingName: string; languageName: string; presetName: string; hyperiiVersion: string; installedAt: string; sdkPackage: string; }
export interface VerificationStepResult { layerId: string; label: string; status: string; elapsedUs: number; }\n\n`
    : "";
  return `${DASHBOARD_BANNER}
// Auto-wired by @hyperii/client v${cfg.version} CLI.

${types}export const HYPERII_INSTALL_META${isTs ? ": HyperIIInstallMeta" : ""} = {
  projectName: ${JSON.stringify(cfg.projectName)},
  stackName: ${JSON.stringify(frontendDisplayName(cfg.stack))},
  stylingName: ${JSON.stringify(styleDisplayName(cfg.style))},
  languageName: ${JSON.stringify(isTs ? "TypeScript" : "JavaScript")},
  presetName: ${JSON.stringify(cfg.presetSlug)},
  hyperiiVersion: ${JSON.stringify(cfg.version)},
  installedAt: ${JSON.stringify(cfg.createdDate)},
  sdkPackage: "@hyperii/client@${cfg.version}"
};

export const HYPERII_DEFENSE_LAYERS${isTs ? ": HyperIIDefenseLayer[]" : ""} = [
  { id: "L1", code: "AEAD_TAG_FAIL", title: "Post-Quantum Wire Security", subtitle: "X-Wing (ML-KEM-768 + X25519) + ChaCha20-Poly1305", primitives: "32 B total overhead (16 B header + 16 B Poly1305 tag)", errorCode: "AEAD_TAG_FAIL", latencyHint: "18 us", summary: "Hybrid post-quantum key encapsulation paired with constant-time authenticated encryption seals every wire frame end-to-end." },
  { id: "L2", code: "REPLAY_DROPPED", title: "Anti-Replay & FLIP Idempotency", subtitle: "64-Packet Sliding Window + BLAKE3 Fenced Lease", primitives: "Zero duplicate side-effects under retry storms", errorCode: "REPLAY_DROPPED / FLIP_DEDUPLICATED", latencyHint: "6 us", summary: "Rejects stale replayed packets in O(1) bitmask time and coalesces concurrent mutation retries via BLAKE3 fenced leases." },
  { id: "L3", code: "CPCP_P0_P3", title: "Zero-Copy Binary Framing & CPCP", subtitle: "HES-Aligned v3 Wire Layout + 4-Tier Priority Scheduler", primitives: "P0 Control · P1 Realtime RPC · P2 Interactive · P3 Bulk", errorCode: "HES_ALIGN_ERR", latencyHint: "9 us", summary: "Eliminates JSON parse churn with 8-byte aligned zero-copy binary frames while protecting critical control lanes from bulk streams." },
  { id: "L4", code: "HCAP_REVOKED_CCBF", title: "Holder-of-Key Capabilities & CCBF", subtitle: "HgeiV3 Self-Certifying Identity + HCapTokenV3", primitives: "Offline WASM Attenuation + 512 B Cascading Bloom Filter", errorCode: "HCAP_HOLDER_MISMATCH / HCAP_REVOKED_CCBF", latencyHint: "24 us", summary: "Binds tokens cryptographically to caller keys, enables offline least-privilege delegation, and enforces instant 512-byte revocation." },
  { id: "L5", code: "0x04 / 0x05", title: "AI Taint Barrier & Human Enclave", subtitle: "Wire Tainted<T> Quarantine + Ed25519 Approval Gate", primitives: "Untrusted input barrier (0x05) · Parameter-committed HITL (0x04)", errorCode: "TAINT_VIOLATION (0x05) / HITL_REQUIRED (0x04)", latencyHint: "31 us", summary: "Prevents prompt-injected untrusted payloads from reaching privileged sinks and mandates cryptographic human approval on sensitive ops." }
];

export const WIRE_VERIFICATION_SEQUENCE${isTs ? ": VerificationStepResult[]" : ""} = [
  { layerId: "L1", label: "X-Wing KEM handshake + ChaCha20-Poly1305 tag check", status: "SEALED (32 B overhead)", elapsedUs: 18 },
  { layerId: "L2", label: "64-packet anti-replay window + BLAKE3 FLIP lease", status: "MONOTONIC OK", elapsedUs: 6 },
  { layerId: "L3", label: "HES-Aligned v3 zero-copy frame + CPCP P1 lane", status: "ZERO-COPY ALIGNED", elapsedUs: 9 },
  { layerId: "L4", label: "HgeiV3 holder-of-key HCapTokenV3 + 512 B CCBF", status: "CAPABILITY VERIFIED", elapsedUs: 24 },
  { layerId: "L5", label: "Tainted<T> provenance (0x05) + Human Enclave (0x04)", status: "PROVENANCE CLEAN", elapsedUs: 31 }
];
`;
}

function buildCss(includeTailwind: boolean): string {
  return `${includeTailwind ? '@import "tailwindcss";\n\n' : ""}/* [REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD STYLES] */
:root { --hii-bg: #040407; --hii-surface: rgba(11,15,26,.84); --hii-border: rgba(148,163,184,.16); --hii-blue: #1d6bff; --hii-cyan: #38bdf8; --hii-purple: #7c3aed; --hii-text: #f1f5f9; --hii-muted: #94a3b8; --hii-ok: #22c55e; }
*, *::before, *::after { box-sizing: border-box; }
html, body { margin: 0; padding: 0; min-height: 100%; background: var(--hii-bg); color: var(--hii-text); font-family: "Inter", "Segoe UI", system-ui, sans-serif; }
.hii-shell { position: relative; min-height: 100vh; overflow-x: hidden; padding: 28px 20px 56px; background: radial-gradient(900px 480px at 14% -8%, rgba(29,107,255,.24), transparent 62%), radial-gradient(860px 460px at 88% 4%, rgba(124,58,237,.24), transparent 64%), linear-gradient(180deg, #040407 0%, #070a14 100%); }
.hii-grid-bg { position: fixed; inset: 0; pointer-events: none; background-image: linear-gradient(rgba(148,163,184,.045) 1px, transparent 1px), linear-gradient(90deg, rgba(148,163,184,.045) 1px, transparent 1px); background-size: 44px 44px; mask-image: radial-gradient(circle at 50% 24%, black 28%, transparent 82%); }
.hii-container { position: relative; z-index: 1; max-width: 1120px; margin: 0 auto; display: flex; flex-direction: column; gap: 20px; }
.hii-topbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding: 12px 16px; background: var(--hii-surface); border: 1px solid var(--hii-border); }
.hii-pill { display: inline-flex; align-items: center; gap: 10px; font-size: 12px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; color: #e2e8f0; }
.hii-dot { width: 9px; height: 9px; border-radius: 999px; background: var(--hii-ok); box-shadow: 0 0 12px rgba(34,197,94,.85); }
.hii-version-tag { font-family: "Cascadia Code", Consolas, monospace; font-size: 12px; padding: 4px 10px; border: 1px solid rgba(56,189,248,.45); background: linear-gradient(135deg, rgba(29,107,255,.2), rgba(124,58,237,.22)); color: #bae6fd; }
.hii-hero { padding: 28px; background: var(--hii-surface); border: 1px solid var(--hii-border); border-top: 2px solid var(--hii-blue); }
.hii-hero-head { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 18px; }
.hii-brand-row { display: flex; align-items: center; gap: 14px; margin-bottom: 10px; }
.hii-title { margin: 0; font-size: clamp(24px, 3.2vw, 34px); font-weight: 800; background: linear-gradient(135deg, #fff 0%, #bae6fd 52%, #d8b4fe 100%); -webkit-background-clip: text; background-clip: text; color: transparent; }
.hii-subtitle { margin: 8px 0 0; max-width: 720px; color: var(--hii-muted); font-size: 14.5px; line-height: 1.6; }
.hii-meta-strip { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 10px; margin-top: 22px; }
.hii-meta-card { padding: 11px 13px; background: rgba(6,9,18,.85); border: 1px solid var(--hii-border); }
.hii-meta-label { font-size: 11px; text-transform: uppercase; letter-spacing: .08em; color: #64748b; margin-bottom: 4px; }
.hii-meta-value { font-family: "Cascadia Code", Consolas, monospace; font-size: 13px; font-weight: 600; color: #f8fafc; }
.hii-grid-2 { display: grid; grid-template-columns: 1.35fr 1fr; gap: 20px; }
@media (max-width: 880px) { .hii-grid-2 { grid-template-columns: 1fr; } }
.hii-panel { padding: 22px; background: var(--hii-surface); border: 1px solid var(--hii-border); }
.hii-panel-title { margin: 0 0 6px; font-size: 16px; font-weight: 700; color: #f8fafc; }
.hii-layer-tabs { display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin-bottom: 14px; }
.hii-layer-btn { cursor: pointer; padding: 10px 8px; background: rgba(8,12,24,.9); border: 1px solid var(--hii-border); color: #cbd5e1; font-family: "Cascadia Code", Consolas, monospace; font-size: 12.5px; font-weight: 700; }
.hii-layer-btn.active { border-color: var(--hii-cyan); background: linear-gradient(135deg, rgba(29,107,255,.34), rgba(124,58,237,.34)); color: #fff; }
.hii-layer-detail { padding: 16px; background: rgba(6,9,18,.9); border: 1px solid rgba(56,189,248,.28); }
.hii-layer-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 8px; }
.hii-badge-code { font-family: "Cascadia Code", Consolas, monospace; font-size: 11.5px; padding: 3px 8px; border: 1px solid rgba(168,85,247,.5); background: rgba(124,58,237,.16); color: #e9d5ff; }
.hii-btn-primary { cursor: pointer; display: inline-flex; align-items: center; gap: 8px; padding: 10px 18px; border: 1px solid rgba(56,189,248,.6); background: linear-gradient(135deg, var(--hii-blue) 0%, var(--hii-purple) 100%); color: #fff; font-size: 13.5px; font-weight: 700; }
.hii-progress-track { height: 6px; width: 100%; background: rgba(148,163,184,.14); margin: 14px 0; overflow: hidden; }
.hii-progress-fill { height: 100%; background: linear-gradient(90deg, var(--hii-blue), var(--hii-cyan), var(--hii-purple)); transition: width .28s ease; }
.hii-step-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }
.hii-step-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 9px 11px; background: rgba(6,9,18,.85); border: 1px solid var(--hii-border); font-size: 12.5px; }
.hii-step-row.done { border-color: rgba(34,197,94,.45); }
.hii-step-status { font-family: "Cascadia Code", Consolas, monospace; font-size: 11px; color: #86efac; white-space: nowrap; }
.hii-cmd-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; }
.hii-cmd-box { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 11px 13px; background: rgba(6,9,18,.92); border: 1px solid var(--hii-border); }
.hii-cmd-code { font-family: "Cascadia Code", Consolas, monospace; font-size: 12.5px; color: #bae6fd; }
.hii-copy-btn { cursor: pointer; padding: 5px 10px; background: rgba(29,107,255,.16); border: 1px solid rgba(56,189,248,.45); color: #e0f2fe; font-size: 11.5px; font-weight: 600; }
.hii-footer { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 10px; padding-top: 8px; border-top: 1px solid var(--hii-border); font-size: 12px; color: #64748b; }
`;
}

function buildReact(projectName: string, isNext: boolean, isTs: boolean): string {
  const dir = isNext ? '"use client";\n\n' : "";
  const bridge = isNext ? "../lib/hyperiiBridge" : "./lib/hyperiiBridge";
  return `${dir}${DASHBOARD_BANNER}
// Edit or replace this component freely to start building ${projectName}.
import { useState } from "react";
import { HYPERII_DEFENSE_LAYERS, HYPERII_INSTALL_META, WIRE_VERIFICATION_SEQUENCE } from "${bridge}";

export default function App() {
  const [activeLayerId, setActiveLayerId] = useState${isTs ? "<string>" : ""}("L1");
  const [simStep, setSimStep] = useState${isTs ? "<number>" : ""}(0);
  const [isSimulating, setIsSimulating] = useState${isTs ? "<boolean>" : ""}(false);
  const activeLayer = HYPERII_DEFENSE_LAYERS.find((l) => l.id === activeLayerId) ?? HYPERII_DEFENSE_LAYERS[0];
  const progressPct = Math.round((simStep / WIRE_VERIFICATION_SEQUENCE.length) * 100);

  const runWireSimulation = async () => {
    if (isSimulating) return;
    setIsSimulating(true);
    setSimStep(0);
    for (let i = 1; i <= WIRE_VERIFICATION_SEQUENCE.length; i++) {
      await new Promise((r) => setTimeout(r, 240));
      setSimStep(i);
      setActiveLayerId(WIRE_VERIFICATION_SEQUENCE[i - 1].layerId);
    }
    setIsSimulating(false);
  };

  return (
    <div className="hii-shell">
      <div className="hii-grid-bg" aria-hidden="true" />
      <main className="hii-container">
        <header className="hii-topbar">
          <div className="hii-pill"><span className="hii-dot" /><span>HYPERII v{HYPERII_INSTALL_META.hyperiiVersion} ENGINE READY • HYPERII DYNAMIC DASHBOARD</span></div>
          <span className="hii-version-tag">{HYPERII_INSTALL_META.sdkPackage} · {HYPERII_INSTALL_META.presetName}</span>
        </header>
        <section className="hii-hero">
          <div className="hii-hero-head">
            <div>
              <h1 className="hii-title">{HYPERII_INSTALL_META.projectName}</h1>
              <p className="hii-subtitle">Unified Identity-First, Post-Quantum, Capability-Secured Binary Communication workspace wired to <strong>@hyperii/client</strong>.</p>
            </div>
            <button type="button" className="hii-btn-primary" onClick={runWireSimulation} disabled={isSimulating}>{isSimulating ? "Verifying 5-Layer Wire..." : "Simulate Wire Verification"}</button>
          </div>
          <div className="hii-meta-strip">
            <div className="hii-meta-card"><div className="hii-meta-label">Frontend Stack</div><div className="hii-meta-value">{HYPERII_INSTALL_META.stackName}</div></div>
            <div className="hii-meta-card"><div className="hii-meta-label">Styling &amp; Language</div><div className="hii-meta-value">{HYPERII_INSTALL_META.stylingName} ({HYPERII_INSTALL_META.languageName})</div></div>
            <div className="hii-meta-card"><div className="hii-meta-label">Protocol Baseline</div><div className="hii-meta-value">HyperII v{HYPERII_INSTALL_META.hyperiiVersion} GA</div></div>
            <div className="hii-meta-card"><div className="hii-meta-label">Provisioned</div><div className="hii-meta-value">{HYPERII_INSTALL_META.installedAt}</div></div>
          </div>
        </section>
        <section className="hii-grid-2">
          <article className="hii-panel">
            <h2 className="hii-panel-title">Five-Layer Defense Explorer</h2>
            <div className="hii-layer-tabs">{HYPERII_DEFENSE_LAYERS.map((layer) => (<button key={layer.id} type="button" className={\`hii-layer-btn \${layer.id === activeLayer.id ? "active" : ""}\`} onClick={() => setActiveLayerId(layer.id)}>{layer.id}</button>))}</div>
            <div className="hii-layer-detail"><div className="hii-layer-head"><strong>{activeLayer.id} · {activeLayer.title}</strong><span className="hii-badge-code">{activeLayer.errorCode}</span></div><p style={{ margin: "6px 0", fontSize: "13.5px", color: "#cbd5e1" }}>{activeLayer.summary}</p></div>
          </article>
          <article className="hii-panel">
            <h2 className="hii-panel-title">Live Wire Diagnostics</h2>
            <div className="hii-progress-track"><div className="hii-progress-fill" style={{ width: \`\${progressPct}%\` }} /></div>
            <ul className="hii-step-list">{WIRE_VERIFICATION_SEQUENCE.map((step, idx) => (<li key={step.layerId} className={\`hii-step-row \${idx < simStep ? "done" : ""}\`}><span><strong style={{ color: "#38bdf8", marginRight: "6px" }}>{step.layerId}</strong>{step.label}</span><span className="hii-step-status">{idx < simStep ? \`\${step.status} · \${step.elapsedUs}us\` : "STANDBY"}</span></li>))}</ul>
          </article>
        </section>
        <footer className="hii-footer"><span>Generated by @hyperii/client v{HYPERII_INSTALL_META.hyperiiVersion} CLI</span><span>Docs: https://hyperii.pages.dev/</span></footer>
      </main>
    </div>
  );
}
`;
}

function buildVue(projectName: string, isTs: boolean, bridgeImport: string, inlineCss?: string): string {
  return `<!-- [REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD] -->
<script setup${isTs ? ' lang="ts"' : ""}>
import { computed, ref } from "vue";
${inlineCss ? `import "${inlineCss}";\n` : ""}import { HYPERII_DEFENSE_LAYERS, HYPERII_INSTALL_META, WIRE_VERIFICATION_SEQUENCE } from "${bridgeImport}";

const activeLayerId = ref("L1");
const simStep = ref(0);
const isSimulating = ref(false);
const activeLayer = computed(() => HYPERII_DEFENSE_LAYERS.find((l) => l.id === activeLayerId.value) ?? HYPERII_DEFENSE_LAYERS[0]);
const progressPct = computed(() => Math.round((simStep.value / WIRE_VERIFICATION_SEQUENCE.length) * 100));

async function runWireSimulation() {
  if (isSimulating.value) return;
  isSimulating.value = true;
  simStep.value = 0;
  for (let i = 1; i <= WIRE_VERIFICATION_SEQUENCE.length; i++) {
    await new Promise((r) => setTimeout(r, 240));
    simStep.value = i;
    activeLayerId.value = WIRE_VERIFICATION_SEQUENCE[i - 1].layerId;
  }
  isSimulating.value = false;
}
</script>

<template>
  <div class="hii-shell">
    <div class="hii-grid-bg" aria-hidden="true"></div>
    <main class="hii-container">
      <header class="hii-topbar">
        <div class="hii-pill"><span class="hii-dot"></span><span>HYPERII v{{ HYPERII_INSTALL_META.hyperiiVersion }} ENGINE READY • HYPERII DYNAMIC DASHBOARD</span></div>
        <span class="hii-version-tag">{{ HYPERII_INSTALL_META.sdkPackage }} · {{ HYPERII_INSTALL_META.presetName }}</span>
      </header>
      <section class="hii-hero">
        <div class="hii-hero-head">
          <div><h1 class="hii-title">{{ HYPERII_INSTALL_META.projectName }}</h1><p class="hii-subtitle">Unified Identity-First, Post-Quantum, Capability-Secured Binary Communication workspace wired to <strong>@hyperii/client</strong>.</p></div>
          <button type="button" class="hii-btn-primary" :disabled="isSimulating" @click="runWireSimulation">{{ isSimulating ? "Verifying 5-Layer Wire..." : "Simulate Wire Verification" }}</button>
        </div>
        <div class="hii-meta-strip">
          <div class="hii-meta-card"><div class="hii-meta-label">Frontend Stack</div><div class="hii-meta-value">{{ HYPERII_INSTALL_META.stackName }}</div></div>
          <div class="hii-meta-card"><div class="hii-meta-label">Styling &amp; Language</div><div class="hii-meta-value">{{ HYPERII_INSTALL_META.stylingName }} ({{ HYPERII_INSTALL_META.languageName }})</div></div>
          <div class="hii-meta-card"><div class="hii-meta-label">Protocol Baseline</div><div class="hii-meta-value">HyperII v{{ HYPERII_INSTALL_META.hyperiiVersion }} GA</div></div>
          <div class="hii-meta-card"><div class="hii-meta-label">Provisioned</div><div class="hii-meta-value">{{ HYPERII_INSTALL_META.installedAt }}</div></div>
        </div>
      </section>
      <section class="hii-grid-2">
        <article class="hii-panel">
          <h2 class="hii-panel-title">Five-Layer Defense Explorer</h2>
          <div class="hii-layer-tabs"><button v-for="layer in HYPERII_DEFENSE_LAYERS" :key="layer.id" type="button" class="hii-layer-btn" :class="{ active: layer.id === activeLayer.id }" @click="activeLayerId = layer.id">{{ layer.id }}</button></div>
          <div class="hii-layer-detail"><div class="hii-layer-head"><strong>{{ activeLayer.id }} · {{ activeLayer.title }}</strong><span class="hii-badge-code">{{ activeLayer.errorCode }}</span></div><p style="margin:6px 0;font-size:13.5px;color:#cbd5e1;">{{ activeLayer.summary }}</p></div>
        </article>
        <article class="hii-panel">
          <h2 class="hii-panel-title">Live Wire Diagnostics</h2>
          <div class="hii-progress-track"><div class="hii-progress-fill" :style="{ width: progressPct + '%' }"></div></div>
          <ul class="hii-step-list"><li v-for="(step, idx) in WIRE_VERIFICATION_SEQUENCE" :key="step.layerId" class="hii-step-row" :class="{ done: idx < simStep }"><span><strong style="color:#38bdf8;margin-right:6px;">{{ step.layerId }}</strong>{{ step.label }}</span><span class="hii-step-status">{{ idx < simStep ? \`\${step.status} · \${step.elapsedUs}us\` : "STANDBY" }}</span></li></ul>
        </article>
      </section>
      <footer class="hii-footer"><span>Generated by @hyperii/client v{{ HYPERII_INSTALL_META.hyperiiVersion }} CLI</span><span>Replace freely for ${projectName}</span></footer>
    </main>
  </div>
</template>
`;
}

function buildSvelte(isTs: boolean): string {
  return `<!-- [REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD] -->
<script${isTs ? ' lang="ts"' : ""}>
  import { HYPERII_DEFENSE_LAYERS, HYPERII_INSTALL_META, WIRE_VERIFICATION_SEQUENCE } from "./lib/hyperiiBridge";
  let activeLayerId = $state("L1");
  let simStep = $state(0);
  let isSimulating = $state(false);
  const activeLayer = $derived(
    HYPERII_DEFENSE_LAYERS.find((l) => l.id === activeLayerId) ?? HYPERII_DEFENSE_LAYERS[0]
  );
  const progressPct = $derived(Math.round((simStep / WIRE_VERIFICATION_SEQUENCE.length) * 100));
  async function runWireSimulation() {
    if (isSimulating) return;
    isSimulating = true;
    simStep = 0;
    for (let i = 1; i <= WIRE_VERIFICATION_SEQUENCE.length; i++) {
      await new Promise((r) => setTimeout(r, 240));
      simStep = i;
      activeLayerId = WIRE_VERIFICATION_SEQUENCE[i - 1].layerId;
    }
    isSimulating = false;
  }
</script>
<div class="hii-shell">
  <div class="hii-grid-bg" aria-hidden="true"></div>
  <main class="hii-container">
    <header class="hii-topbar">
      <div class="hii-pill"><span class="hii-dot"></span><span>HYPERII v{HYPERII_INSTALL_META.hyperiiVersion} ENGINE READY • HYPERII DYNAMIC DASHBOARD</span></div>
      <span class="hii-version-tag">{HYPERII_INSTALL_META.sdkPackage} · {HYPERII_INSTALL_META.presetName}</span>
    </header>
    <section class="hii-hero">
      <div class="hii-hero-head">
        <div><h1 class="hii-title">{HYPERII_INSTALL_META.projectName}</h1><p class="hii-subtitle">Unified Identity-First, Post-Quantum, Capability-Secured Binary Communication workspace wired to <strong>@hyperii/client</strong>.</p></div>
        <button type="button" class="hii-btn-primary" disabled={isSimulating} onclick={runWireSimulation}>{isSimulating ? "Verifying 5-Layer Wire..." : "Simulate Wire Verification"}</button>
      </div>
      <div class="hii-meta-strip">
        <div class="hii-meta-card"><div class="hii-meta-label">Frontend Stack</div><div class="hii-meta-value">{HYPERII_INSTALL_META.stackName}</div></div>
        <div class="hii-meta-card"><div class="hii-meta-label">Styling &amp; Language</div><div class="hii-meta-value">{HYPERII_INSTALL_META.stylingName} ({HYPERII_INSTALL_META.languageName})</div></div>
        <div class="hii-meta-card"><div class="hii-meta-label">Protocol Baseline</div><div class="hii-meta-value">HyperII v{HYPERII_INSTALL_META.hyperiiVersion} GA</div></div>
        <div class="hii-meta-card"><div class="hii-meta-label">Provisioned</div><div class="hii-meta-value">{HYPERII_INSTALL_META.installedAt}</div></div>
      </div>
    </section>
    <section class="hii-grid-2">
      <article class="hii-panel">
        <h2 class="hii-panel-title">Five-Layer Defense Explorer</h2>
        <div class="hii-layer-tabs">{#each HYPERII_DEFENSE_LAYERS as layer}<button type="button" class={layer.id === activeLayer.id ? "hii-layer-btn active" : "hii-layer-btn"} onclick={() => (activeLayerId = layer.id)}>{layer.id}</button>{/each}</div>
        <div class="hii-layer-detail"><div class="hii-layer-head"><strong>{activeLayer.id} · {activeLayer.title}</strong><span class="hii-badge-code">{activeLayer.errorCode}</span></div><p style="margin:6px 0;font-size:13.5px;color:#cbd5e1;">{activeLayer.summary}</p></div>
      </article>
      <article class="hii-panel">
        <h2 class="hii-panel-title">Live Wire Diagnostics</h2>
        <div class="hii-progress-track"><div class="hii-progress-fill" style="width: {progressPct}%"></div></div>
        <ul class="hii-step-list">{#each WIRE_VERIFICATION_SEQUENCE as step, i}<li class={i < simStep ? "hii-step-row done" : "hii-step-row"}><span><strong style="color:#38bdf8;margin-right:6px;">{step.layerId}</strong>{step.label}</span><span class="hii-step-status">{i < simStep ? \`\${step.status} · \${step.elapsedUs}us\` : "STANDBY"}</span></li>{/each}</ul>
      </article>
    </section>
  </main>
</div>
`;
}

function injectDashboard(frontendDir: string, cfg: FrontendProvisionConfig, effectiveLang: FrontendLang): void {
  const isTs = effectiveLang === "ts";
  const ext = isTs ? "ts" : "js";
  const jsxExt = isTs ? "tsx" : "jsx";
  const css = buildCss(cfg.style === "tailwind");

  const bridgeDir =
    cfg.stack === "nuxt3"
      ? fs.existsSync(path.join(frontendDir, "app"))
        ? path.join(frontendDir, "app", "lib")
        : path.join(frontendDir, "lib")
      : path.join(frontendDir, "src", "lib");
  fs.mkdirSync(bridgeDir, { recursive: true });
  fs.writeFileSync(path.join(bridgeDir, `hyperiiBridge.${ext}`), buildBridge(cfg, effectiveLang), "utf8");

  switch (cfg.stack) {
    case "react-vite": {
      const src = path.join(frontendDir, "src");
      fs.mkdirSync(src, { recursive: true });
      fs.writeFileSync(path.join(src, "index.css"), css, "utf8");
      if (fs.existsSync(path.join(src, "App.css"))) {
        fs.writeFileSync(path.join(src, "App.css"), "/* Managed by index.css */\n", "utf8");
      }
      const alt = path.join(src, isTs ? "App.jsx" : "App.tsx");
      if (fs.existsSync(alt)) fs.rmSync(alt);
      fs.writeFileSync(path.join(src, `App.${jsxExt}`), buildReact(cfg.projectName, false, isTs), "utf8");
      updateHtmlTitle(path.join(frontendDir, "index.html"), cfg.projectName, cfg.version);
      break;
    }
    case "nextjs": {
      const appDir = fs.existsSync(path.join(frontendDir, "src", "app"))
        ? path.join(frontendDir, "src", "app")
        : path.join(frontendDir, "app");
      fs.mkdirSync(appDir, { recursive: true });
      fs.writeFileSync(path.join(appDir, "globals.css"), css, "utf8");
      fs.writeFileSync(path.join(appDir, `page.${jsxExt}`), buildReact(cfg.projectName, true, isTs), "utf8");
      break;
    }
    case "vue-vite": {
      const src = path.join(frontendDir, "src");
      fs.mkdirSync(src, { recursive: true });
      fs.writeFileSync(path.join(src, "style.css"), css, "utf8");
      fs.writeFileSync(path.join(src, "App.vue"), buildVue(cfg.projectName, isTs, "./lib/hyperiiBridge"), "utf8");
      updateHtmlTitle(path.join(frontendDir, "index.html"), cfg.projectName, cfg.version);
      break;
    }
    case "nuxt3": {
      const root = fs.existsSync(path.join(frontendDir, "app")) ? path.join(frontendDir, "app") : frontendDir;
      const cssDir = path.join(root, "assets", "css");
      fs.mkdirSync(cssDir, { recursive: true });
      fs.writeFileSync(path.join(cssDir, "hyperii-dashboard.css"), css, "utf8");
      fs.writeFileSync(
        path.join(root, "app.vue"),
        buildVue(cfg.projectName, true, "./lib/hyperiiBridge", "./assets/css/hyperii-dashboard.css"),
        "utf8",
      );
      break;
    }
    case "angular": {
      const appDir = path.join(frontendDir, "src", "app");
      fs.mkdirSync(appDir, { recursive: true });
      fs.writeFileSync(path.join(frontendDir, "src", "styles.css"), css, "utf8");
      const isNg20 = fs.existsSync(path.join(appDir, "app.ts")) && !fs.existsSync(path.join(appDir, "app.component.ts"));
      const tsName = isNg20 ? "app.ts" : "app.component.ts";
      const htmlName = isNg20 ? "app.html" : "app.component.html";
      const cssName = isNg20 ? "app.css" : "app.component.css";
      const className = isNg20 ? "App" : "AppComponent";
      fs.writeFileSync(path.join(appDir, cssName), "/* Global styles in src/styles.css */\n", "utf8");
      fs.writeFileSync(
        path.join(appDir, htmlName),
        `<!-- [REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD] -->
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
`,
        "utf8",
      );
      fs.writeFileSync(
        path.join(appDir, tsName),
        `${DASHBOARD_BANNER}
import { CommonModule } from "@angular/common";
import { Component } from "@angular/core";
import { HYPERII_DEFENSE_LAYERS, HYPERII_INSTALL_META, WIRE_VERIFICATION_SEQUENCE } from "../lib/hyperiiBridge";

@Component({
  selector: "app-root",
  standalone: true,
  imports: [CommonModule],
  templateUrl: "./${htmlName}",
  styleUrl: "./${cssName}",
})
export class ${className} {
  readonly meta = HYPERII_INSTALL_META;
  readonly layers = HYPERII_DEFENSE_LAYERS;
  readonly sequence = WIRE_VERIFICATION_SEQUENCE;
  activeLayerId = "L1";
  simStep = 0;
  isSimulating = false;
  get activeLayer() { return this.layers.find((l) => l.id === this.activeLayerId) ?? this.layers[0]; }
  get progressPct() { return Math.round((this.simStep / this.sequence.length) * 100); }
  selectLayer(id: string) { this.activeLayerId = id; }
  async runWireSimulation() {
    if (this.isSimulating) return;
    this.isSimulating = true;
    this.simStep = 0;
    for (let i = 1; i <= this.sequence.length; i++) {
      await new Promise((r) => setTimeout(r, 240));
      this.simStep = i;
      this.activeLayerId = this.sequence[i - 1].layerId;
    }
    this.isSimulating = false;
  }
}
`,
        "utf8",
      );
      break;
    }
    case "svelte-vite": {
      const src = path.join(frontendDir, "src");
      fs.mkdirSync(src, { recursive: true });
      fs.writeFileSync(path.join(src, "app.css"), css, "utf8");
      fs.writeFileSync(path.join(src, "App.svelte"), buildSvelte(isTs), "utf8");
      updateHtmlTitle(path.join(frontendDir, "index.html"), cfg.projectName, cfg.version);
      break;
    }
  }
}
