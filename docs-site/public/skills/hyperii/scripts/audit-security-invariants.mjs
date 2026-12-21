#!/usr/bin/env node
/**
 * Zero-dependency HyperII v3.0 Layer 1-5 static security invariant auditor.
 *
 * Scans a HyperII workspace for protocol anti-patterns:
 *   - Missing `#![forbid(unsafe_code)]` or `unsafe {` blocks in Rust protocol/service code
 *   - Layer 5 `Tainted<T>` bypasses (`inspect_untrusted()` used directly without `sanitize_with` / `into_trusted_sink`)
 *   - Layer 4 `verify_invocation(` called directly without `verify_authenticated_invocation` or `verify_signature`
 *   - Layer 2 FLIP mutation bypass (`flip_key: 0` or `flipKey: 0n` inside mutation handlers)
 *   - Hardcoded secrets / registry tokens / private key blocks committed to source files
 *   - Unreplaced `{{PROJECT_*}}` template tokens
 *
 * Usage:
 *   node .agents/skills/hyperii/scripts/audit-security-invariants.mjs [project-dir] [--json]
 *
 * Exits 0 on zero violations, 1 if any security invariant violation is detected.
 */

import fs from "node:fs";
import path from "node:path";

const rawArgs = process.argv.slice(2);
const jsonOnly = rawArgs.includes("--json");
const dirArg = rawArgs.find((a) => !a.startsWith("-"));
const targetDir = path.resolve(dirArg ?? process.cwd());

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

const findings = [];
let filesScanned = 0;

function addFinding(ruleId, layer, severity, file, detail, fixHint) {
  findings.push({ ruleId, layer, severity, file, detail, fixHint });
  if (!jsonOnly) {
    console.log(`[FAIL] ${ruleId} (${layer}/${severity}) ${file}: ${detail}`);
    console.log(`       Fix: ${fixHint}`);
  }
}

function walkFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      out.push(...walkFiles(full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
  addFinding(
    "WORKSPACE_MISSING",
    "GENERAL",
    "CRITICAL",
    targetDir,
    "Target workspace directory does not exist.",
    "Provide a valid HyperII workspace path.",
  );
} else {
  const files = walkFiles(targetDir);
  for (const full of files) {
    const rel = path.relative(targetDir, full).replaceAll("\\", "/");
    const ext = path.extname(full).toLowerCase();
    const isCode = [".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".hcs", ".toml", ".json"].includes(ext);
    if (!isCode && !path.basename(full).startsWith(".env")) continue;

    let stat;
    try {
      stat = fs.statSync(full);
    } catch {
      continue;
    }
    if (stat.size > 1024 * 1024) continue;

    const text = fs.readFileSync(full, "utf8");
    filesScanned += 1;

    // 1. Secret / Private Key / Registry Token Leak Check (all scanned files)
    const secretPatterns = [
      { re: /-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/, label: "PEM private key block" },
      { re: /\bcio[A-Za-z0-9]{20,}\b/, label: "crates.io API token" },
      { re: /\bnpm_[A-Za-z0-9]{20,}\b/, label: "npm access token" },
      { re: /\bghp_[A-Za-z0-9]{20,}\b/, label: "GitHub personal access token" },
    ];
    for (const sp of secretPatterns) {
      if (sp.re.test(text)) {
        addFinding(
          "SECRET_LEAK",
          "L1",
          "CRITICAL",
          rel,
          `Detected hardcoded ${sp.label}.`,
          "Remove secret immediately, rotate the credential, and load runtime config via environment/KMS.",
        );
      }
    }

    // 2. Unreplaced template placeholder check
    const leakedTokens = text.match(/\{\{(PROJECT_NAME|PROJECT_SLUG|PRESET|HYPERII_VERSION|CREATED_DATE)\}\}/g);
    if (leakedTokens) {
      addFinding(
        "UNREPLACED_PLACEHOLDER",
        "GENERAL",
        "HIGH",
        rel,
        `Unreplaced template token(s): ${[...new Set(leakedTokens)].join(", ")}`,
        "Replace template placeholders with concrete project values.",
      );
    }

    // 3. Rust-specific L1-L5 invariant checks
    if (ext === ".rs") {
      const isAllowedUnsafeCrate = rel.includes("hyperii-ffi/") || rel.includes("hyperii-xdp/");
      if (!isAllowedUnsafeCrate) {
        if (/\bunsafe\s*\{/.test(text) || /\bunsafe\s+fn\b/.test(text)) {
          addFinding(
            "UNSAFE_CODE_FORBIDDEN",
            "MEMORY",
            "CRITICAL",
            rel,
            "Found `unsafe` code outside hyperii-ffi / hyperii-xdp.",
            "Remove `unsafe` and enforce `#![forbid(unsafe_code)]` at the crate root.",
          );
        }
        if ((rel.endsWith("src/main.rs") || rel.endsWith("src/lib.rs")) && !text.includes("#![forbid(unsafe_code)]")) {
          addFinding(
            "MISSING_FORBID_UNSAFE",
            "MEMORY",
            "HIGH",
            rel,
            "Rust entrypoint is missing `#![forbid(unsafe_code)]`.",
            "Add `#![forbid(unsafe_code)]` at line 1 of the crate root.",
          );
        }
      }

      // Layer 5 Tainted<T> bypass check
      if (text.includes("inspect_untrusted(") && !text.includes("sanitize_with(") && !text.includes("into_trusted_sink(")) {
        addFinding(
          "L5_TAINT_BYPASS",
          "L5",
          "CRITICAL",
          rel,
          "Detected `inspect_untrusted()` usage without `sanitize_with()` or `into_trusted_sink()` enforcement.",
          "Promote untrusted values strictly through `tainted.sanitize_with(policy)?.into_trusted_sink()?` (0x05).",
        );
      }

      // Layer 5 HITL bypass check (`verify_ai_human_hitl_gate(false, ...)`)
      if (/verify_ai_human_hitl_gate\s*\(\s*false\b/.test(text)) {
        addFinding(
          "L5_HITL_DISABLED",
          "L5",
          "CRITICAL",
          rel,
          "Detected `verify_ai_human_hitl_gate(false, ...)` disabling Human Enclave verification.",
          "Pass `true` for privileged AI/destructive ops and supply a valid 64-byte Ed25519 approval signature (0x04).",
        );
      }

      // Layer 4 unauthenticated capability verification check
      if (
        text.includes(".verify_invocation(") &&
        !text.includes("verify_signature(") &&
        !text.includes("verify_authenticated_invocation(")
      ) {
        addFinding(
          "L4_UNAUTHENTICATED_HCAP",
          "L4",
          "CRITICAL",
          rel,
          "Called `HCapTokenV3::verify_invocation()` without verifying the issuer Ed25519 signature.",
          "Call `HCapTokenV3::verify_authenticated_invocation(...)` instead.",
        );
      }
    }

    // 4. TypeScript/JavaScript L2 FLIP mutation check (function-scoped to avoid read-query false positives)
    if ([".ts", ".tsx", ".js", ".jsx"].includes(ext)) {
      if (/(?:sealCreate|sealMutation|sealDelete|sealTransfer)[A-Za-z0-9_]*\s*\([^)]*\)[^{]*\{[\s\S]{0,450}?flipKey:\s*0n\b/.test(text)) {
        addFinding(
          "L2_FLIP_ZERO_ON_MUTATION",
          "L2",
          "HIGH",
          rel,
          "Detected `flipKey: 0n` inside a mutating seal helper.",
          "Supply a non-zero 64-bit FLIP idempotency key and monotonic `fencingToken` for every mutating operation.",
        );
      }
    }

    // 5. HCS contract check for AI operations missing human_enclave or HUMAN_ENCLAVE_SIGNATURE
    if (ext === ".hcs") {
      if (
        text.includes("tainted<") &&
        !text.includes("human_enclave") &&
        !text.includes("HUMAN_ENCLAVE_SIGNATURE")
      ) {
        addFinding(
          "L5_HCS_MISSING_ENCLAVE",
          "L5",
          "HIGH",
          rel,
          "Contract declares `tainted<...>` input without a `human_enclave = REQUIRED;` or `approval = HUMAN_ENCLAVE_SIGNATURE` guard.",
          "Add `approval = HUMAN_ENCLAVE_SIGNATURE` (normative @ai_tool) or `human_enclave = REQUIRED;` to privileged AI ops.",
        );
      }
    }
  }
}

const ok = findings.length === 0;
if (!jsonOnly && ok) {
  console.log(`[PASS] audit-security-invariants: ${filesScanned} files scanned, 0 L1-L5 security violations found.`);
}
console.log(
  JSON.stringify(
    {
      ok,
      tool: "audit-security-invariants",
      targetDir,
      filesScanned,
      violationCount: findings.length,
      findings,
    },
    null,
    2,
  ),
);
process.exit(ok ? 0 : 1);
