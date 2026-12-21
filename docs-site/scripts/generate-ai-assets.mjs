import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const repoRootDir = path.resolve(rootDir, '..');
const docsDir = path.join(rootDir, 'src', 'content', 'docs');
const publicDir = path.join(rootDir, 'public');
const rawDir = path.join(publicDir, 'raw');
const canonicalSkillDir = path.join(repoRootDir, 'skills', 'hyperii');
const publicSkillDir = path.join(publicDir, 'skills', 'hyperii');
const publicSkillZipPath = path.join(publicDir, 'skills', 'hyperii-skill.zip');

const SITE_URL = 'https://hyperii.pages.dev';
const REPO_URL = 'https://github.com/hyperii-protocol/hyperii';
const WIN_EXE_URL =
  'https://github.com/hyperii-protocol/hyperii/releases/download/v3.1.0/HyperII-Setup-v3.1.0-win-x64.exe';

const ORDERED_SECTIONS = [
  'root',
  '01-overview',
  '02-quickstarts',
  '03-guides',
  '04-specification',
  '05-errors',
  '06-operations',
  '07-agents',
];

const SECTION_TITLES = {
  root: 'Home',
  '01-overview': 'Overview & Architecture',
  '02-quickstarts': 'Installation & Quickstarts',
  '03-guides': 'Engineering Guides',
  '04-specification': 'Protocol Specification',
  '05-errors': 'Error Catalog',
  '06-operations': 'Operations & Governance',
  '07-agents': 'AI Agent Recipes',
};

const ERROR_CODE_INDEX = {
  AEAD_TAG_FAIL: {
    code: 'AEAD_TAG_FAIL',
    layer: 'L1',
    htmlUrl: `${SITE_URL}/05-errors/aead-tag-fail/`,
    markdownUrl: `${SITE_URL}/raw/05-errors/aead-tag-fail.md`,
    summary: 'ChaCha20-Poly1305 AEAD tag verification failed due to bit-flip tampering, key mismatch, or corrupted 16-byte header/tag.',
  },
  REPLAY_DROPPED: {
    code: 'REPLAY_DROPPED',
    layer: 'L2',
    htmlUrl: `${SITE_URL}/05-errors/replay-dropped/`,
    markdownUrl: `${SITE_URL}/raw/05-errors/replay-dropped.md`,
    summary: 'Packet sequence number was already seen or fell outside the 64-packet sliding anti-replay window.',
  },
  FLIP_DEDUPLICATED: {
    code: 'FLIP_DEDUPLICATED',
    layer: 'L2',
    htmlUrl: `${SITE_URL}/05-errors/flip-deduplicated/`,
    markdownUrl: `${SITE_URL}/raw/05-errors/flip-deduplicated.md`,
    summary: 'Duplicate mutation retry coalesced by the BLAKE3 FLIP fenced lease gatekeeper; cached receipt returned safely.',
  },
  HCAP_HOLDER_MISMATCH: {
    code: 'HCAP_HOLDER_MISMATCH',
    layer: 'L4',
    htmlUrl: `${SITE_URL}/05-errors/hcap-holder-mismatch/`,
    markdownUrl: `${SITE_URL}/raw/05-errors/hcap-holder-mismatch.md`,
    summary: 'Presented HCapTokenV3 capability is bound to a different HgeiV3 holder keypair than the active session.',
  },
  HCAP_REVOKED_CCBF: {
    code: 'HCAP_REVOKED_CCBF',
    layer: 'L4',
    htmlUrl: `${SITE_URL}/05-errors/hcap-revoked-ccbf/`,
    markdownUrl: `${SITE_URL}/raw/05-errors/hcap-revoked-ccbf.md`,
    summary: 'Capability ID matched the 512-byte Cascading Bloom Filter (CCBF) broadcast over the P0 control lane.',
  },
  '0x04': {
    code: '0x04',
    layer: 'L5',
    htmlUrl: `${SITE_URL}/05-errors/0x04-human-enclave/`,
    markdownUrl: `${SITE_URL}/raw/05-errors/0x04-human-enclave.md`,
    summary: 'Missing, expired, or parameter-mismatched Ed25519 Human Enclave (HITL) approval signature on a sensitive operation.',
  },
  '0x05': {
    code: '0x05',
    layer: 'L5',
    htmlUrl: `${SITE_URL}/05-errors/0x05-ai-taint/`,
    markdownUrl: `${SITE_URL}/raw/05-errors/0x05-ai-taint.md`,
    summary: 'Untrusted wire Tainted<T> provenance payload attempted to enter a privileged sink without explicit sanitization.',
  },
};

function collectFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectFiles(full));
    } else if (entry.isFile() && /\.(md|mdx)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

function parseFrontmatter(raw) {
  const m = raw.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);
  if (!m) return { title: '', description: '', body: raw };
  const fm = m[1];
  const body = m[2];
  const titleMatch = fm.match(/^title:\s*(.+)$/m);
  const descMatch = fm.match(/^description:\s*(.+)$/m);
  return {
    title: titleMatch ? titleMatch[1].trim().replace(/^["']|["']$/g, '') : '',
    description: descMatch ? descMatch[1].trim().replace(/^["']|["']$/g, '') : '',
    body,
  };
}

function loadFaqPlaintext() {
  const faqDataPath = path.join(rootDir, 'src', 'data', 'faqData.ts');
  if (!fs.existsSync(faqDataPath)) return '';
  const src = fs.readFileSync(faqDataPath, 'utf8');
  const qMatches = [...src.matchAll(/question:\s*'([^']+)'[\s\S]*?answer:\s*\n?\s*'([^']+)'/g)];
  if (!qMatches.length) return '';
  return qMatches
    .map((m, idx) => `## Q${idx + 1}: ${m[1]}\n\n${m[2]}`)
    .join('\n\n');
}

function cleanMdxBody(body, relPath, faqRendered) {
  if (relPath === 'index.mdx') {
    return [
      '# HyperII v3.1.0 GA — Unified Identity-First, Post-Quantum, Capability-Secured Binary Communication Architecture',
      '',
      'HyperII v3.1.0 GA (100% wire-compatible with HyperII v3.0 Protocol) gives modern applications fast, end-to-end encrypted communication that blocks stolen-token attacks, stops duplicate transactions, and keeps AI actions under human control automatically.',
      '',
      '## Quick Install Commands',
      '',
      `- **Windows Smart Installer (.exe, asInvoker):** ${WIN_EXE_URL}`,
      '- **Quick Scaffold (Node.js):** `npx @hyperii/client init my-app --preset web-app --yes`',
      '- **Rust Server / Library:** `cargo add hyperii`',
      '- **Browser WASM & TypeScript SDK:** `npm install @hyperii/client`',
      '- **Universal AI Agent Skill:** `npx skills add hyperii-protocol/hyperii`',
      '- **Docker / GHCR Distroless Server:** `docker pull ghcr.io/hyperii-protocol/hyperii-server:v3.1.0`',
      '',
      '## Primary Entry Points',
      '',
      `- [Introduction to HyperII v3.0](${SITE_URL}/01-overview/) ([raw Markdown](${SITE_URL}/raw/01-overview/index.md))`,
      `- [Installation Guide (Windows .exe, CLI, Rust, npm & Docker)](${SITE_URL}/02-quickstarts/installation/) ([raw Markdown](${SITE_URL}/raw/02-quickstarts/installation.md))`,
      `- [Five-Layer Defense Model](${SITE_URL}/01-overview/five-layer-defense/) ([raw Markdown](${SITE_URL}/raw/01-overview/five-layer-defense.md))`,
      `- [Error Reference Explorer](${SITE_URL}/05-errors/) ([raw Markdown](${SITE_URL}/raw/05-errors/index.md))`,
      `- [AI Agent Exploration & Recipes](${SITE_URL}/07-agents/using-ai-agents/) ([raw Markdown](${SITE_URL}/raw/07-agents/using-ai-agents.md))`,
    ].join('\n');
  }

  let cleaned = body
    // Strip MDX import declarations cleanly
    .replace(/^import\s+[\s\S]*?;\s*$/gm, '')
    .replace(/^import\s+.*$/gm, '')
    // Convert custom HTML download card to clean Markdown
    .replace(
      /<div class="h2-download-card">[\s\S]*?<\/div>\s*/g,
      `> **Official v3.1.0 GA Download:** [HyperII-Setup-v3.1.0-win-x64.exe](${WIN_EXE_URL}) | [hyperii-skill.zip](${SITE_URL}/skills/hyperii-skill.zip)\n\n`
    )
    .replace(
      /<SetupCommandBuilder\s*\/>/g,
      'Use `npx @hyperii/client init my-app --preset web-app --frontend react-vite --style tailwind --dashboard --with-agent-skill auto --yes` or `hyperii init ...` (100% flag parity).'
    )
    // Convert flow boxes to fenced plain-text blocks
    .replace(/<div class="h2-flow-box">\s*([\s\S]*?)\s*<\/div>/g, (_, inner) => {
      const decoded = inner
        .replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>')
        .replace(/&amp;/g, '&')
        .trim();
      return `\n\`\`\`text\n${decoded}\n\`\`\`\n`;
    })
    // Convert Starlight Tabs / TabItem / Steps
    .replace(/<Tabs[^>]*>/g, '')
    .replace(/<\/Tabs>/g, '')
    .replace(/<TabItem\s+label=["']([^"']+)["'][^>]*>/g, '\n#### $1\n')
    .replace(/<\/TabItem>/g, '')
    .replace(/<\/?Steps>/g, '')
    // Replace interactive component tags
    .replace(
      /<ErrorExplorer\s*\/>/g,
      `See individual error documentation pages under ${SITE_URL}/05-errors/ or consult ${SITE_URL}/ai-manifest.json (errorCodeIndex).`
    )
    .replace(/\{HYPERII_FAQ_ITEMS\.map[\s\S]*?\)\}/g, '')
    // Convert Starlight admonitions (:::note[Title] ... :::)
    .replace(/:::(\w+)\[([^\]]+)\]/g, '\n> **$2**')
    .replace(/^:::$/gm, '')
    .replace(/:::/g, '')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  if (relPath === '01-overview/faq.mdx' && faqRendered) {
    cleaned = `${cleaned}\n\n${faqRendered}`.trim();
  }

  return cleaned;
}

function extractHeadings(markdown) {
  const headings = [];
  let inCode = false;
  for (const line of markdown.split(/\r?\n/)) {
    if (line.trim().startsWith('```')) {
      inCode = !inCode;
      continue;
    }
    if (inCode) continue;
    const m = line.match(/^#{1,3}\s+(.+)$/);
    if (m) {
      headings.push(m[1].trim().replace(/`/g, ''));
    }
  }
  return headings;
}

function countWords(text) {
  const stripped = text.replace(/```[\s\S]*?```/g, ' ').replace(/[#>*`|_\[\]()-]/g, ' ');
  return stripped.split(/\s+/).filter(Boolean).length;
}

function escapeYaml(str) {
  return JSON.stringify(str ?? '');
}

// Recreate public/raw cleanly on every build
if (fs.existsSync(rawDir)) {
  fs.rmSync(rawDir, { recursive: true, force: true });
}
fs.mkdirSync(rawDir, { recursive: true });

// Mirror canonical agentskills.io bundle (skills/hyperii) into public/skills/hyperii
// and emit a zero-dependency spec-compliant ZIP archive (public/skills/hyperii-skill.zip)
let mirroredSkillFiles = [];
function copyDirRecursive(src, dest, base = src) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursive(srcPath, destPath, base);
    } else {
      fs.copyFileSync(srcPath, destPath);
      mirroredSkillFiles.push(path.relative(base, srcPath).replace(/\\/g, '/'));
    }
  }
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) {
      c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function writeSpecZip(zipPath, entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name, 'utf8');
    const compressed = zlib.deflateRawSync(data, { level: 9 });
    const checksum = crc32(data);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0); // Local file header signature
    localHeader.writeUInt16LE(20, 4); // Version needed (2.0)
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHeader.writeUInt16LE(8, 8); // Compression method: Deflate
    localHeader.writeUInt16LE(0, 10); // Mod time
    localHeader.writeUInt16LE(0x5a21, 12); // Mod date (deterministic)
    localHeader.writeUInt32LE(checksum, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(data.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);
    localParts.push(localHeader, nameBuf, compressed);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0); // Central directory signature
    centralHeader.writeUInt16LE(20, 4); // Version made by
    centralHeader.writeUInt16LE(20, 6); // Version needed
    centralHeader.writeUInt16LE(0x0800, 8); // UTF-8 flag
    centralHeader.writeUInt16LE(8, 10); // Deflate
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0x5a21, 14);
    centralHeader.writeUInt32LE(checksum, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(data.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);
    centralParts.push(centralHeader, nameBuf);

    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralSize = centralParts.reduce((sum, b) => sum + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); // End of central directory signature
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralSize, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  fs.mkdirSync(path.dirname(zipPath), { recursive: true });
  fs.writeFileSync(zipPath, Buffer.concat([...localParts, ...centralParts, eocd]));
}

if (fs.existsSync(canonicalSkillDir)) {
  if (fs.existsSync(publicSkillDir)) {
    fs.rmSync(publicSkillDir, { recursive: true, force: true });
  }
  copyDirRecursive(canonicalSkillDir, publicSkillDir);
  mirroredSkillFiles.sort();

  const zipEntries = mirroredSkillFiles.map((rel) => {
    const raw = fs.readFileSync(path.join(canonicalSkillDir, rel), 'utf8').replace(/\r\n/g, '\n');
    return { name: `hyperii/${rel}`, data: Buffer.from(raw, 'utf8') };
  });
  writeSpecZip(publicSkillZipPath, zipEntries);
}

const allFiles = collectFiles(docsDir).filter((f) => {
  const rel = path.relative(docsDir, f).replace(/\\/g, '/');
  return rel !== '404.md' && rel !== '404.mdx';
});

allFiles.sort((a, b) => {
  const ra = path.relative(docsDir, a).replace(/\\/g, '/');
  const rb = path.relative(docsDir, b).replace(/\\/g, '/');
  const sa = ra.includes('/') ? ORDERED_SECTIONS.indexOf(ra.split('/')[0]) : 0;
  const sb = rb.includes('/') ? ORDERED_SECTIONS.indexOf(rb.split('/')[0]) : 0;
  if (sa !== sb) return sa - sb;
  // Prioritize installation.mdx first inside 02-quickstarts
  if (ra.startsWith('02-quickstarts/') && rb.startsWith('02-quickstarts/')) {
    if (ra.endsWith('installation.mdx')) return -1;
    if (rb.endsWith('installation.mdx')) return 1;
  }
  // Prioritize index.* first inside any section
  const aIdx = /\/index\.(md|mdx)$/.test(ra);
  const bIdx = /\/index\.(md|mdx)$/.test(rb);
  if (aIdx !== bIdx) return aIdx ? -1 : 1;
  return ra.localeCompare(rb);
});

const faqRendered = loadFaqPlaintext();
const pages = [];
const fullCorpusChunks = [
  '# HyperII v3.1.0 GA — Complete Documentation Corpus (llms-full.txt)',
  '',
  `> Canonical Site: ${SITE_URL}/`,
  `> AI Manifest (JSON): ${SITE_URL}/ai-manifest.json`,
  `> Official Agent Skill (SKILL.md): ${SITE_URL}/skills/hyperii/SKILL.md`,
  `> Concise Router: ${SITE_URL}/llms.txt`,
  `> Per-Page Markdown Mirrors: ${SITE_URL}/raw/<slug>.md`,
  `> Agent Rules: ${SITE_URL}/AGENTS.md`,
  `> Repository: ${REPO_URL}`,
  `> Windows Smart Installer (.exe, asInvoker): ${WIN_EXE_URL}`,
  '> Rust Facade Crate: hyperii@3.1.0 (12 crates, MSRV 1.93) | npm SDK: @hyperii/client@3.1.0 (SLSA Level 3) | Wire Protocol: HyperII v3.0',
  '> License: Dual Apache-2.0 OR MIT',
  '',
];

for (const file of allFiles) {
  const rel = path.relative(docsDir, file).replace(/\\/g, '/');
  const isHome = rel === 'index.mdx' || rel === 'index.md';
  const section = isHome ? 'root' : rel.split('/')[0];
  const rawRel = rel.replace(/\.(md|mdx)$/, '.md');
  const slug = isHome ? '' : rel.replace(/\.(md|mdx)$/, '').replace(/\/index$/, '');
  const htmlUrl = isHome ? `${SITE_URL}/` : `${SITE_URL}/${slug}/`;
  const markdownUrl = `${SITE_URL}/raw/${rawRel}`;

  const { title, description, body } = parseFrontmatter(fs.readFileSync(file, 'utf8'));
  const cleaned = cleanMdxBody(body, rel, faqRendered);
  const headings = extractHeadings(cleaned);
  const wordCount = countWords(cleaned);

  // 1. Write clean per-page Markdown mirror under public/raw/<rawRel>
  const outRawPath = path.join(rawDir, rawRel);
  fs.mkdirSync(path.dirname(outRawPath), { recursive: true });
  const rawDoc = [
    '---',
    `source_url: ${escapeYaml(htmlUrl)}`,
    `markdown_url: ${escapeYaml(markdownUrl)}`,
    `title: ${escapeYaml(title || slug || 'HyperII v3.0.0 GA Documentation')}`,
    `section: ${escapeYaml(SECTION_TITLES[section] || section)}`,
    'version: "3.1.0"',
    `description: ${escapeYaml(description)}`,
    '---',
    '',
    cleaned,
    '',
  ].join('\n');
  fs.writeFileSync(outRawPath, rawDoc, 'utf8');

  pages.push({
    id: isHome ? 'index' : slug,
    title: title || slug,
    section,
    sectionTitle: SECTION_TITLES[section] || section,
    description,
    htmlUrl,
    markdownUrl,
    headings,
    wordCount,
  });

  // 2. Append chunk-delimited entry to llms-full.txt
  fullCorpusChunks.push('================================================================================');
  fullCorpusChunks.push(`PAGE_URL: ${htmlUrl}`);
  fullCorpusChunks.push(`RAW_MD_URL: ${markdownUrl}`);
  fullCorpusChunks.push(`SECTION: ${SECTION_TITLES[section] || section}`);
  fullCorpusChunks.push(`TITLE: ${title || slug}`);
  if (description) fullCorpusChunks.push(`DESCRIPTION: ${description}`);
  fullCorpusChunks.push('================================================================================');
  fullCorpusChunks.push('');
  fullCorpusChunks.push(cleaned);
  fullCorpusChunks.push('');
}

// Write public/llms-full.txt
const llmsFullPath = path.join(publicDir, 'llms-full.txt');
fs.writeFileSync(llmsFullPath, fullCorpusChunks.join('\n'), 'utf8');

// Write public/ai-manifest.json
const manifest = {
  protocol: 'HyperII',
  version: '3.1.0',
  protocolVersion: '3.0.0',
  status: 'GA',
  license: 'Apache-2.0 OR MIT',
  msrv: '1.93',
  crateCount: 12,
  siteUrl: SITE_URL,
  repository: REPO_URL,
  generatedAt: new Date().toISOString(),
  downloads: {
    windowsInstallerExe: WIN_EXE_URL,
    windowsInstallerSha256Url: `${WIN_EXE_URL}.sha256`,
    installationGuide: `${SITE_URL}/02-quickstarts/installation/`,
    cratesIo: 'https://crates.io/crates/hyperii',
    docsRs: 'https://docs.rs/hyperii',
    npmClient: 'https://www.npmjs.com/package/@hyperii/client',
    ghcrContainer: 'ghcr.io/hyperii-protocol/hyperii-server:v3.1.0',
    llmsTxt: `${SITE_URL}/llms.txt`,
    llmsFullTxt: `${SITE_URL}/llms-full.txt`,
    agentsMd: `${SITE_URL}/AGENTS.md`,
    skillMd: `${SITE_URL}/skills/hyperii/SKILL.md`,
    skillZip: `${SITE_URL}/skills/hyperii-skill.zip`,
    sitemapIndex: `${SITE_URL}/sitemap-index.xml`,
  },
  skill: {
    name: 'hyperii',
    version: '3.1.0',
    protocolVersion: '3.0.0',
    standard: 'agentskills.io/v1',
    fileCount: mirroredSkillFiles.length,
    skillMdUrl: `${SITE_URL}/skills/hyperii/SKILL.md`,
    skillZipUrl: `${SITE_URL}/skills/hyperii-skill.zip`,
    references: mirroredSkillFiles
      .filter((f) => f.startsWith('references/'))
      .map((f) => `${SITE_URL}/skills/hyperii/${f}`),
    assets: mirroredSkillFiles
      .filter((f) => f.startsWith('assets/'))
      .map((f) => `${SITE_URL}/skills/hyperii/${f}`),
    scripts: mirroredSkillFiles
      .filter((f) => f.startsWith('scripts/'))
      .map((f) => `${SITE_URL}/skills/hyperii/${f}`),
    verifyScriptUrl: `${SITE_URL}/skills/hyperii/scripts/verify-workspace.mjs`,
    securityAuditScriptUrl: `${SITE_URL}/skills/hyperii/scripts/audit-security-invariants.mjs`,
    installCommands: {
      npxSkillsAdd: 'npx skills add hyperii-protocol/hyperii',
      rust: 'hyperii skill install --target auto',
      npm: 'npx @hyperii/client skill install --target auto',
      globalClaude: 'npx @hyperii/client skill install --target claude --global',
      allAgents: 'npx @hyperii/client skill install --target all',
    },
    supportedTargets: [
      'auto',
      'agents',
      'claude',
      'cursor',
      'codex',
      'agy',
      'gemini',
      'windsurf',
      'copilot',
      'openclaw',
      'all',
    ],
  },
  quickCommands: {
    windowsInstallerDownload: WIN_EXE_URL,
    scaffoldNpm: 'npx @hyperii/client init my-app --preset web-app --yes',
    scaffoldNpmFullStack:
      'npx @hyperii/client init my-app --preset web-app --frontend react-vite --style tailwind --lang ts --dashboard --db sqlite --with-agent-skill auto --yes',
    scaffoldRust: 'cargo install hyperii-cli --locked && hyperii init my-app --preset web-app --yes',
    installSkillNpm: 'npx @hyperii/client skill install --target auto',
    installSkillRust: 'hyperii skill install --target auto',
    addRustCrate: 'cargo add hyperii',
    addBrowserSdk: 'npm install @hyperii/client',
    pullDocker: 'docker pull ghcr.io/hyperii-protocol/hyperii-server:v3.1.0',
    verifyVectors: 'hyperii verify-vectors',
    certifyConformance: 'hyperii certify',
    verifySlsaProvenance: 'npm audit signatures',
  },
  errorCodeIndex: ERROR_CODE_INDEX,
  pageCount: pages.length,
  pages,
};

const manifestPath = path.join(publicDir, 'ai-manifest.json');
fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');

// Write public/llms.txt (precision router linking both HTML & clean /raw/*.md)
const llmsLines = [
  '# HyperII v3.1.0 GA (HyperII v3.0 Protocol)',
  '',
  '> Unified Identity-First, Post-Quantum, Zero-Copy, Capability-Secured, AI-Safe Binary Application Communication Architecture (`#![forbid(unsafe_code)]` Rust 12-crate workspace + Browser WebAssembly/TypeScript `@hyperii/client` + least-privilege `asInvoker` Windows Smart Installer `.exe` + 14-file `agentskills.io/v1` AI Agent Skill).',
  '',
  '## AI Agent Fast-Fetch Protocol',
  '',
  `- **Official Cross-Agent Skill (agentskills.io/v1 — 14 files):** Fetch ${SITE_URL}/skills/hyperii/SKILL.md, download the web-chat uploadable ZIP at ${SITE_URL}/skills/hyperii-skill.zip, or install via \`npx skills add hyperii-protocol/hyperii\` / \`npx @hyperii/client skill install --target all\` / \`hyperii skill install --target all\`.`,
  `- **Structured Discovery (JSON):** Fetch ${SITE_URL}/ai-manifest.json for the complete machine-readable catalog of all pages, headings, download URLs, quick commands, skill assets, and wire error codes.`,
  `- **Low-Token Per-Page Context (Markdown):** Fetch individual clean Markdown mirrors at ${SITE_URL}/raw/<slug>.md (also linked via \`<link rel="alternate" type="text/markdown">\` on every HTML page).`,
  `- **Full Single-File Corpus:** Fetch ${SITE_URL}/llms-full.txt for chunk-delimited complete documentation.`,
  `- **Engineering Invariants:** Fetch ${SITE_URL}/AGENTS.md before modifying or generating HyperII code.`,
  '',
  '## Official v3.1.0 GA Distributions',
  '',
  `- **Windows Smart Installer (.exe, asInvoker):** ${WIN_EXE_URL}`,
  `- **Rust Facade Crate (12 crates, MSRV 1.93):** https://crates.io/crates/hyperii (\`cargo add hyperii\`)`,
  `- **Browser WASM & TypeScript SDK (SLSA Level 3):** https://www.npmjs.com/package/@hyperii/client (\`npm install @hyperii/client\`)`,
  `- **Distroless OCI Container:** \`docker pull ghcr.io/hyperii-protocol/hyperii-server:v3.1.0\``,
  `- **Source Repository:** ${REPO_URL}`,
  '',
];

for (const secKey of ORDERED_SECTIONS) {
  const secPages = pages.filter((p) => p.section === secKey);
  if (!secPages.length) continue;
  llmsLines.push(`## ${SECTION_TITLES[secKey] || secKey}`);
  llmsLines.push('');
  for (const p of secPages) {
    llmsLines.push(`- [${p.title}](${p.htmlUrl}) ([raw .md](${p.markdownUrl})): ${p.description}`);
  }
  llmsLines.push('');
}

const llmsTxtPath = path.join(publicDir, 'llms.txt');
fs.writeFileSync(llmsTxtPath, llmsLines.join('\n'), 'utf8');

console.log(
  `[ai-assets] Emitted ${pages.length} raw Markdown mirrors in public/raw/, mirrored ${mirroredSkillFiles.length} skill files to public/skills/hyperii/ + hyperii-skill.zip (${fs.existsSync(publicSkillZipPath) ? fs.statSync(publicSkillZipPath).size : 0} B), ai-manifest.json (${fs.statSync(manifestPath).size} B), llms.txt (${fs.statSync(llmsTxtPath).size} B), and llms-full.txt (${fs.statSync(llmsFullPath).size} B).`
);
