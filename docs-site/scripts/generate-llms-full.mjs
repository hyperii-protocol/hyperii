import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const docsDir = path.join(rootDir, 'src', 'content', 'docs');
const outFile = path.join(rootDir, 'public', 'llms-full.txt');

const ORDERED_SECTIONS = [
  '01-overview',
  '02-quickstarts',
  '03-guides',
  '04-specification',
  '05-errors',
  '06-operations',
  '07-agents',
];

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

function cleanMdxBody(body) {
  return body
    .replace(/^import\s+.*$/gm, '')
    .replace(/<Tabs[^>]*>/g, '')
    .replace(/<\/Tabs>/g, '')
    .replace(/<TabItem\s+label=["']([^"']+)["'][^>]*>/g, '\n#### $1\n')
    .replace(/<\/TabItem>/g, '')
    .replace(/<\/?Steps>/g, '')
    .replace(/<ErrorExplorer\s*\/>/g, 'See the interactive Error Catalog pages under /05-errors/ for full remediation guides.')
    .replace(/\{HYPERII_FAQ_ITEMS\.map[\s\S]*?\)\}/g, '')
    .replace(/:::(\w+)\[([^\]]+)\]/g, '\n> **$2**')
    .replace(/:::/g, '')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function loadFaqPlaintext() {
  const faqDataPath = path.join(rootDir, 'src', 'data', 'faqData.ts');
  if (!fs.existsSync(faqDataPath)) return '';
  const src = fs.readFileSync(faqDataPath, 'utf8');
  const qMatches = [...src.matchAll(/question:\s*'([^']+)'[\s\S]*?answer:\s*\n?\s*'([^']+)'/g)];
  if (!qMatches.length) return '';
  return qMatches
    .map((m, idx) => `### Q${idx + 1}: ${m[1]}\n\n${m[2]}`)
    .join('\n\n');
}

const allFiles = collectFiles(docsDir).filter((f) => {
  const rel = path.relative(docsDir, f).replace(/\\/g, '/');
  return rel !== 'index.mdx' && rel !== '404.md';
});

allFiles.sort((a, b) => {
  const ra = path.relative(docsDir, a).replace(/\\/g, '/');
  const rb = path.relative(docsDir, b).replace(/\\/g, '/');
  const sa = ORDERED_SECTIONS.indexOf(ra.split('/')[0]);
  const sb = ORDERED_SECTIONS.indexOf(rb.split('/')[0]);
  if (sa !== sb) return sa - sb;
  return ra.localeCompare(rb);
});

const faqRendered = loadFaqPlaintext();
const chunks = [
  '# HyperII v3.0.0 GA — Complete Documentation Corpus (llms-full.txt)',
  '',
  '> Canonical Site: https://hyperii.pages.dev/',
  '> Concise Index: https://hyperii.pages.dev/llms.txt',
  '> Agent Rules: https://hyperii.pages.dev/AGENTS.md',
  '> Repository: https://github.com/hyperii-protocol/hyperii',
  '> Rust Facade Crate: hyperii@3.0.0 (MSRV 1.93) | npm SDK: @hyperii/client@3.0.0 (SLSA Level 3)',
  '> License: Dual Apache-2.0 OR MIT',
  '',
  '---',
  '',
];

for (const file of allFiles) {
  const rel = path.relative(docsDir, file).replace(/\\/g, '/');
  const slug = rel.replace(/\.(md|mdx)$/, '').replace(/\/index$/, '');
  const url = `https://hyperii.pages.dev/${slug}/`;
  const { title, description, body } = parseFrontmatter(fs.readFileSync(file, 'utf8'));
  let cleaned = cleanMdxBody(body);
  if (rel === '01-overview/faq.mdx' && faqRendered) {
    cleaned = `${cleaned}\n\n${faqRendered}`.trim();
  }
  chunks.push(`## ${title || slug}`);
  chunks.push(`Source: ${url}`);
  if (description) chunks.push(`Summary: ${description}`);
  chunks.push('');
  chunks.push(cleaned);
  chunks.push('');
  chunks.push('---');
  chunks.push('');
}

fs.writeFileSync(outFile, chunks.join('\n'), 'utf8');
console.log(`[llms-full] Generated ${outFile} (${allFiles.length} pages, ${fs.statSync(outFile).size} bytes)`);
