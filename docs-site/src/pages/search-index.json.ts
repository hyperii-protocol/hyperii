import type { APIRoute } from 'astro';
import { getCollection } from 'astro:content';

const SECTION_META: Record<string, { key: string; label: string }> = {
  '01-overview': { key: 'overview', label: 'Overview' },
  '02-quickstarts': { key: 'quickstarts', label: 'Quickstarts' },
  '03-guides': { key: 'guides', label: 'Guides' },
  '04-specification': { key: 'specification', label: 'Spec' },
  '05-errors': { key: 'errors', label: 'Errors' },
  '06-operations': { key: 'operations', label: 'Operations' },
  '07-agents': { key: 'agents', label: 'AI Agents' },
};

function slugifyHeading(text: string): string {
  return text
    .toLowerCase()
    .replace(/`([^`]+)`/g, '$1')
    .replace(/<[^>]+>/g, '')
    .replace(/[^a-z0-9\s-]/g, '')
    .trim()
    .replace(/\s+/g, '-')
    .replace(/-+/g, '-');
}

function extractHeadings(md: string): Array<{ text: string; slug: string }> {
  const headings: Array<{ text: string; slug: string }> = [];
  const lines = md.split(/\r?\n/);
  let inCode = false;
  for (const line of lines) {
    if (line.trim().startsWith('```')) {
      inCode = !inCode;
      continue;
    }
    if (inCode) continue;
    const m = /^(#{2,3})\s+(.+?)\s*$/.exec(line);
    if (m) {
      const cleanText = m[2]
        .replace(/`([^`]+)`/g, '$1')
        .replace(/\*\*([^*]+)\*\*/g, '$1')
        .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
        .trim();
      const slug = slugifyHeading(cleanText);
      if (cleanText && slug) {
        headings.push({ text: cleanText, slug });
      }
    }
  }
  return headings.slice(0, 14);
}

function stripMarkdown(md: string): string {
  return md
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/:::[^\n]*\n/g, ' ')
    .replace(/:::/g, ' ')
    .replace(/^import\s+.*$/gm, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/!\[([^\]]*)\]\([^)]+\)/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/[`*_~#>|]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

const CODE_REGEX =
  /\b(0x04|0x05|AEAD_TAG_FAIL|REPLAY_DROPPED|FLIP_DEDUPLICATED|HCAP_HOLDER_MISMATCH|HCAP_REVOKED_CCBF|X-Wing|ML-KEM-768|X25519|ChaCha20-Poly1305|HgeiV3|HCapTokenV3|CCBF|FLIP|CPCP|HES-Aligned|Tainted|HITL|SLSA|OIDC|TV-[1-4]|WASM|GHCR|rustup|winget|wsl)\b/gi;

export const GET: APIRoute = async () => {
  const entries = await getCollection('docs');

  const records = entries
    .filter((entry) => entry.id !== '404' && entry.id !== 'index')
    .map((entry) => {
      const rawBody = entry.body ?? '';
      const id = entry.id.replace(/\/index$/, '');
      const url = `/${id}/`;
      const topSegment = id.split('/')[0] ?? '';
      const sec = SECTION_META[topSegment] ?? { key: 'overview', label: 'Docs' };
      const headings = extractHeadings(rawBody);
      const plain = stripMarkdown(rawBody);
      const wordCount = plain ? plain.split(/\s+/).length : 0;
      const readMin = Math.max(1, Math.round(wordCount / 210));

      const codeSet = new Set<string>();
      const combinedForCodes = `${entry.data.title} ${entry.data.description ?? ''} ${rawBody}`;
      for (const m of combinedForCodes.matchAll(CODE_REGEX)) {
        codeSet.add(m[1]);
      }

      return {
        url,
        section: sec.key,
        sectionLabel: sec.label,
        title: entry.data.title,
        description: entry.data.description ?? '',
        headings,
        codes: Array.from(codeSet).slice(0, 14),
        body: plain.slice(0, 6000),
        readMin,
      };
    })
    .sort((a, b) => a.url.localeCompare(b.url));

  return new Response(JSON.stringify({ version: '3.0.0', count: records.length, docs: records }), {
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'public, max-age=3600',
    },
  });
};
