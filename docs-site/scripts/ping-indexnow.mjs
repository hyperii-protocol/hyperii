import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

const HOST = 'hyperii.pages.dev';
const ORIGIN = `https://${HOST}`;
const INDEXNOW_KEY = 'a81309d147414265dc503fbe97a0a55f';
const KEY_LOCATION = `${ORIGIN}/${INDEXNOW_KEY}.txt`;
const SITEMAP_URL = `${ORIGIN}/sitemap-0.xml`;
const LOCAL_SITEMAP = path.join(rootDir, 'dist', 'sitemap-0.xml');

function extractUrlsFromSitemap(xml) {
  const urls = [];
  for (const match of xml.matchAll(/<loc>(https:\/\/hyperii\.pages\.dev[^<]+)<\/loc>/g)) {
    urls.push(match[1].trim());
  }
  return Array.from(new Set(urls));
}

async function verifyKeyFile(maxAttempts = 6, delayMs = 15000) {
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const res = await fetch(KEY_LOCATION, {
        headers: { 'User-Agent': 'HyperII-IndexNow-Notifier/3.0' },
      });
      const text = (await res.text()).trim();
      if (res.ok && text === INDEXNOW_KEY) {
        console.log(`[indexnow] Verified public key file at ${KEY_LOCATION} (HTTP ${res.status})`);
        return true;
      }
      console.log(
        `[indexnow] Attempt ${attempt}/${maxAttempts}: ${KEY_LOCATION} returned HTTP ${res.status} (bodyLen=${text.length})`,
      );
    } catch (err) {
      console.log(`[indexnow] Attempt ${attempt}/${maxAttempts}: fetch error ${err.message}`);
    }
    if (attempt < maxAttempts) {
      await new Promise((r) => setTimeout(r, delayMs));
    }
  }
  return false;
}

async function loadUrlList() {
  try {
    const res = await fetch(SITEMAP_URL, {
      headers: { 'User-Agent': 'HyperII-IndexNow-Notifier/3.0' },
    });
    if (res.ok) {
      const xml = await res.text();
      const urls = extractUrlsFromSitemap(xml);
      if (urls.length > 0) {
        console.log(`[indexnow] Loaded ${urls.length} live URLs from ${SITEMAP_URL}`);
        return urls;
      }
    }
  } catch (err) {
    console.log(`[indexnow] Live sitemap fetch skipped (${err.message}); falling back to local dist.`);
  }

  if (fs.existsSync(LOCAL_SITEMAP)) {
    const xml = fs.readFileSync(LOCAL_SITEMAP, 'utf8');
    const urls = extractUrlsFromSitemap(xml);
    console.log(`[indexnow] Loaded ${urls.length} URLs from local ${LOCAL_SITEMAP}`);
    return urls;
  }

  return [];
}

async function main() {
  const dryRun = process.argv.includes('--dry-run');
  const urlList = await loadUrlList();
  if (urlList.length === 0) {
    console.error('[indexnow] No URLs found in sitemap; skipping submission.');
    process.exit(0);
  }

  const payload = {
    host: HOST,
    key: INDEXNOW_KEY,
    keyLocation: KEY_LOCATION,
    urlList,
  };

  if (dryRun) {
    console.log('[indexnow] --dry-run payload preview:', JSON.stringify({ ...payload, urlCount: urlList.length }, null, 2));
    return;
  }

  const keyReady = await verifyKeyFile();
  if (!keyReady) {
    console.warn('[indexnow] Key file not yet live on Cloudflare Pages; skipping ping cleanly.');
    process.exit(0);
  }

  const res = await fetch('https://api.indexnow.org/indexnow', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'User-Agent': 'HyperII-IndexNow-Notifier/3.0',
    },
    body: JSON.stringify(payload),
  });

  const body = await res.text();
  if (res.status === 200 || res.status === 202) {
    console.log(
      `[indexnow] SUCCESS: Submitted ${urlList.length} URLs to api.indexnow.org (HTTP ${res.status})`,
    );
  } else {
    console.warn(
      `[indexnow] Non-200/202 response from api.indexnow.org: HTTP ${res.status} — ${body.slice(0, 300)}`,
    );
  }
}

main().catch((err) => {
  console.warn('[indexnow] Non-fatal error:', err);
  process.exit(0);
});
