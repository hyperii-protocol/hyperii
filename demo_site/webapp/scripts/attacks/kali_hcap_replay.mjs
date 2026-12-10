#!/usr/bin/env node
/**
 * Viva Attack Script #1 — Stolen Credential Replay, Offline Attenuation & CCBF Revocation
 *
 * Demonstrates side-by-side against localhost or 192.168.19.1 (and optionally via Burp --proxy):
 *   Act 1 (Legacy REST):  Stolen Admin Bearer JWT replayed from Kali -> SUCCEEDS (HTTP 201 Created!)
 *   Act 2 (HyperII v3.0): Tampered PoP rejected at handshake; Stolen Admin HCapTokenV3 replayed over
 *                         Kali's authenticated X-Wing session -> BLOCKED COLD (403 audience_hgei mismatch!)
 *   Act 3 (Examiner Twist): Admin offline-delegates read-only child HCap (op=5, budget=5) in WASM ->
 *                         Kali reads OP_POSTS_LIST (200 OK) -> Kali attempts OP_POSTS_DELETE (403) ->
 *                         Kali flips 1 bit of child token (403 Invalid Ed25519 signature) ->
 *                         Admin revokes child in O(1) CCBF -> Kali retries OP_POSTS_LIST (403 CCBF revoked!)
 */
import assert from 'node:assert/strict';
import {
  HyperIIClient,
  OP_AUTH_LOGIN,
  OP_HCAP_REVOKE,
  OP_POSTS_CREATE,
  OP_POSTS_DELETE,
  OP_POSTS_LIST,
  bytesToHex,
  hexToBytes,
  parseCliArgs,
  requestJson,
} from './hyperii_client_lib.mjs';

const args = parseCliArgs(process.argv.slice(2));
const scheme = args.tls ? 'https' : 'http';
const wsScheme = args.tls ? 'wss' : 'ws';
const LEGACY_URL = `${scheme}://${args.host}:3001`;
const HYPERII_HTTP = `${scheme}://${args.host}:4000`;
const HYPERII_WS = `${wsScheme}://${args.host}:4000/hyperii`;

const ADMIN_EMAIL = process.env.VIVA_ADMIN_EMAIL || 'demo@standarddispatch.local';
const ADMIN_PASS = process.env.VIVA_ADMIN_PASS || 'DemoPass123!';

let createdLegacyPostId = null;
const adminClient = new HyperIIClient(HYPERII_WS, `viva-admin-victim-${Date.now()}`);
const kaliClient = new HyperIIClient(HYPERII_WS, `viva-kali-attacker-${Date.now()}`);

try {
  console.log(`\n=== DEFENSE #1 LIVE ATTACK DRILL (Target: ${args.host}) ===`);

  const beforeMetrics = (await requestJson(`${HYPERII_HTTP}/metrics/security`, { proxy: args.proxy })).json;
  const hcapBefore = Number(beforeMetrics.hcap_rejected ?? 0);
  console.log(`[0] Baseline /metrics/security hcap_rejected = ${hcapBefore}`);

  // -------------------------------------------------------------------------
  // ACT 1: LEGACY REST — Stolen Bearer JWT Replayed from Attacker -> SUCCEEDS
  // -------------------------------------------------------------------------
  const legacyLogin = await requestJson(`${LEGACY_URL}/api/auth/login`, {
    method: 'POST',
    body: { email: ADMIN_EMAIL, password: ADMIN_PASS },
    proxy: args.proxy,
  });
  assert.equal(legacyLogin.status, 200, 'Legacy admin login failed');
  const stolenJwt = legacyLogin.json.token;

  const legacyReplay = await requestJson(`${LEGACY_URL}/api/posts`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${stolenJwt}` },
    body: {
      title: `[KALI STOLEN JWT] Legacy Defacement ${Date.now()}`,
      category: 'Security',
      excerpt: 'Replayed stolen Bearer JWT from Kali attacker host.',
      content: 'Legacy REST grants ambient bearer authority with zero session binding.',
      published: true,
    },
    proxy: args.proxy,
  });
  assert.equal(legacyReplay.status, 201, `Expected Legacy 201 Created, got ${legacyReplay.status}`);
  createdLegacyPostId = legacyReplay.json.post.id;
  console.log(`[ACT 1 - LEGACY COMPROMISED] Stolen Bearer JWT created unauthorized post #${createdLegacyPostId} (HTTP 201)!`);

  // Clean up synthetic legacy post immediately after proving compromise
  await requestJson(`${LEGACY_URL}/api/posts/${createdLegacyPostId}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${stolenJwt}` },
    proxy: args.proxy,
  });
  createdLegacyPostId = null;

  // -------------------------------------------------------------------------
  // ACT 2A: HYPERII — Fresh Transcript-Bound Handshake PoP Spoofing -> BLOCKED
  // -------------------------------------------------------------------------
  const spoofClient = new HyperIIClient(HYPERII_WS, `viva-spoof-pop-${Date.now()}`);
  let popRejected = false;
  try {
    await spoofClient.connect({ tamperPop: true });
  } catch {
    popRejected = true;
  } finally {
    spoofClient.close();
  }
  assert.equal(popRejected, true, 'Tampered CLIENT_HELLO PoP signature MUST be rejected!');
  console.log('[ACT 2A - HYPERII BLOCKED] Forged CLIENT_HELLO TransportKeyCert PoP rejected at handshake!');

  // -------------------------------------------------------------------------
  // ACT 2B: HYPERII — Stolen Admin HCapTokenV3 Replayed Over Kali's X-Wing Session -> BLOCKED COLD
  // -------------------------------------------------------------------------
  await adminClient.connect();
  await kaliClient.connect();

  const adminLogin = await adminClient.rpc(OP_AUTH_LOGIN, {
    email: ADMIN_EMAIL,
    password: ADMIN_PASS,
  });
  assert.equal(adminLogin.ok, true, `HyperII admin login failed: ${adminLogin.error}`);
  const adminJwt = adminLogin.data.token;
  const stolenHcapBundle = adminLogin.data.hcapBundle;
  assert.ok(stolenHcapBundle?.chain?.length === 1, 'Missing root HCapTokenV3');

  // Kali replays BOTH Admin's stolen JWT AND stolen root HCapTokenV3 inside Kali's own valid X-Wing session!
  const stolenReplayRes = await kaliClient.rpc(
    OP_POSTS_DELETE,
    { id: 1 },
    {
      token: adminJwt,
      hcapChain: { chain: stolenHcapBundle.chain },
    },
  );
  assert.equal(stolenReplayRes.ok, false, 'Stolen HCapTokenV3 MUST be blocked!');
  assert.equal(stolenReplayRes.status, 403);
  assert.match(stolenReplayRes.error, /Holder-of-Key audience_hgei mismatch/i);
  console.log(`[ACT 2B - HYPERII BLOCKED] Stolen Admin HCap replayed by Kali (${kaliClient.clientHgei.slice(0, 18)}...): ${stolenReplayRes.error}`);

  // -------------------------------------------------------------------------
  // ACT 3: EXAMINER TWIST — Authentic Offline WASM Attenuation + 1-Bit Tamper + O(1) CCBF Revoke
  // -------------------------------------------------------------------------
  const delegated = adminClient.attenuateOffline(stolenHcapBundle, kaliClient.clientHgei, [5], 5, 300);
  const childPresentation = {
    chain: delegated.chain,
    parentTransportPkHex: delegated.parentTransportPkHex,
    parentHcapPkHex: delegated.parentHcapPkHex,
  };

  // 3.1 Valid delegated read-only op=5 succeeds!
  const readOk = await kaliClient.rpc(
    OP_POSTS_LIST,
    { page: 1, limit: 3 },
    { hcapChain: childPresentation, trafficClass: 2 },
  );
  assert.equal(readOk.ok, true, `Valid delegated read failed: ${readOk.error}`);
  console.log(`[ACT 3.1 - EXAMINER TWIST OK] Offline WASM delegated read-only child (ops=[5], budget=5) listed ${readOk.data.posts.length} posts (200 OK)!`);

  // 3.2 Escalation attempt to OP_POSTS_DELETE (9) with valid read-only child -> BLOCKED!
  const escRes = await kaliClient.rpc(
    OP_POSTS_DELETE,
    { id: 1 },
    { token: adminJwt, hcapChain: childPresentation },
  );
  assert.equal(escRes.ok, false);
  assert.match(escRes.error, /Operation ID not granted/i);
  console.log(`[ACT 3.2 - ESCALATION BLOCKED] Read-only child attempting OP_POSTS_DELETE(9): ${escRes.error}`);

  // 3.3 Flip 1 bit in child wire token -> BLOCKED by Ed25519 signature check!
  const tamperedChildBytes = hexToBytes(delegated.chain[1]);
  tamperedChildBytes[120] ^= 0x01;
  const tamperRes = await kaliClient.rpc(
    OP_POSTS_LIST,
    { page: 1, limit: 3 },
    {
      hcapChain: {
        ...childPresentation,
        chain: [delegated.chain[0], bytesToHex(tamperedChildBytes)],
      },
      trafficClass: 2,
    },
  );
  assert.equal(tamperRes.ok, false);
  assert.match(tamperRes.error, /Invalid HCapTokenV3 Ed25519 signature/i);
  console.log(`[ACT 3.3 - TAMPER BLOCKED] 1-bit flip in child HCap: ${tamperRes.error}`);

  // 3.4 Admin revokes child token in O(1) CCBF -> Kali's previously valid read-only child dies instantly!
  const revokeRes = await adminClient.rpc(
    OP_HCAP_REVOKE,
    { tokenIdHex: delegated.childTokenIdHex },
    { token: adminJwt, hcapChain: { chain: stolenHcapBundle.chain } },
  );
  assert.equal(revokeRes.ok, true, `CCBF revoke failed: ${revokeRes.error}`);

  const afterRevokeRes = await kaliClient.rpc(
    OP_POSTS_LIST,
    { page: 1, limit: 3 },
    { hcapChain: childPresentation, trafficClass: 2 },
  );
  assert.equal(afterRevokeRes.ok, false);
  assert.match(afterRevokeRes.error, /Token revoked in CCBF/i);
  console.log(`[ACT 3.4 - CCBF REVOKED] Previously valid child immediately rejected: ${afterRevokeRes.error}`);

  // Verify live /metrics/security counter incremented!
  const afterMetrics = (await requestJson(`${HYPERII_HTTP}/metrics/security`, { proxy: args.proxy })).json;
  const hcapAfter = Number(afterMetrics.hcap_rejected ?? 0);
  assert.ok(hcapAfter >= hcapBefore + 4, `Expected hcap_rejected >= ${hcapBefore + 4}, got ${hcapAfter}`);
  console.log(`[PASS] DEFENSE #1 VERIFIED! /metrics/security hcap_rejected: ${hcapBefore} -> ${hcapAfter}\n`);
} finally {
  if (createdLegacyPostId) {
    try {
      const l = await requestJson(`${LEGACY_URL}/api/auth/login`, {
        method: 'POST',
        body: { email: ADMIN_EMAIL, password: ADMIN_PASS },
      });
      await requestJson(`${LEGACY_URL}/api/posts/${createdLegacyPostId}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${l.json.token}` },
      });
    } catch {
      // best-effort cleanup
    }
  }
  adminClient.close();
  kaliClient.close();
}
