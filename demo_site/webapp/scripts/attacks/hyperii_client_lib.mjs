import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(path.resolve(__dirname, '../../legacy-backend/package.json'));
const WebSocket = require('ws');

const wasmJsPath = path.resolve(__dirname, '../../frontend/src/wasm/hyperii_wasm.js');
const wasmBinPath = path.resolve(__dirname, '../../frontend/src/wasm/hyperii_wasm_bg.wasm');

const wasmMod = await import(`file:///${wasmJsPath.replace(/\\/g, '/')}`);
wasmMod.initSync({ module: fs.readFileSync(wasmBinPath) });
export const { HyperIISession } = wasmMod;

export const TAG_SERVER_HELLO = 0x01;
export const TAG_CLIENT_HELLO = 0x02;
export const TAG_HANDSHAKE_OK = 0x03;
export const TAG_SEALED_FRAME = 0x10;

export const OP_HEALTH_GET = 1n;
export const OP_AUTH_LOGIN = 2n;
export const OP_POSTS_LIST = 5n;
export const OP_POSTS_CREATE = 7n;
export const OP_POSTS_DELETE = 9n;
export const OP_HCAP_REVOKE = 11n;
export const OP_AI_PROCESS_SUBMISSION = 12n;
export const OP_AI_MODERATE_DELETE = 13n;
export const OP_ADMIN_REGISTER_ENCLAVE_PK = 14n;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function bytesToHex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

export function hexToBytes(hex) {
  return new Uint8Array(Buffer.from(hex.trim(), 'hex'));
}

export function parseCliArgs(argv) {
  const args = { host: 'localhost', tls: true, proxy: null };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--host' && argv[i + 1]) args.host = argv[++i];
    else if (argv[i] === '--no-tls') args.tls = false;
    else if (argv[i] === '--proxy' && argv[i + 1]) args.proxy = argv[++i];
  }
  return args;
}

/**
 * Standard HTTP/HTTPS JSON helper (supports optional Burp Suite proxy via --proxy http://127.0.0.1:8080).
 */
export function requestJson(urlStr, { method = 'GET', headers = {}, body, proxy = null } = {}) {
  return new Promise((resolve, reject) => {
    const target = new URL(urlStr);
    const payload = body !== undefined ? JSON.stringify(body) : null;
    const reqHeaders = { ...headers };
    if (payload !== null) {
      reqHeaders['Content-Type'] = 'application/json';
      reqHeaders['Content-Length'] = String(Buffer.byteLength(payload));
    }

    const executeRequest = (socketOverride) => {
      const mod = target.protocol === 'https:' ? https : http;
      const opts = {
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port,
        path: `${target.pathname}${target.search}`,
        method,
        headers: reqHeaders,
        rejectUnauthorized: false,
      };
      if (socketOverride) {
        opts.createConnection = () => socketOverride;
      }
      const req = mod.request(opts, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = text ? JSON.parse(text) : null;
          } catch {
            json = { raw: text };
          }
          resolve({ status: res.statusCode ?? 0, json, text });
        });
      });
      req.on('error', reject);
      if (payload !== null) req.write(payload);
      req.end();
    };

    if (!proxy) {
      executeRequest(null);
      return;
    }

    // Tunnel HTTPS through Burp Suite HTTP CONNECT proxy
    const proxyUrl = new URL(proxy);
    const connectReq = http.request({
      host: proxyUrl.hostname,
      port: Number(proxyUrl.port || 8080),
      method: 'CONNECT',
      path: `${target.hostname}:${target.port || (target.protocol === 'https:' ? 443 : 80)}`,
    });
    connectReq.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        reject(new Error(`Proxy CONNECT failed (${res.statusCode})`));
        return;
      }
      executeRequest(socket);
    });
    connectReq.on('error', reject);
    connectReq.end();
  });
}

/**
 * Real HyperII v3.0 Binary Client powered by `hyperii-wasm`:
 * Performs genuine X-Wing (ML-KEM-768 + X25519) key exchange, fresh transcript-bound Ed25519 PoP,
 * ChaCha20-Poly1305 AEAD framing, offline HCapTokenV3 attenuation, and HITL enclave signing.
 */
export class HyperIIClient {
  constructor(wsUrl, identitySeedText) {
    this.wsUrl = wsUrl;
    this.identitySeed = encoder.encode(identitySeedText);
    this.ws = null;
    this.session = null;
    this.clientHgei = '';
    this.nextReqId = 1;
    this.pending = new Map();
  }

  async connect({ tamperPop = false } = {}) {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(this.wsUrl, { rejectUnauthorized: false });
      this.ws = ws;
      let done = false;

      const timer = setTimeout(() => {
        if (!done) {
          ws.close();
          reject(new Error('HyperII handshake timeout'));
        }
      }, 10_000);

      ws.on('error', (err) => {
        clearTimeout(timer);
        if (!done) reject(err);
      });

      ws.on('close', () => {
        clearTimeout(timer);
        if (!done) reject(new Error('HyperII socket closed during handshake (PoP rejected)'));
      });

      ws.on('message', (data) => {
        const bytes = new Uint8Array(data);
        if (bytes.length === 0) return;
        const tag = bytes[0];

        try {
          if (tag === TAG_SERVER_HELLO && !done) {
            const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
            const dcid = dv.getBigUint64(1, true);
            const hgeiLen = dv.getUint16(9, true);
            const ekStart = 11 + hgeiLen;
            const serverEk = bytes.subarray(ekStart, ekStart + 1216);

            const session = new HyperIISession(this.identitySeed, dcid);
            this.session = session;
            this.clientHgei = session.local_hgei_bech32m();

            const ct = session.initiate_handshake(serverEk);
            const transportPk = session.identity_transport_pk();
            const hcapPk = session.identity_hcap_pk();
            const popSig = new Uint8Array(session.sign_handshake_pop(serverEk, ct));
            if (tamperPop) popSig[0] ^= 0x01;

            const reply = new Uint8Array(1 + 32 + 32 + ct.length + 64);
            reply[0] = TAG_CLIENT_HELLO;
            reply.set(transportPk, 1);
            reply.set(hcapPk, 33);
            reply.set(ct, 65);
            reply.set(popSig, 65 + ct.length);
            ws.send(reply);
            return;
          }

          if (tag === TAG_HANDSHAKE_OK && !done) {
            const welcomeBytes = this.session.open_frame(bytes.subarray(1));
            const welcome = JSON.parse(decoder.decode(welcomeBytes));
            done = true;
            clearTimeout(timer);
            resolve(welcome);
            return;
          }

          if (tag === TAG_SEALED_FRAME && done && this.session) {
            const plaintext = this.session.open_frame(bytes.subarray(1));
            const opId = this.session.last_rx_op_id();
            if (opId === 100n) {
              const parsed = JSON.parse(decoder.decode(plaintext));
              const entry = this.pending.get(Number(parsed.reqId));
              if (entry) {
                this.pending.delete(Number(parsed.reqId));
                entry.resolve(parsed);
              }
            }
          }
        } catch (err) {
          if (!done) {
            clearTimeout(timer);
            reject(err);
          }
        }
      });
    });
  }

  async rpc(opId, body = {}, { token = null, hcapChain = null, trafficClass = 1 } = {}) {
    const reqId = this.nextReqId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(reqId);
        reject(new Error(`RPC timeout op=${opId}`));
      }, 15_000);

      this.pending.set(reqId, {
        resolve: (res) => {
          clearTimeout(timer);
          resolve(res);
        },
      });

      const payloadBytes = encoder.encode(JSON.stringify({ reqId, token, hcapChain, body }));
      const sealed = this.session.seal_frame(trafficClass, 0n, 0n, opId, payloadBytes);
      const paddedHes = BigInt((24 + payloadBytes.length + 7) & ~7);
      this.session.ack_cpcp_credits(trafficClass, 16n + paddedHes);

      const wire = new Uint8Array(1 + sealed.length);
      wire[0] = TAG_SEALED_FRAME;
      wire.set(sealed, 1);
      this.ws.send(wire);
    });
  }

  attenuateOffline(rootBundle, subAgentHgei, subsetOps, maxCost, ttlSeconds = 300) {
    const newTid = new Uint8Array(crypto.randomBytes(16));
    const expiry = BigInt(Math.min(rootBundle.grantExpiryUtcS, Math.floor(Date.now() / 1000) + ttlSeconds));
    const childWire = this.session.attenuate_hcap_offline(
      hexToBytes(rootBundle.chain[0]),
      newTid,
      subAgentHgei,
      new Uint32Array(subsetOps),
      BigInt(maxCost),
      expiry,
    );
    return {
      chain: [rootBundle.chain[0], bytesToHex(childWire)],
      childTokenIdHex: bytesToHex(newTid),
      parentTransportPkHex: rootBundle.parentTransportPkHex,
      parentHcapPkHex: rootBundle.parentHcapPkHex,
      allowedOps: subsetOps,
      maxCostBudget: maxCost,
      grantExpiryUtcS: Number(expiry),
    };
  }

  close() {
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // ignore
      }
    }
    if (this.session) {
      try {
        this.session.free();
      } catch {
        // ignore
      }
      this.session = null;
    }
  }
}
