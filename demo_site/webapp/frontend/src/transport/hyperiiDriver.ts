import type {
  AuthResponse,
  AuthUser,
  BackendHealth,
  BlogPost,
  BlogWsMessage,
  BulkExportStats,
  HCapBundle,
  HyperIITelemetry,
  PostPayload,
  PostsQuery,
  PostsResponse,
} from '../types';
import initWasm, { HyperIISession } from '../wasm/hyperii_wasm';
import type { ApiTransport } from './interface';
import { LEGACY_TLS_ENABLED } from './legacyDriver';

const TAG_SERVER_HELLO = 0x01;
const TAG_CLIENT_HELLO = 0x02;
const TAG_HANDSHAKE_OK = 0x03;
const TAG_SEALED_FRAME = 0x10;

const OP_HEALTH_GET = 1n;
const OP_AUTH_LOGIN = 2n;
const OP_AUTH_REGISTER = 3n;
const OP_AUTH_ME = 4n;
const OP_POSTS_LIST = 5n;
const OP_POSTS_CREATE = 7n;
const OP_POSTS_UPDATE = 8n;
const OP_POSTS_DELETE = 9n;
const OP_POSTS_BULK_EXPORT = 10n;
const OP_HCAP_REVOKE = 11n;
const OP_AI_PROCESS_SUBMISSION = 12n;
const OP_AI_MODERATE_DELETE = 13n;
const OP_ADMIN_REGISTER_ENCLAVE_PK = 14n;

const OP_RPC_RESPONSE = 100n;
const OP_BULK_CHUNK = 101n;
const OP_LIVE_EVENT = 200n;
const OP_TELEMETRY_UPDATE = 201n;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function randomBytes(len: number): Uint8Array {
  const buf = new Uint8Array(len);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(buf);
  } else {
    for (let i = 0; i < len; i += 1) buf[i] = Math.floor(Math.random() * 256);
  }
  return buf;
}

function resolveHost(): string {
  if (typeof window !== 'undefined' && window.location.hostname) {
    return window.location.hostname;
  }
  return 'localhost';
}

const HOST = resolveHost();
const USE_PROXY =
  ((import.meta.env.VITE_USE_PROXY as string | undefined)?.trim().toLowerCase() ?? '') === 'true' ||
  ((import.meta.env.VITE_USE_PROXY as string | undefined)?.trim().toLowerCase() ?? '') === '1';
const WS_SCHEME = LEGACY_TLS_ENABLED ? 'wss' : 'ws';
const PAGE_WS_SCHEME =
  typeof window !== 'undefined' && window.location.protocol === 'https:' ? 'wss' : 'ws';
const PAGE_HOST = typeof window !== 'undefined' ? window.location.host : 'localhost:5175';

export const HYPERII_WS_URL =
  (import.meta.env.VITE_HYPERII_WS_URL as string | undefined) ||
  (USE_PROXY ? `${PAGE_WS_SCHEME}://${PAGE_HOST}/hyperii` : `${WS_SCHEME}://${HOST}:4000/hyperii`);

let wasmReadyPromise: Promise<void> | null = null;
function ensureWasm(): Promise<void> {
  if (!wasmReadyPromise) {
    const wasmUrl = new URL('../wasm/hyperii_wasm_bg.wasm', import.meta.url);
    wasmReadyPromise = initWasm({ module_or_path: wasmUrl }).then(() => undefined);
  }
  return wasmReadyPromise;
}

function hashIdempotencyKeyToU64(key?: string): bigint {
  if (!key) return 0n;
  // Deterministic 64-bit FNV-1a non-zero key for FLIP idempotency fencing
  let hash = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const bytes = encoder.encode(key);
  for (let i = 0; i < bytes.length; i += 1) {
    hash ^= BigInt(bytes[i]);
    hash = (hash * prime) & 0xffffffffffffffffn;
  }
  return hash === 0n ? 1n : hash;
}

interface PendingRpc {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
}

interface PendingBulk {
  startedAt: number;
  bytesReceived: number;
  onProgress?: (bytes: number) => void;
  resolve: (stats: BulkExportStats) => void;
  reject: (err: Error) => void;
}

interface Subscriber {
  onStatusChange: (connected: boolean) => void;
  onMessage: (msg: BlogWsMessage) => void;
  onTelemetry?: (telemetry: HyperIITelemetry) => void;
}

class HyperIITunnelClient {
  private ws: WebSocket | null = null;
  private session: HyperIISession | null = null;
  private clientHgei = '';
  private activeHcap: HCapBundle | null = null;
  // Admin browser-isolated 32-byte Human Enclave signing key (NEVER transmitted to server or attacker scripts)
  private humanEnclaveSk: Uint8Array | null = null;
  private connectPromise: Promise<void> | null = null;
  private connected = false;
  private nextReqId = 1;
  private fencingCounter = 1n;
  private pendingRpcs = new Map<number, PendingRpc[]>();
  private pendingBulks = new Map<number, PendingBulk>();
  private subscribers = new Set<Subscriber>();
  private latestTelemetry: HyperIITelemetry | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;

  subscribe(sub: Subscriber): () => void {
    this.subscribers.add(sub);
    sub.onStatusChange(this.connected);
    if (this.latestTelemetry) {
      sub.onTelemetry?.(this.latestTelemetry);
    }
    void this.ensureConnected().catch(() => {
      // retry timer handles reconnection
    });
    return () => {
      this.subscribers.delete(sub);
    };
  }

  private emitStatus(connected: boolean) {
    this.connected = connected;
    for (const sub of this.subscribers) {
      sub.onStatusChange(connected);
    }
  }

  private emitTelemetry(telemetry: HyperIITelemetry) {
    const merged: HyperIITelemetry = {
      ...telemetry,
      clientHgei: this.clientHgei || telemetry.clientHgei,
    };
    this.latestTelemetry = merged;
    for (const sub of this.subscribers) {
      sub.onTelemetry?.(merged);
    }
  }

  private emitEvent(msg: BlogWsMessage) {
    for (const sub of this.subscribers) {
      sub.onMessage(msg);
    }
  }

  private cleanupConnection(reason: string) {
    this.emitStatus(false);
    this.connectPromise = null;
    if (this.session) {
      try {
        this.session.free();
      } catch {
        // ignore double free
      }
      this.session = null;
    }
    const err = new Error(reason);
    for (const [, queue] of this.pendingRpcs) {
      for (const p of queue) p.reject(err);
    }
    this.pendingRpcs.clear();
    for (const [, b] of this.pendingBulks) b.reject(err);
    this.pendingBulks.clear();

    if (this.subscribers.size > 0 && !this.reconnectTimer) {
      this.reconnectTimer = setTimeout(() => {
        this.reconnectTimer = null;
        if (this.subscribers.size > 0) {
          void this.ensureConnected().catch(() => {});
        }
      }, 2000);
    }
  }

  async ensureConnected(): Promise<void> {
    if (this.connected && this.ws?.readyState === WebSocket.OPEN && this.session) {
      return;
    }
    if (this.connectPromise) {
      return this.connectPromise;
    }

    this.connectPromise = (async () => {
      await ensureWasm();

      await new Promise<void>((resolve, reject) => {
        const ws = new WebSocket(HYPERII_WS_URL);
        ws.binaryType = 'arraybuffer';
        this.ws = ws;

        let handshakeFinished = false;
        const timeout = setTimeout(() => {
          if (!handshakeFinished) {
            ws.close();
            reject(new Error('HyperII X-Wing PQ handshake timed out'));
          }
        }, 10_000);

        ws.onerror = () => {
          clearTimeout(timeout);
          if (!handshakeFinished) {
            reject(new Error(`Unable to connect to HyperII backend at ${HYPERII_WS_URL}`));
          }
        };

        ws.onclose = () => {
          clearTimeout(timeout);
          if (!handshakeFinished) {
            reject(new Error('HyperII tunnel closed during handshake'));
          }
          if (this.ws === ws) {
            this.ws = null;
            this.cleanupConnection('HyperII tunnel disconnected');
          }
        };

        ws.onmessage = (event) => {
          if (!(event.data instanceof ArrayBuffer)) return;
          const bytes = new Uint8Array(event.data);
          if (bytes.length === 0) return;

          const tag = bytes[0];
          try {
            if (tag === TAG_SERVER_HELLO && !handshakeFinished) {
              const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
              const dcid = view.getBigUint64(1, true);
              const hgeiLen = view.getUint16(9, true);
              const ekStart = 11 + hgeiLen;
              const serverEk = bytes.subarray(ekStart, ekStart + 1216);

              const seed = encoder.encode(`standarddispatch-browser-${Date.now()}-${Math.random()}`);
              const session = new HyperIISession(seed, dcid);
              this.session = session;
              this.clientHgei = session.local_hgei_bech32m();

              // Real X-Wing (ML-KEM-768 + X25519) encapsulation + fresh transcript-bound Ed25519 PoP in WASM!
              const ct = session.initiate_handshake(serverEk);
              const transportPk = session.identity_transport_pk();
              const hcapPk = session.identity_hcap_pk();
              const popSig = session.sign_handshake_pop(serverEk, ct);

              const reply = new Uint8Array(1 + 32 + 32 + ct.length + 64);
              reply[0] = TAG_CLIENT_HELLO;
              reply.set(transportPk, 1);
              reply.set(hcapPk, 33);
              reply.set(ct, 65);
              reply.set(popSig, 65 + ct.length);
              ws.send(reply);
              return;
            }

            if (tag === TAG_HANDSHAKE_OK && !handshakeFinished) {
              if (!this.session) throw new Error('Missing HyperIISession');
              const welcomeBytes = this.session.open_frame(bytes.subarray(1));
              const welcome = JSON.parse(decoder.decode(welcomeBytes)) as {
                telemetry?: HyperIITelemetry;
              };
              handshakeFinished = true;
              clearTimeout(timeout);
              this.emitStatus(true);
              if (welcome.telemetry) {
                this.emitTelemetry(welcome.telemetry);
              }
              resolve();
              return;
            }

            if (tag === TAG_SEALED_FRAME && handshakeFinished && this.session) {
              const plaintext = this.session.open_frame(bytes.subarray(1));
              const opId = this.session.last_rx_op_id();

              if (opId === OP_BULK_CHUNK) {
                if (plaintext.length < 5) return;
                const dv = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength);
                const reqId = dv.getUint32(0, true);
                const done = (plaintext[4] & 1) !== 0;
                const chunkLen = plaintext.length - 5;
                const bulk = this.pendingBulks.get(reqId);
                if (!bulk) return;
                bulk.bytesReceived += chunkLen;
                bulk.onProgress?.(bulk.bytesReceived);
                if (done) {
                  this.pendingBulks.delete(reqId);
                  const durationMs = Math.max(1, performance.now() - bulk.startedAt);
                  const mb = bulk.bytesReceived / (1024 * 1024);
                  bulk.resolve({
                    bytesReceived: bulk.bytesReceived,
                    durationMs,
                    mbPerSec: mb / (durationMs / 1000),
                  });
                }
                return;
              }

              const parsed = JSON.parse(decoder.decode(plaintext)) as Record<string, unknown>;
              if (opId === OP_TELEMETRY_UPDATE) {
                this.emitTelemetry(parsed as unknown as HyperIITelemetry);
                return;
              }
              if (opId === OP_LIVE_EVENT) {
                this.emitEvent(parsed as unknown as BlogWsMessage);
                return;
              }
              if (opId === OP_RPC_RESPONSE) {
                const reqId = Number(parsed.reqId);
                if (parsed.telemetry) {
                  this.emitTelemetry(parsed.telemetry as HyperIITelemetry);
                }
                const queue = this.pendingRpcs.get(reqId);
                if (!queue || queue.length === 0) return;
                const pending = queue.shift()!;
                if (queue.length === 0) this.pendingRpcs.delete(reqId);
                if (parsed.ok) {
                  pending.resolve(parsed.data);
                } else {
                  pending.reject(
                    new Error(
                      typeof parsed.error === 'string' && parsed.error
                        ? parsed.error
                        : `HyperII RPC failed (${String(parsed.status ?? 500)})`,
                    ),
                  );
                }
              }
            }
          } catch (err) {
            if (!handshakeFinished) {
              clearTimeout(timeout);
              ws.close();
              reject(err instanceof Error ? err : new Error(String(err)));
            }
          }
        };
      });
    })();

    try {
      await this.connectPromise;
    } catch (err) {
      this.connectPromise = null;
      throw err;
    }
  }

  private sendEncryptedFrame(
    trafficClass: number,
    opId: bigint,
    payloadObj: unknown,
    idempotencyKey?: string,
  ): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN || !this.session) {
      throw new Error('HyperII session is not connected');
    }
    const payloadBytes = encoder.encode(JSON.stringify(payloadObj));
    const flipKey = hashIdempotencyKeyToU64(idempotencyKey);
    const fencingToken = flipKey === 0n ? 0n : this.fencingCounter++;
    const sealed = this.session.seal_frame(
      trafficClass,
      flipKey,
      fencingToken,
      opId,
      payloadBytes,
    );
    const paddedHes = BigInt((24 + payloadBytes.length + 7) & ~7);
    this.session.ack_cpcp_credits(trafficClass, 16n + paddedHes);

    const wire = new Uint8Array(1 + sealed.length);
    wire[0] = TAG_SEALED_FRAME;
    wire.set(sealed, 1);
    this.ws.send(wire);
  }

  async rpc<T>(
    trafficClass: number,
    opId: bigint,
    body: Record<string, unknown>,
    token?: string | null,
    idempotencyKey?: string,
  ): Promise<T> {
    await this.ensureConnected();
    // When FLIP idempotencyKey is supplied, use a deterministic reqId derived from the key so
    // concurrent retries produce byte-identical HES frames matching FlipGatekeeper's params_hash.
    const flipKey = hashIdempotencyKeyToU64(idempotencyKey);
    const reqId =
      flipKey !== 0n ? (Number(flipKey & 0x3fffffffn) | 0x40000000) : this.nextReqId++;

    return new Promise<T>((resolve, reject) => {
      const entry: PendingRpc = {
        resolve: (val) => {
          clearTimeout(timeout);
          resolve(val as T);
        },
        reject: (err) => {
          clearTimeout(timeout);
          reject(err);
        },
      };

      const timeout = setTimeout(() => {
        const q = this.pendingRpcs.get(reqId);
        if (q) {
          const idx = q.indexOf(entry);
          if (idx !== -1) q.splice(idx, 1);
          if (q.length === 0) this.pendingRpcs.delete(reqId);
        }
        reject(new Error(`HyperII RPC timeout (op=${opId.toString()})`));
      }, 20_000);

      const existing = this.pendingRpcs.get(reqId);
      if (existing) {
        existing.push(entry);
      } else {
        this.pendingRpcs.set(reqId, [entry]);
      }

      try {
        const hcapChain = this.activeHcap
          ? {
              chain: this.activeHcap.chain,
              parentTransportPkHex: this.activeHcap.parentTransportPkHex,
              parentHcapPkHex: this.activeHcap.parentHcapPkHex,
            }
          : null;
        this.sendEncryptedFrame(
          trafficClass,
          opId,
          { reqId, token: token ?? null, hcapChain, body },
          idempotencyKey,
        );
      } catch (err) {
        clearTimeout(timeout);
        const q = this.pendingRpcs.get(reqId);
        if (q) {
          const idx = q.indexOf(entry);
          if (idx !== -1) q.splice(idx, 1);
          if (q.length === 0) this.pendingRpcs.delete(reqId);
        }
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  setActiveHcap(bundle: HCapBundle | null) {
    this.activeHcap = bundle;
  }

  getActiveHcap(): HCapBundle | null {
    return this.activeHcap;
  }

  getClientHgei(): string {
    return this.clientHgei;
  }

  async ensureHumanEnclaveRegistered(jwtToken: string): Promise<string> {
    await this.ensureConnected();
    if (!this.humanEnclaveSk) {
      this.humanEnclaveSk = randomBytes(32);
    }
    const pkBytes = HyperIISession.derive_human_approver_pk(this.humanEnclaveSk);
    const pkHex = bytesToHex(pkBytes);
    await this.rpc(1, OP_ADMIN_REGISTER_ENCLAVE_PK, { humanApproverPkHex: pkHex }, jwtToken);
    return pkHex;
  }

  async delegateChildHcapOffline(
    subAgentHgei: string,
    subsetOps: number[],
    narrowerBudget: number,
    ttlSeconds: number,
  ): Promise<{
    chain: string[];
    childTokenIdHex: string;
    parentTransportPkHex: string;
    parentHcapPkHex: string;
    subAgentHgei: string;
    allowedOps: number[];
    maxCostBudget: number;
    grantExpiryUtcS: number;
  }> {
    await this.ensureConnected();
    if (!this.session || !this.activeHcap) {
      throw new Error('Sign in as Admin in HyperII mode first to obtain a root HCapTokenV3.');
    }
    const parentWire = hexToBytes(this.activeHcap.chain[0]);
    const newTokenId = randomBytes(16);
    const expiryS = BigInt(
      Math.min(
        this.activeHcap.grantExpiryUtcS,
        Math.floor(Date.now() / 1000) + Math.max(30, ttlSeconds),
      ),
    );
    const childWire = this.session.attenuate_hcap_offline(
      parentWire,
      newTokenId,
      subAgentHgei.trim(),
      new Uint32Array(subsetOps),
      BigInt(narrowerBudget),
      expiryS,
    );
    return {
      chain: [this.activeHcap.chain[0], bytesToHex(childWire)],
      childTokenIdHex: bytesToHex(newTokenId),
      parentTransportPkHex: this.activeHcap.parentTransportPkHex,
      parentHcapPkHex: this.activeHcap.parentHcapPkHex,
      subAgentHgei: subAgentHgei.trim(),
      allowedOps: subsetOps,
      maxCostBudget: narrowerBudget,
      grantExpiryUtcS: Number(expiryS),
    };
  }

  signHitlApprovalLocally(nonceHex: string, opId: number, targetPostId: number): {
    expectedMsgIdHex: string;
    humanHitlSigHex: string;
  } {
    if (!this.humanEnclaveSk) {
      throw new Error('Human enclave key not initialized — sign in as Admin in HyperII mode first.');
    }
    const nonce = hexToBytes(nonceHex);
    const msgId = HyperIISession.compute_hitl_msg_id(nonce, opId, targetPostId);
    const sig = HyperIISession.sign_human_hitl_approval(
      this.humanEnclaveSk,
      nonce,
      opId,
      targetPostId,
    );
    return {
      expectedMsgIdHex: bytesToHex(msgId),
      humanHitlSigHex: bytesToHex(sig),
    };
  }

  async bulkExport(onProgress?: (bytesReceived: number) => void): Promise<BulkExportStats> {
    await this.ensureConnected();
    const reqId = this.nextReqId++;
    const startedAt = performance.now();

    return new Promise<BulkExportStats>((resolve, reject) => {
      this.pendingBulks.set(reqId, {
        startedAt,
        bytesReceived: 0,
        onProgress,
        resolve,
        reject,
      });

      try {
        this.sendEncryptedFrame(3, OP_POSTS_BULK_EXPORT, { reqId, token: null, body: {} });
      } catch (err) {
        this.pendingBulks.delete(reqId);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }
}

const client = new HyperIITunnelClient();

export const hyperiiDriver: ApiTransport = {
  getHealth() {
    // P0 Control — preempts P3 50 MB bulk export!
    return client.rpc<BackendHealth>(0, OP_HEALTH_GET, {});
  },

  async login(email, password) {
    const res = await client.rpc<AuthResponse>(1, OP_AUTH_LOGIN, { email, password });
    client.setActiveHcap(res.hcapBundle ?? null);
    if (res.user.role === 'admin' && res.hcapBundle) {
      await client.ensureHumanEnclaveRegistered(res.token).catch(() => {});
    }
    return res;
  },

  async register(email, password, fullName) {
    const res = await client.rpc<AuthResponse>(1, OP_AUTH_REGISTER, { email, password, fullName });
    client.setActiveHcap(res.hcapBundle ?? null);
    return res;
  },

  async getMe(token) {
    const res = await client.rpc<{ ok: boolean; user: AuthUser }>(1, OP_AUTH_ME, {}, token);
    return res.user;
  },

  listPosts(query: PostsQuery, token?: string | null) {
    return client.rpc<PostsResponse>(
      2,
      OP_POSTS_LIST,
      {
        q: query.q ?? '',
        category: query.category ?? 'ALL',
        page: query.page ?? 1,
        limit: query.limit ?? 9,
        includeDrafts: Boolean(query.includeDrafts),
      },
      token,
    );
  },

  async createPost(payload: PostPayload, token: string, options?: { idempotencyKey?: string }) {
    const res = await client.rpc<{ ok: boolean; post: BlogPost; flipDeduplicated?: boolean }>(
      1,
      OP_POSTS_CREATE,
      { ...payload },
      token,
      options?.idempotencyKey,
    );
    return {
      ...res.post,
      flip_deduplicated: Boolean(res.flipDeduplicated),
    };
  },

  async updatePost(id: number, payload: PostPayload, token: string) {
    const res = await client.rpc<{ ok: boolean; post: BlogPost }>(
      1,
      OP_POSTS_UPDATE,
      { ...payload, id },
      token,
    );
    return res.post;
  },

  async deletePost(id: number, token: string) {
    await client.rpc(1, OP_POSTS_DELETE, { id }, token);
  },

  bulkExport(onProgress?: (bytesReceived: number) => void) {
    return client.bulkExport(onProgress);
  },

  subscribeEvents(handlers) {
    return client.subscribe(handlers);
  },
};

export const hyperiiVivaControls = {
  getActiveHcap(): HCapBundle | null {
    return client.getActiveHcap();
  },
  getClientHgei(): string {
    return client.getClientHgei();
  },
  clearSessionCapability(): void {
    client.setActiveHcap(null);
  },
  delegateChildHcapOffline(
    subAgentHgei: string,
    subsetOps: number[],
    narrowerBudget: number,
    ttlSeconds: number,
  ) {
    return client.delegateChildHcapOffline(subAgentHgei, subsetOps, narrowerBudget, ttlSeconds);
  },
  revokeTokenCcbf(tokenIdHex: string, token: string) {
    return client.rpc<{ ok: boolean; revokedTokenIdHex: string; ccbfFilterBytes: number }>(
      1,
      OP_HCAP_REVOKE,
      { tokenIdHex },
      token,
    );
  },
  testAiTaintSubmission(submission: string, sanitizePolicy: 'none' | 'strict_alnum' = 'none') {
    return client.rpc<{ ok: boolean; sanitizedValue?: string; provenanceHgei?: string }>(
      1,
      OP_AI_PROCESS_SUBMISSION,
      { submission, sanitizePolicy },
    );
  },
  async testAiModerateDelete(params: {
    targetPostId: number;
    nonceHex?: string;
    signWithHumanEnclave: boolean;
    dryRun?: boolean;
  }) {
    const nonceHex = params.nonceHex ?? bytesToHex(randomBytes(16));
    let humanHitlSigHex: string | undefined;
    if (params.signWithHumanEnclave) {
      const signed = client.signHitlApprovalLocally(nonceHex, 13, params.targetPostId);
      humanHitlSigHex = signed.humanHitlSigHex;
    }
    return client.rpc<{
      ok: boolean;
      hitlVerified?: boolean;
      deletedId?: number;
      committedMsgIdHex?: string;
    }>(1, OP_AI_MODERATE_DELETE, {
      targetPostId: params.targetPostId,
      nonceHex,
      humanHitlSigHex,
      dryRun: params.dryRun ?? false,
    });
  },
};
