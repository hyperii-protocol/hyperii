/**
 * HyperII v3.0 Post-Quantum Browser Transport Tunnel (`hyperii-wasm` + binary WebSocket carrier).
 *
 * Implements the full browser-side HyperII v3.0 cryptographic protocol over `/hyperii`:
 * 1. `X-Wing` (`ML-KEM-768` + `X25519`) hybrid post-quantum key encapsulation (`initiate_handshake`).
 * 2. Fresh per-connection Ed25519 `TransportKeyCert` Proof-of-Possession (`sign_handshake_pop`).
 * 3. `ChaCha20-Poly1305` AEAD sealing/opening with 64-packet anti-replay protection & `HES-Aligned v3` framing.
 * 4. 4-Pool `CPCP` priority tagging (`P0` Control > `P1` Realtime > `P2` Interactive > `P3` Bulk).
 * 5. `FLIP` idempotency keys on state-mutating operations.
 * 6. Holder-of-Key `HCapTokenV3` session capability management + browser-isolated Human Enclave PK registration.
 */

import initWasm, { HyperIISession } from '../wasm/hyperii_wasm';
import type { RealtimeMessage } from '../types/models';

// Binary WebSocket framing tags shared with `hyperii-backend/src/transport/mod.rs`
const TAG_SERVER_HELLO = 0x01;
const TAG_CLIENT_HELLO = 0x02;
const TAG_HANDSHAKE_OK = 0x03;
const TAG_SEALED_FRAME = 0x10;

// Normative Client -> Server HES Operation IDs (generated/opcode_manifest.json)
export const OP_HEALTH_GET = 1n;
export const OP_ROUTES_MANIFEST = 2n;
export const OP_AUTH_REGISTER = 3n;
export const OP_AUTH_LOGIN = 4n;
export const OP_AUTH_ME = 5n;
export const OP_AUTH_PROFILE = 6n;
export const OP_AUTH_PASSWORD = 7n;
export const OP_POSTS_LIST = 8n;
export const OP_POSTS_GET = 9n;
export const OP_POSTS_CREATE = 10n;
export const OP_POSTS_UPDATE = 11n;
export const OP_POSTS_DELETE = 12n;
export const OP_POSTS_EXPORT_STREAM = 13n;
export const OP_POSTS_EXPORT_CSV = 14n;
export const OP_BOOKMARKS_LIST = 15n;
export const OP_BOOKMARKS_ADD = 16n;
export const OP_BOOKMARKS_REMOVE = 17n;
export const OP_STATS_OVERVIEW = 18n;
export const OP_HCAP_REVOKE = 19n;
export const OP_AI_PROCESS_SUBMISSION = 20n;
export const OP_AI_MODERATE_DELETE = 21n;
export const OP_ADMIN_REGISTER_ENCLAVE_PK = 22n;

// Server -> Client HES Operation IDs
const OP_RPC_RESPONSE = 100n;
const OP_BULK_CHUNK = 101n;
const OP_LIVE_EVENT = 200n;
const OP_TELEMETRY_UPDATE = 201n;

export interface HCapBundle {
  chain: string[];
  tokenIdHex: string;
  issuerHgei: string;
  audienceHgei: string;
  targetServiceHgei: string;
  parentTransportPkHex?: string;
  parentHcapPkHex?: string;
  allowedOps: number[];
  maxCostBudget: number;
  grantExpiryUtcS: number;
  heartbeatWindowS: number;
}

export interface HcapPresentationWire {
  chain: string[];
  parentTransportPkHex?: string;
  parentHcapPkHex?: string;
}

export interface DelegatedChildBundle {
  childTokenHex: string;
  childTokenIdHex: string;
  chain: string[];
  parentTransportPkHex: string;
  parentHcapPkHex: string;
  targetAudienceHgei: string;
  allowedOps: number[];
  maxCostBudget: number;
  grantExpiryUtcS: number;
}

export interface RpcReply<T = Record<string, unknown>> {
  reqId: number;
  ok: boolean;
  status: number;
  data: T;
  error: string | null;
  flipDeduplicated?: boolean;
}

interface PendingRequest {
  resolve: (reply: RpcReply) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface ActiveBulkStream {
  chunks: Uint8Array[];
  bytes: number;
  done: boolean;
  onDone?: () => void;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const SESSION_IDENTITY_SEED_KEY = 'hyperii.tab.identitySeed.v3';
const SESSION_HCAP_BUNDLE_KEY = 'hyperii.tab.hcapBundle.v3';
const SESSION_ENCLAVE_SK_KEY = 'hyperii.tab.humanEnclaveSk.v3';

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array | null {
  const clean = hex.trim();
  if (clean.length === 0 || clean.length % 2 !== 0) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    const byte = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) return null;
    out[i] = byte;
  }
  return out;
}

function randomBytes(length: number): Uint8Array {
  const buf = new Uint8Array(length);
  crypto.getRandomValues(buf);
  return buf;
}

/**
 * Retrieve or initialize a tab-scoped 32-byte Ed25519 identity seed in `sessionStorage`.
 *
 * Preserves strict Holder-of-Key (`HCapTokenV3`) security while surviving `F5` reloads and
 * transient WebSocket reconnects inside the same browser tab: any other browser/attacker
 * lacking this tab's private seed derives a different `session_hgei` on `CLIENT_HELLO` PoP
 * and is unconditionally rejected (`403 Holder-of-Key audience_hgei mismatch`).
 */
function loadOrCreateTabIdentitySeed(): Uint8Array {
  try {
    if (typeof sessionStorage !== 'undefined') {
      const saved = sessionStorage.getItem(SESSION_IDENTITY_SEED_KEY);
      if (saved) {
        const parsed = hexToBytes(saved);
        if (parsed && parsed.length === 32) return parsed;
      }
      const fresh = randomBytes(32);
      sessionStorage.setItem(SESSION_IDENTITY_SEED_KEY, bytesToHex(fresh));
      return fresh;
    }
  } catch {
    // Fallback to ephemeral in-memory seed if sessionStorage is unavailable
  }
  return randomBytes(32);
}

function loadStoredHCapBundle(): HCapBundle | null {
  try {
    if (typeof sessionStorage === 'undefined') return null;
    const raw = sessionStorage.getItem(SESSION_HCAP_BUNDLE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as HCapBundle;
    if (parsed && Array.isArray(parsed.chain) && parsed.chain.length > 0) {
      return parsed;
    }
  } catch {
    // ignore corrupted sessionStorage entry
  }
  return null;
}

function loadStoredEnclaveSk(): Uint8Array | null {
  try {
    if (typeof sessionStorage === 'undefined') return null;
    const raw = sessionStorage.getItem(SESSION_ENCLAVE_SK_KEY);
    if (!raw) return null;
    const parsed = hexToBytes(raw);
    return parsed && parsed.length === 32 ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Resolve the `/hyperii` WebSocket endpoint dynamically from the active origin.
 * Never hardcodes loopback addresses so LAN hosts work seamlessly.
 */
function resolveHyperiiWsUrl(): string {
  const configured = (import.meta.env.VITE_HYPERII_WS_URL as string | undefined)?.trim();
  if (configured) return configured;
  if (typeof window === 'undefined') return '';

  const useProxy = (import.meta.env.VITE_USE_PROXY as string | undefined)?.trim().toLowerCase();
  const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';

  if (useProxy === 'true' || useProxy === '1') {
    return `${wsProto}//${window.location.host}/hyperii`;
  }

  const port = (import.meta.env.VITE_HYPERII_PORT as string | undefined)?.trim() || '4000';
  return `wss://${window.location.hostname}:${port}/hyperii`;
}

class HyperIITunnelClient {
  private wasmReady: Promise<void> | null = null;
  private ws: WebSocket | null = null;
  private session: HyperIISession | null = null;
  private ready = false;
  private connectPromise: Promise<void> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectBackoffMs = 1500;
  private nextReqId = 1;

  private hcapBundle: HCapBundle | null = loadStoredHCapBundle();
  private humanEnclaveSk: Uint8Array | null = loadStoredEnclaveSk();
  private enclaveRegistered = false;
  private verifiedClientHgei = '';

  private pending = new Map<number, PendingRequest>();
  private bulkStreams = new Map<number, ActiveBulkStream>();
  private statusListeners = new Set<(connected: boolean) => void>();
  private liveEventListeners = new Set<(msg: RealtimeMessage) => void>();

  private ensureWasm(): Promise<void> {
    if (!this.wasmReady) {
      this.wasmReady = initWasm().then(() => undefined);
    }
    return this.wasmReady;
  }

  private notifyStatus(connected: boolean): void {
    for (const listener of this.statusListeners) {
      try {
        listener(connected);
      } catch {
        // isolate subscriber errors
      }
    }
  }

  private scheduleReconnect(): void {
    if (this.reconnectTimer || this.statusListeners.size === 0) return;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.ensureConnected().catch(() => {
        this.reconnectBackoffMs = Math.min(10_000, this.reconnectBackoffMs * 2);
        this.scheduleReconnect();
      });
    }, this.reconnectBackoffMs);
  }

  /** Clear cached session-bound capability bundle & rotate tab identity seed on sign-out. */
  public clearAuthSession(): void {
    this.hcapBundle = null;
    this.humanEnclaveSk = null;
    this.enclaveRegistered = false;
    try {
      if (typeof sessionStorage !== 'undefined') {
        sessionStorage.removeItem(SESSION_HCAP_BUNDLE_KEY);
        sessionStorage.removeItem(SESSION_ENCLAVE_SK_KEY);
      }
    } catch {
      // ignore storage errors
    }
  }

  /** Store freshly minted session-bound `HCapTokenV3` returned by login/register. */
  public setHCapBundle(bundle: HCapBundle | null): void {
    this.hcapBundle = bundle;
    try {
      if (typeof sessionStorage !== 'undefined') {
        if (bundle) {
          sessionStorage.setItem(SESSION_HCAP_BUNDLE_KEY, JSON.stringify(bundle));
        } else {
          sessionStorage.removeItem(SESSION_HCAP_BUNDLE_KEY);
        }
      }
    } catch {
      // ignore storage errors
    }
  }

  /** Return the current active capability bundle metadata, if authenticated. */
  public getHCapBundle(): HCapBundle | null {
    return this.hcapBundle;
  }

  /** Return the current in-memory session-bound `HCapTokenV3` presentation if available. */
  public getHCapPresentation(): HcapPresentationWire | undefined {
    if (!this.hcapBundle || this.hcapBundle.chain.length === 0) return undefined;
    return { chain: this.hcapBundle.chain };
  }

  /** Return this connection's cryptographically verified client `HgeiV3` (Bech32m). */
  public getClientHgei(): string {
    return this.verifiedClientHgei;
  }

  /**
   * Generate a browser-isolated 32-byte Human Enclave signing key for an authenticated Admin
   * and register ONLY its 32-byte Ed25519 public key with the server (`OP_ADMIN_REGISTER_ENCLAVE_PK`).
   */
  public async ensureAdminEnclaveRegistered(token: string): Promise<void> {
    await this.ensureConnected();
    if (!this.hcapBundle) return;
    if (this.enclaveRegistered && this.humanEnclaveSk) return;

    if (!this.humanEnclaveSk) {
      this.humanEnclaveSk = randomBytes(32);
      try {
        if (typeof sessionStorage !== 'undefined') {
          sessionStorage.setItem(SESSION_ENCLAVE_SK_KEY, bytesToHex(this.humanEnclaveSk));
        }
      } catch {
        // ignore storage errors
      }
    }
    const approverPk = HyperIISession.derive_human_approver_pk(this.humanEnclaveSk);
    await this.invoke(OP_ADMIN_REGISTER_ENCLAVE_PK, {
      trafficClass: 1,
      token,
      includeHcap: true,
      body: { approverPkHex: bytesToHex(approverPk) },
    });
    this.enclaveRegistered = true;
  }

  /**
   * Strictly offline WASM capability attenuation (`HCapTokenV3::attenuate`, `ADR-319`):
   * mints a scoped read-only child (`OP_POSTS_LIST`, `OP_POSTS_GET`) signed by the tab's
   * in-memory Ed25519 capability key with zero server or IdP round-trips.
   */
  public async mintOfflineReadOnlyChild(
    targetAudienceHgei?: string,
  ): Promise<DelegatedChildBundle> {
    await this.ensureConnected();
    if (!this.session || !this.hcapBundle || this.hcapBundle.chain.length === 0) {
      throw new Error('Sign in as an Administrator first to mint an offline delegated child token.');
    }
    const rootBytes = hexToBytes(this.hcapBundle.chain[0]);
    if (!rootBytes) {
      throw new Error('Active root HCapTokenV3 hex is invalid.');
    }
    const childTokenId = randomBytes(16);
    const audience = targetAudienceHgei?.trim() || this.verifiedClientHgei;
    const subsetOps = new Uint32Array([Number(OP_POSTS_LIST), Number(OP_POSTS_GET)]);
    const narrowerBudget = BigInt(Math.min(25, Math.max(1, this.hcapBundle.maxCostBudget)));
    const narrowerExpiry = BigInt(Math.max(0, this.hcapBundle.grantExpiryUtcS - 300));

    const childBytes = this.session.attenuate_hcap_offline(
      rootBytes,
      childTokenId,
      audience,
      subsetOps,
      narrowerBudget,
      narrowerExpiry,
    );
    const childTokenHex = bytesToHex(childBytes);
    const parentTransportPkHex = bytesToHex(this.session.identity_transport_pk());
    const parentHcapPkHex = bytesToHex(this.session.identity_hcap_pk());

    return {
      childTokenHex,
      childTokenIdHex: bytesToHex(childTokenId),
      chain: [this.hcapBundle.chain[0], childTokenHex],
      parentTransportPkHex,
      parentHcapPkHex,
      targetAudienceHgei: audience,
      allowedOps: [Number(OP_POSTS_LIST), Number(OP_POSTS_GET)],
      maxCostBudget: Number(narrowerBudget),
      grantExpiryUtcS: Number(narrowerExpiry),
    };
  }

  /** Verify a 2-hop `[root, child]` delegated read-only capability chain on `OP_POSTS_LIST`. */
  public async verifyChildReadAccess(
    child: DelegatedChildBundle,
    token: string,
  ): Promise<{ total: number }> {
    const res = await this.invoke<{ pagination?: { total?: number } }>(OP_POSTS_LIST, {
      trafficClass: 2,
      token,
      hcapOverride: {
        chain: child.chain,
        parentTransportPkHex: child.parentTransportPkHex,
        parentHcapPkHex: child.parentHcapPkHex,
      },
      body: { page: 1, limit: 1 },
    });
    return { total: res.pagination?.total ?? 0 };
  }

  /** Trigger instant O(1) server-side `CCBF` revocation for a 16-byte `tokenIdHex`. */
  public async revokeHCapToken(tokenIdHex: string, token: string): Promise<{ revokedTokenIdHex: string }> {
    return this.invoke<{ revokedTokenIdHex: string }>(OP_HCAP_REVOKE, {
      trafficClass: 1,
      token,
      includeHcap: true,
      body: { tokenIdHex },
    });
  }

  /**
   * Sign a parameter-committed `@ai_tool(approval = HUMAN_ENCLAVE_SIGNATURE)` deletion request
   * inside browser WASM (`OP_AI_MODERATE_DELETE = 21`) binding `nonce || op=21 || targetPostId`.
   */
  public async approveAndDeletePost(targetPostId: number, token: string): Promise<void> {
    await this.ensureAdminEnclaveRegistered(token);
    if (!this.humanEnclaveSk) {
      throw new Error('Human Enclave signing key unavailable in current browser session.');
    }
    const nonce = randomBytes(16);
    const sig = HyperIISession.sign_human_hitl_approval(
      this.humanEnclaveSk,
      nonce,
      Number(OP_AI_MODERATE_DELETE),
      targetPostId,
    );
    await this.invoke(OP_AI_MODERATE_DELETE, {
      trafficClass: 1,
      token,
      includeHcap: true,
      body: {
        targetPostId,
        nonceHex: bytesToHex(nonce),
        humanHitlSignatureHex: bytesToHex(sig),
      },
    });
  }

  /** Subscribe to encrypted P1 real-time editorial broadcasts and connection status updates. */
  public subscribeLiveEvents(handlers: {
    onStatusChange: (connected: boolean) => void;
    onMessage: (msg: RealtimeMessage) => void;
  }): () => void {
    this.statusListeners.add(handlers.onStatusChange);
    this.liveEventListeners.add(handlers.onMessage);

    handlers.onStatusChange(this.ready);
    this.ensureConnected().catch(() => {
      this.scheduleReconnect();
    });

    return () => {
      this.statusListeners.delete(handlers.onStatusChange);
      this.liveEventListeners.delete(handlers.onMessage);
    };
  }

  /** Establish (or reuse) the authenticated X-Wing + PoP encrypted HyperII tunnel. */
  public async ensureConnected(): Promise<void> {
    if (this.ready && this.ws && this.ws.readyState === WebSocket.OPEN && this.session) {
      return;
    }
    if (this.connectPromise) {
      return this.connectPromise;
    }

    this.connectPromise = this.performHandshake().finally(() => {
      this.connectPromise = null;
    });
    return this.connectPromise;
  }

  private async performHandshake(): Promise<void> {
    await this.ensureWasm();
    const url = resolveHyperiiWsUrl();
    if (!url) {
      throw new Error('HyperII WebSocket URL cannot be resolved outside a browser context.');
    }

    return new Promise<void>((resolve, reject) => {
      let settled = false;
      const ws = new WebSocket(url);
      ws.binaryType = 'arraybuffer';

      const handshakeTimeout = setTimeout(() => {
        if (!settled) {
          settled = true;
          try {
            ws.close();
          } catch {
            // ignore
          }
          reject(new Error('HyperII post-quantum X-Wing handshake timed out.'));
        }
      }, 12_000);

      ws.onerror = () => {
        if (!settled) {
          settled = true;
          clearTimeout(handshakeTimeout);
          reject(new Error('Unable to connect to the HyperII encrypted tunnel.'));
        }
      };

      ws.onclose = () => {
        const wasReady = this.ready;
        this.ready = false;
        this.enclaveRegistered = false;
        this.ws = null;
        if (this.session) {
          try {
            this.session.free();
          } catch {
            // ignore double free
          }
          this.session = null;
        }
        // Keep tab-scoped hcapBundle intact across transient reconnects since the same
        // tab identity seed re-proves possession of the exact same session_hgei via PoP.

        for (const [reqId, req] of this.pending.entries()) {
          clearTimeout(req.timer);
          req.reject(new Error('HyperII tunnel closed before response arrived.'));
          this.pending.delete(reqId);
        }
        this.bulkStreams.clear();

        if (wasReady) {
          this.notifyStatus(false);
          this.scheduleReconnect();
        }
        if (!settled) {
          settled = true;
          clearTimeout(handshakeTimeout);
          reject(new Error('HyperII tunnel closed during handshake.'));
        }
      };

      ws.onmessage = (event) => {
        if (!(event.data instanceof ArrayBuffer)) {
          return;
        }
        const bytes = new Uint8Array(event.data);
        if (bytes.length === 0) return;
        const tag = bytes[0];

        if (tag === TAG_SERVER_HELLO) {
          try {
            const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
            const dcid = view.getBigUint64(1, true);
            const hgeiLen = view.getUint16(9, true);
            const ekOffset = 11 + hgeiLen;
            const serverEk = bytes.slice(ekOffset);

            const identitySeed = loadOrCreateTabIdentitySeed();
            const sess = new HyperIISession(identitySeed, dcid);
            const clientCt = sess.initiate_handshake(serverEk);
            const transportPk = sess.identity_transport_pk();
            const hcapPk = sess.identity_hcap_pk();
            const popSig = sess.sign_handshake_pop(serverEk, clientCt);

            // CLIENT_HELLO (1,249 bytes): [0x02][transport_pk 32B][hcap_pk 32B][client_ct 1120B][sig 64B]
            const clientHello = new Uint8Array(
              1 + transportPk.length + hcapPk.length + clientCt.length + popSig.length,
            );
            let cursor = 0;
            clientHello[cursor] = TAG_CLIENT_HELLO;
            cursor += 1;
            clientHello.set(transportPk, cursor);
            cursor += transportPk.length;
            clientHello.set(hcapPk, cursor);
            cursor += hcapPk.length;
            clientHello.set(clientCt, cursor);
            cursor += clientCt.length;
            clientHello.set(popSig, cursor);

            this.session = sess;
            this.verifiedClientHgei = sess.local_hgei_bech32m();
            ws.send(clientHello);
          } catch (err) {
            if (!settled) {
              settled = true;
              clearTimeout(handshakeTimeout);
              ws.close();
              reject(err instanceof Error ? err : new Error(String(err)));
            }
          }
          return;
        }

        if (tag === TAG_HANDSHAKE_OK) {
          try {
            if (!this.session) throw new Error('Missing WASM session during HANDSHAKE_OK.');
            const welcomePlain = this.session.open_frame(bytes.slice(1));
            const welcome = JSON.parse(textDecoder.decode(welcomePlain)) as {
              ok?: boolean;
              verifiedClientHgei?: string;
            };
            if (welcome.verifiedClientHgei) {
              this.verifiedClientHgei = welcome.verifiedClientHgei;
            }
            this.ws = ws;
            this.ready = true;
            this.reconnectBackoffMs = 1500;
            clearTimeout(handshakeTimeout);
            this.notifyStatus(true);
            if (!settled) {
              settled = true;
              resolve();
            }
          } catch (err) {
            if (!settled) {
              settled = true;
              clearTimeout(handshakeTimeout);
              ws.close();
              reject(err instanceof Error ? err : new Error(String(err)));
            }
          }
          return;
        }

        if (tag === TAG_SEALED_FRAME) {
          this.handleSealedInbound(bytes.slice(1));
        }
      };
    });
  }

  private handleSealedInbound(packet: Uint8Array): void {
    if (!this.session) return;
    let plain: Uint8Array;
    let opId: bigint;
    try {
      plain = this.session.open_frame(packet);
      opId = this.session.last_rx_op_id();
    } catch {
      return;
    }

    if (opId === OP_BULK_CHUNK) {
      if (plain.length < 9) return;
      const dv = new DataView(plain.buffer, plain.byteOffset, plain.byteLength);
      const reqId = dv.getUint32(0, true);
      const flags = plain[8];
      const stream = this.bulkStreams.get(reqId);
      if (stream) {
        const slice = plain.slice(9);
        stream.chunks.push(slice);
        stream.bytes += slice.byteLength;
        if ((flags & 1) === 1) {
          stream.done = true;
          stream.onDone?.();
        }
      }
      return;
    }

    if (opId === OP_RPC_RESPONSE) {
      try {
        const reply = JSON.parse(textDecoder.decode(plain)) as RpcReply;
        const pending = this.pending.get(reply.reqId);
        if (pending) {
          clearTimeout(pending.timer);
          this.pending.delete(reply.reqId);
          pending.resolve(reply);
        }
      } catch {
        // ignore malformed JSON
      }
      return;
    }

    if (opId === OP_LIVE_EVENT) {
      try {
        const msg = JSON.parse(textDecoder.decode(plain)) as RealtimeMessage;
        for (const listener of this.liveEventListeners) {
          try {
            listener(msg);
          } catch {
            // isolate subscriber errors
          }
        }
      } catch {
        // ignore malformed live event
      }
      return;
    }

    if (opId === OP_TELEMETRY_UPDATE) {
      // Consumed passively by browser transport telemetry pipeline
      return;
    }
  }

  /**
   * Seal and send an authenticated RPC frame over the active HyperII tunnel.
   */
  public async invoke<T = Record<string, unknown>>(
    opId: bigint,
    options: {
      trafficClass?: number;
      token?: string | null;
      includeHcap?: boolean;
      hcapOverride?: HcapPresentationWire;
      flipKey?: bigint;
      body?: unknown;
      timeoutMs?: number;
    } = {},
  ): Promise<T> {
    await this.ensureConnected();
    if (!this.ws || !this.session || this.ws.readyState !== WebSocket.OPEN) {
      throw new Error('HyperII encrypted session is not connected.');
    }

    const reqId = this.nextReqId;
    this.nextReqId += 1;

    const trafficClass = options.trafficClass ?? 1;
    const flipKey = options.flipKey ?? 0n;
    const timeoutMs = options.timeoutMs ?? 25_000;

    const envelope: Record<string, unknown> = {
      reqId,
      body: options.body ?? {},
    };
    if (options.token) {
      envelope.token = options.token;
    }
    if (options.hcapOverride) {
      envelope.hcapChain = options.hcapOverride;
    } else if (options.includeHcap) {
      const pres = this.getHCapPresentation();
      if (pres) {
        envelope.hcapChain = pres;
      }
    }

    const payloadBytes = textEncoder.encode(JSON.stringify(envelope));
    const sealed = this.session.seal_frame(trafficClass, flipKey, 0n, opId, payloadBytes);
    const creditBytes = BigInt(16 + ((24 + payloadBytes.length + 7) & ~7));
    this.session.ack_cpcp_credits(trafficClass, creditBytes);

    const frame = new Uint8Array(1 + sealed.length);
    frame[0] = TAG_SEALED_FRAME;
    frame.set(sealed, 1);

    const reply = await new Promise<RpcReply>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(reqId);
        this.bulkStreams.delete(reqId);
        reject(new Error(`HyperII RPC op=${opId.toString()} timed out.`));
      }, timeoutMs);

      this.pending.set(reqId, { resolve, reject, timer });
      this.ws!.send(frame);
    });

    if (!reply.ok) {
      throw new Error(reply.error || `HyperII RPC failed (${reply.status})`);
    }
    return reply.data as T;
  }

  /**
   * Stream a large (~50 MiB) archive export over CPCP Priority Class 3 (`OP_POSTS_EXPORT_STREAM`).
   * Chunks arrive as binary `OP_BULK_CHUNK (101)` frames without blocking P0/P1 traffic.
   */
  public async streamJsonExport(
    token?: string | null,
    targetBytes?: number,
  ): Promise<{ filename: string; blob: Blob; bytes: number }> {
    await this.ensureConnected();
    if (!this.ws || !this.session || this.ws.readyState !== WebSocket.OPEN) {
      throw new Error('HyperII encrypted session is not connected.');
    }

    const reqId = this.nextReqId;
    this.nextReqId += 1;

    const streamState: ActiveBulkStream = { chunks: [], bytes: 0, done: false };
    const finalChunkPromise = new Promise<void>((resolve) => {
      streamState.onDone = resolve;
    });
    this.bulkStreams.set(reqId, streamState);

    const envelope: Record<string, unknown> = {
      reqId,
      body: targetBytes ? { targetBytes } : {},
    };
    if (token) envelope.token = token;

    const payloadBytes = textEncoder.encode(JSON.stringify(envelope));
    const sealed = this.session.seal_frame(3, 0n, 0n, OP_POSTS_EXPORT_STREAM, payloadBytes);
    const creditBytes = BigInt(16 + ((24 + payloadBytes.length + 7) & ~7));
    this.session.ack_cpcp_credits(3, creditBytes);

    const frame = new Uint8Array(1 + sealed.length);
    frame[0] = TAG_SEALED_FRAME;
    frame.set(sealed, 1);

    try {
      const reply = await new Promise<RpcReply>((resolve, reject) => {
        const timer = setTimeout(() => {
          this.pending.delete(reqId);
          this.bulkStreams.delete(reqId);
          reject(new Error('HyperII P3 bulk export stream timed out.'));
        }, 120_000);

        this.pending.set(reqId, { resolve, reject, timer });
        this.ws!.send(frame);
      });

      if (!reply.ok) {
        throw new Error(reply.error || `Export failed (${reply.status})`);
      }

      // Wait for the final P3 chunk (flags & 1) in case the P2 RPC reply preempted it via CPCP
      if (!streamState.done) {
        await Promise.race([
          finalChunkPromise,
          new Promise<void>((_, reject) =>
            setTimeout(() => reject(new Error('Final P3 export chunk timed out.')), 15_000),
          ),
        ]);
      }

      const data = reply.data as { filename?: string; bytes?: number };
      const blobParts = streamState.chunks.map((c) => {
        const copy = new Uint8Array(c.byteLength);
        copy.set(c);
        return copy.buffer;
      });
      const blob = new Blob(blobParts, { type: 'application/json;charset=utf-8' });
      return {
        filename: data.filename || 'standarddispatch-stories.json',
        blob,
        bytes: blob.size,
      };
    } finally {
      this.bulkStreams.delete(reqId);
    }
  }
}

export const hyperiiTunnel = new HyperIITunnelClient();
