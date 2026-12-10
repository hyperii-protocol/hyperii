import * as wasmBg from "../wasm/hyperii_wasm_bg.js";
import type { HyperIISession as WasmHyperIISession } from "../wasm/hyperii_wasm.js";

export type { WasmHyperIISession as HyperIISession };

/** CPCP 4-tier traffic priority classes (`P0` highest .. `P3` bulk). */
export const TrafficClass = {
  /** Control plane, handshakes, health probes, and instant revocations (`P0`). */
  Control: 0,
  /** Low-latency real-time RPC and push updates (`P1`). */
  RealtimeRpc: 1,
  /** Interactive user actions and mutations (`P2`). */
  Interactive: 2,
  /** Background bulk archive exports and large streams (`P3`). */
  Bulk: 3,
} as const;

export type TrafficClassValue = (typeof TrafficClass)[keyof typeof TrafficClass];

/** Fenced Lease-Idempotency Protocol (`FLIP`) evaluation outcome for opened frames. */
export const FlipStatus = {
  None: 0,
  ExecuteFirstTime: 1,
  CoalescedInFlight: 2,
  ReplayedCached: 3,
} as const;

export type FlipStatusValue = (typeof FlipStatus)[keyof typeof FlipStatus];

/** Optional initialization parameters when constructing a {@link HyperIIClient}. */
export interface HyperIIClientOptions {
  /** Arbitrary identity seed bytes used to derive the session's `HgeiV3` keypair. */
  identitySeed?: Uint8Array;
  /** 64-bit destination connection ID (`dcid`) bound to the session transcript. */
  dcid?: bigint;
  /** Optional custom WASM bytes, `URL`, `Response`, or precompiled `WebAssembly.Module`. */
  wasmSource?: BufferSource | URL | Response | WebAssembly.Module;
}

/** Parameters for sealing an encrypted `HES-Aligned v3` frame over `HNX v3`. */
export interface SealFrameParams {
  trafficClass: TrafficClassValue;
  /** Non-zero `FLIP` idempotency key for mutations (use `0n` for read-only queries). */
  flipKey: bigint;
  /** Monotonic `FLIP` fencing token (use `0n` when `flipKey === 0n`). */
  fencingToken: bigint;
  /** Operation identifier defined in the service `.hcs` contract. */
  opId: bigint;
  /** Raw UTF-8 or binary application payload bytes. */
  payload: Uint8Array;
}

/** Parameters for offline monotonic capability attenuation inside browser WebAssembly. */
export interface AttenuateCapabilityParams {
  parentWireBytes: Uint8Array;
  newTokenId: Uint8Array;
  subAgentHgeiBech32m: string;
  subsetOps: Uint32Array | number[];
  narrowerBudget: bigint;
  narrowerExpirySeconds: bigint;
}

let wasmInitPromise: Promise<void> | null = null;

async function loadWasmBytes(
  source?: BufferSource | URL | Response | WebAssembly.Module,
): Promise<BufferSource | WebAssembly.Module> {
  if (source instanceof WebAssembly.Module) {
    return source;
  }
  if (source instanceof Response) {
    return source.arrayBuffer();
  }
  if (source && !(source instanceof URL)) {
    return source;
  }

  const wasmUrl = source ?? new URL("../wasm/hyperii_wasm_bg.wasm", import.meta.url);

  if (wasmUrl.protocol === "file:") {
    const { readFile } = await import("node:fs/promises");
    const buf = await readFile(wasmUrl);
    return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
  }

  const resp = await fetch(wasmUrl);
  if (!resp.ok) {
    throw new Error(`Failed to fetch HyperII WASM module (${resp.status} ${resp.statusText})`);
  }
  return resp.arrayBuffer();
}

/**
 * Initialize the compiled `hyperii-wasm` WebAssembly module once.
 *
 * Works seamlessly across Vite, Next.js, Webpack, modern browsers, Edge workers,
 * and Node.js ESM / Vitest without requiring custom bundler WASM plugins.
 */
export async function initHyperII(
  wasmSource?: BufferSource | URL | Response | WebAssembly.Module,
): Promise<void> {
  if (!wasmInitPromise) {
    wasmInitPromise = (async () => {
      const moduleOrBytes = await loadWasmBytes(wasmSource);
      const imports: WebAssembly.Imports = {
        "./hyperii_wasm_bg.js": wasmBg as unknown as WebAssembly.ModuleImports,
      };
      const result =
        moduleOrBytes instanceof WebAssembly.Module
          ? { instance: await WebAssembly.instantiate(moduleOrBytes, imports) }
          : await WebAssembly.instantiate(moduleOrBytes, imports);

      const exportsObj = result.instance.exports as WebAssembly.Exports & {
        __wbindgen_start?: () => void;
      };
      wasmBg.__wbg_set_wasm(exportsObj);
      exportsObj.__wbindgen_start?.();
    })().catch((err) => {
      wasmInitPromise = null;
      throw err;
    });
  }
  return wasmInitPromise;
}

function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

/**
 * Ergonomic TypeScript client for HyperII v3.0 backed by the `hyperii-wasm` micro-kernel.
 */
export class HyperIIClient {
  private readonly session: WasmHyperIISession;

  private constructor(session: WasmHyperIISession) {
    this.session = session;
  }

  /** Create a new client session with fresh CSPRNG `X-Wing` and `HgeiV3` keys. */
  static async create(options: HyperIIClientOptions = {}): Promise<HyperIIClient> {
    await initHyperII(options.wasmSource);
    const seed = options.identitySeed ?? randomBytes(32);
    const dcid = options.dcid ?? BigInt.asUintN(64, BigInt(Date.now()));
    const session = new wasmBg.HyperIISession(seed, dcid);
    return new HyperIIClient(session);
  }

  /** Create a deterministic session for reproducible KATs and unit testing. */
  static async createDeterministic(
    identitySeed: Uint8Array,
    xwingSeed: Uint8Array,
    dcid = 1n,
    wasmSource?: BufferSource | URL | Response | WebAssembly.Module,
  ): Promise<HyperIIClient> {
    await initHyperII(wasmSource);
    const session = wasmBg.HyperIISession.new_deterministic(identitySeed, xwingSeed, dcid);
    return new HyperIIClient(session);
  }

  /** Canonical Bech32m self-certifying identity (`hgei1...`). */
  get hgei(): string {
    return this.session.local_hgei_bech32m();
  }

  /** Whether the hybrid post-quantum `X-Wing` handshake has completed. */
  get isHandshakeComplete(): boolean {
    return this.session.is_handshake_complete();
  }

  /** Export this session's 1,216-byte `X-Wing` (ML-KEM-768 + X25519) public key. */
  handshakePublicKey(): Uint8Array {
    return this.session.handshake_public_key();
  }

  /** Export this session's 32-byte `TransportKeyCert` Ed25519 public key. */
  transportPublicKey(): Uint8Array {
    return this.session.identity_transport_pk();
  }

  /** Export this session's 32-byte `HcapCapabilityToken` Ed25519 public key. */
  hcapPublicKey(): Uint8Array {
    return this.session.identity_hcap_pk();
  }

  /** Client-side `X-Wing` encapsulation returning the 1,120-byte ciphertext to send to the server. */
  initiateHandshake(peerEncapsulationKey: Uint8Array): Uint8Array {
    return this.session.initiate_handshake(peerEncapsulationKey);
  }

  /** Server-side `X-Wing` decapsulation installing directional `s2c`/`c2s` session keys. */
  completeHandshake(peerCiphertext: Uint8Array): void {
    this.session.complete_handshake(peerCiphertext);
  }

  /** Sign the fresh per-connection Proof-of-Possession handshake transcript. */
  signHandshakePop(serverEncapsulationKey: Uint8Array, clientCiphertext: Uint8Array): Uint8Array {
    return this.session.sign_handshake_pop(serverEncapsulationKey, clientCiphertext);
  }

  /** Seal an `HES-Aligned v3` frame with `CPCP`, `FLIP`, and `ChaCha20-Poly1305` AEAD. */
  sealFrame(params: SealFrameParams): Uint8Array {
    return this.session.seal_frame(
      params.trafficClass,
      params.flipKey,
      params.fencingToken,
      params.opId,
      params.payload,
    );
  }

  /** Authenticate and open an inbound `HNX v3` wire frame, enforcing replay & `FLIP` rules. */
  openFrame(wirePacket: Uint8Array): Uint8Array {
    return this.session.open_frame(wirePacket);
  }

  /** Operation ID of the most recently opened frame. */
  lastReceivedOpId(): bigint {
    return this.session.last_rx_op_id();
  }

  /** `FLIP` evaluation status of the most recently opened frame. */
  lastReceivedFlipStatus(): FlipStatusValue {
    return this.session.last_rx_flip_status() as FlipStatusValue;
  }

  /** Mint a strictly narrower child `HCapTokenV3` completely offline inside WebAssembly. */
  attenuateCapabilityOffline(params: AttenuateCapabilityParams): Uint8Array {
    return this.session.attenuate_hcap_offline(
      params.parentWireBytes,
      params.newTokenId,
      params.subAgentHgeiBech32m,
      params.subsetOps,
      params.narrowerBudget,
      params.narrowerExpirySeconds,
    );
  }

  /** Derive the 32-byte human approver public key for an isolated enclave signing key. */
  static async deriveHumanApproverPublicKey(humanSecretKey32: Uint8Array): Promise<Uint8Array> {
    await initHyperII();
    return wasmBg.HyperIISession.derive_human_approver_pk(humanSecretKey32);
  }

  /** Compute the deterministic 16-byte parameter-committed HITL message digest (`0x04`). */
  static async computeHitlMsgId(
    clientNonce16: Uint8Array,
    opId: number,
    targetResourceId: number,
  ): Promise<Uint8Array> {
    await initHyperII();
    return wasmBg.HyperIISession.compute_hitl_msg_id(clientNonce16, opId, targetResourceId);
  }

  /** Sign a parameter-committed human enclave approval (`HUMAN_ENCLAVE_SIGNATURE`). */
  static async signHumanEnclaveApproval(
    humanSecretKey32: Uint8Array,
    clientNonce16: Uint8Array,
    opId: number,
    targetResourceId: number,
  ): Promise<Uint8Array> {
    await initHyperII();
    return wasmBg.HyperIISession.sign_human_hitl_approval(
      humanSecretKey32,
      clientNonce16,
      opId,
      targetResourceId,
    );
  }

  /** Explicitly free underlying WebAssembly linear memory for this session. */
  dispose(): void {
    this.session.free();
  }
}
