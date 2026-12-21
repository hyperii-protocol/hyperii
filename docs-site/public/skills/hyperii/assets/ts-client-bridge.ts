/**
 * HyperII v3.0 — Source-Verified `@hyperii/client` Typed Transport Bridge Blueprint
 *
 * Works identically in React/Next.js ("use client"), Vue/Nuxt, Angular, Svelte 5,
 * and Node.js 20+ ESM runtimes.
 */

import {
  FlipStatus,
  HyperIIClient,
  TrafficClass,
  type AttenuateCapabilityParams,
  type FlipStatusValue,
} from "@hyperii/client";

export type HyperIIErrorCode =
  | "AEAD_TAG_FAIL"
  | "REPLAY_DROPPED"
  | "FLIP_DEDUPLICATED"
  | "HCAP_HOLDER_MISMATCH"
  | "HCAP_REVOKED_CCBF"
  | "0x04_HUMAN_ENCLAVE_REQUIRED"
  | "0x05_AI_TAINT_VIOLATION"
  | "TRANSPORT_ERROR";

export class HyperIIProtocolError extends Error {
  constructor(
    public readonly code: HyperIIErrorCode,
    message: string,
  ) {
    super(`[${code}] ${message}`);
    this.name = "HyperIIProtocolError";
  }
}

export interface DecodedFrame {
  opId: bigint;
  flipStatus: FlipStatusValue;
  payload: Uint8Array;
}

export class HyperIITypedBridge {
  private client: HyperIIClient | null = null;
  private fencingToken = 0n;

  async connect(
    serverHandshakePk: Uint8Array,
    identitySeed?: Uint8Array,
  ): Promise<{ clientHgei: string; ciphertext: Uint8Array; popSignature: Uint8Array }> {
    this.client = await HyperIIClient.create({ identitySeed });
    const ciphertext = this.client.initiateHandshake(serverHandshakePk);
    const popSignature = this.client.signHandshakePop(serverHandshakePk, ciphertext);
    return { clientHgei: this.client.hgei, ciphertext, popSignature };
  }

  /** Seal a read-only query (`P2 Interactive`, `flipKey = 0n`). */
  sealQuery(opId: bigint, body: unknown): Uint8Array {
    return this.requireClient().sealFrame({
      trafficClass: TrafficClass.Interactive,
      flipKey: 0n,
      fencingToken: 0n,
      opId,
      payload: new TextEncoder().encode(JSON.stringify(body)),
    });
  }

  /**
   * Seal a FLIP-protected state mutation (`P1 RealtimeRpc`).
   * Reuse the same `flipKey` across retries of the same logical user action.
   */
  sealMutation(opId: bigint, flipKey: bigint, body: unknown): Uint8Array {
    if (flipKey === 0n) {
      throw new HyperIIProtocolError(
        "TRANSPORT_ERROR",
        "Mutating operations require a non-zero FLIP idempotency key.",
      );
    }
    this.fencingToken += 1n;
    return this.requireClient().sealFrame({
      trafficClass: TrafficClass.RealtimeRpc,
      flipKey,
      fencingToken: this.fencingToken,
      opId,
      payload: new TextEncoder().encode(JSON.stringify(body)),
    });
  }

  /** Authenticate, open, and classify inbound wire frames. */
  openFrame(wireBytes: Uint8Array): DecodedFrame {
    const client = this.requireClient();
    try {
      const payload = client.openFrame(wireBytes);
      return {
        opId: client.lastReceivedOpId(),
        flipStatus: client.lastReceivedFlipStatus(),
        payload,
      };
    } catch (err) {
      throw classifyWireError(err);
    }
  }

  /** Offline monotonic attenuation of a parent HCapTokenV3 inside WebAssembly. */
  attenuateForSubAgent(params: AttenuateCapabilityParams): Uint8Array {
    return this.requireClient().attenuateCapabilityOffline(params);
  }

  /** Always call on component unmount or worker shutdown to free WASM memory. */
  dispose(): void {
    this.client?.dispose();
    this.client = null;
  }

  private requireClient(): HyperIIClient {
    if (!this.client) {
      throw new HyperIIProtocolError("TRANSPORT_ERROR", "Call connect() before sealing frames.");
    }
    return this.client;
  }
}

export function classifyWireError(err: unknown): HyperIIProtocolError {
  const msg = err instanceof Error ? err.message : String(err);
  if (msg.includes("AEAD") || msg.includes("tag")) return new HyperIIProtocolError("AEAD_TAG_FAIL", msg);
  if (msg.includes("replay") || msg.includes("window")) return new HyperIIProtocolError("REPLAY_DROPPED", msg);
  if (msg.includes("holder") || msg.includes("audience")) return new HyperIIProtocolError("HCAP_HOLDER_MISMATCH", msg);
  if (msg.includes("revoked") || msg.includes("CCBF")) return new HyperIIProtocolError("HCAP_REVOKED_CCBF", msg);
  if (msg.includes("0x04") || msg.includes("HITL") || msg.includes("enclave")) {
    return new HyperIIProtocolError("0x04_HUMAN_ENCLAVE_REQUIRED", msg);
  }
  if (msg.includes("0x05") || msg.includes("taint")) {
    return new HyperIIProtocolError("0x05_AI_TAINT_VIOLATION", msg);
  }
  return new HyperIIProtocolError("TRANSPORT_ERROR", msg);
}

export { FlipStatus, TrafficClass };
