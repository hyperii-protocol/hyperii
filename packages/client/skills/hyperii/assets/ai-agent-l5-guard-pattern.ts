/**
 * HyperII v3.0 — Layer 5 AI-Agent Tool Execution Blueprint (`0x05` Taint + `0x04` Human Enclave)
 *
 * Demonstrates how an autonomous agent executes a privileged tool safely:
 *   1. Never pass raw untrusted LLM/user text straight to privileged sinks (0x05 barrier).
 *   2. Compute a parameter-committed 16-byte HITL digest binding `(nonce16, opId, targetResourceId)`.
 *   3. Request a signature exclusively from an isolated Human Enclave callback (never agent self-signing).
 *   4. Seal the frame with a non-zero FLIP key so retries never duplicate the sensitive tool action.
 */

import { HyperIIClient, TrafficClass } from "@hyperii/client";

export interface PrivilegedToolRequest {
  opId: number;
  targetResourceId: number;
  untrustedLlmText: string;
  flipKey: bigint;
  fencingToken: bigint;
}

export interface HumanApprovalReceipt {
  nonce16: Uint8Array;
  msgId16: Uint8Array;
  signature64: Uint8Array;
}

/** Deterministic client-side pre-sanitizer (server STILL enforces Tainted<T> 0x05 independently). */
export function sanitizeToolMemo(raw: string): string {
  const cleaned = raw.replace(/[^A-Za-z0-9 _.:-]/g, "").trim().slice(0, 240);
  if (!cleaned) {
    throw new Error("[0x05_AI_TAINT_VIOLATION] Sanitized memo is empty after stripping untrusted characters.");
  }
  return cleaned;
}

/**
 * Prepare a Layer 5 protected wire frame for a privileged AI tool invocation.
 *
 * `requestHumanEnclaveSignature` MUST be backed by an out-of-band human approval UI/hardware key
 * whose public key was derived via `HyperIIClient.deriveHumanApproverPublicKey(...)`.
 */
export async function sealPrivilegedAiToolCall(
  client: HyperIIClient,
  req: PrivilegedToolRequest,
  requestHumanEnclaveSignature: (
    nonce16: Uint8Array,
    opId: number,
    targetResourceId: number,
    cleanSummary: string,
  ) => Promise<Uint8Array>,
): Promise<{ wireFrame: Uint8Array; approval: HumanApprovalReceipt }> {
  if (!client.isHandshakeComplete) {
    throw new Error("[TRANSPORT_ERROR] Complete X-Wing handshake before sealing Layer 5 frames.");
  }
  if (req.flipKey === 0n) {
    throw new Error("[FLIP_REQUIRED] Privileged AI actions must supply a non-zero FLIP key.");
  }

  // 1. Pre-sanitize untrusted text (defense-in-depth alongside server-side Rust Tainted<T> 0x05)
  const cleanSummary = sanitizeToolMemo(req.untrustedLlmText);

  // 2. Fresh 16-byte nonce + parameter-committed HITL digest (defeats TOCTOU resource ID swaps)
  const nonce16 = new Uint8Array(16);
  globalThis.crypto.getRandomValues(nonce16);
  const msgId16 = await HyperIIClient.computeHitlMsgId(nonce16, req.opId, req.targetResourceId);

  // 3. Obtain Ed25519 approval signature from isolated Human Enclave (0x04)
  const signature64 = await requestHumanEnclaveSignature(
    nonce16,
    req.opId,
    req.targetResourceId,
    cleanSummary,
  );
  if (signature64.length !== 64) {
    throw new Error("[0x04_HUMAN_ENCLAVE_REQUIRED] Human Enclave signature must be exactly 64 bytes.");
  }

  // 4. Seal over P1 RealtimeRpc with FLIP lease key
  const envelope = {
    opId: req.opId,
    targetResourceId: req.targetResourceId,
    memo: cleanSummary,
    hitlNonceHex: Array.from(nonce16, (b) => b.toString(16).padStart(2, "0")).join(""),
    hitlMsgIdHex: Array.from(msgId16, (b) => b.toString(16).padStart(2, "0")).join(""),
    hitlSigHex: Array.from(signature64, (b) => b.toString(16).padStart(2, "0")).join(""),
  };

  const wireFrame = client.sealFrame({
    trafficClass: TrafficClass.RealtimeRpc,
    flipKey: req.flipKey,
    fencingToken: req.fencingToken,
    opId: BigInt(req.opId),
    payload: new TextEncoder().encode(JSON.stringify(envelope)),
  });

  return {
    wireFrame,
    approval: { nonce16, msgId16, signature64 },
  };
}
