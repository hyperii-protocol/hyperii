import { describe, expect, it } from "vitest";
import { FlipStatus, HyperIIClient, TrafficClass } from "../src/index.js";

describe("@hyperii/client WASM & TypeScript SDK", () => {
  it("completes X-Wing PQ handshake, seals/opens AEAD frames, and blocks replay & tamper", async () => {
    const client = await HyperIIClient.create({
      identitySeed: new TextEncoder().encode("client-seed-01"),
      dcid: 0x0042n,
    });
    const server = await HyperIIClient.create({
      identitySeed: new TextEncoder().encode("server-seed-01"),
      dcid: 0x0042n,
    });

    try {
      expect(client.hgei.startsWith("hgei1")).toBe(true);
      expect(server.hgei.startsWith("hgei1")).toBe(true);
      expect(client.isHandshakeComplete).toBe(false);

      const serverPk = server.handshakePublicKey();
      expect(serverPk.length).toBe(1216);

      const ciphertext = client.initiateHandshake(serverPk);
      expect(ciphertext.length).toBe(1120);
      server.completeHandshake(ciphertext);

      expect(client.isHandshakeComplete).toBe(true);
      expect(server.isHandshakeComplete).toBe(true);

      const popSig = client.signHandshakePop(serverPk, ciphertext);
      expect(popSig.length).toBe(64);

      const payload = new TextEncoder().encode('{"action":"publish","id":42}');
      const wire = client.sealFrame({
        trafficClass: TrafficClass.Interactive,
        flipKey: 0x1001n,
        fencingToken: 1n,
        opId: 7n,
        payload,
      });

      const opened = server.openFrame(wire);
      expect(new TextDecoder().decode(opened)).toBe('{"action":"publish","id":42}');
      expect(server.lastReceivedOpId()).toBe(7n);
      expect(server.lastReceivedFlipStatus()).toBe(FlipStatus.ExecuteFirstTime);

      // Replay of exact wire packet MUST fail 64-packet anti-replay gate
      expect(() => server.openFrame(wire)).toThrow();

      // 1-bit tamper on a fresh frame MUST fail RFC 8439 ChaCha20-Poly1305 AEAD tag
      const wire2 = client.sealFrame({
        trafficClass: TrafficClass.RealtimeRpc,
        flipKey: 0x1002n,
        fencingToken: 2n,
        opId: 8n,
        payload,
      });
      const tampered = new Uint8Array(wire2);
      tampered[tampered.length - 1] ^= 0x01;
      expect(() => server.openFrame(tampered)).toThrow();
    } finally {
      client.dispose();
      server.dispose();
    }
  });

  it("derives parameter-committed HITL msg_id and 64-byte human enclave Ed25519 signature", async () => {
    const humanSk = new Uint8Array(32).fill(0x3a);
    const nonce = new Uint8Array(16).fill(0x7c);

    const pk = await HyperIIClient.deriveHumanApproverPublicKey(humanSk);
    const msgIdA = await HyperIIClient.computeHitlMsgId(nonce, 21, 1);
    const msgIdB = await HyperIIClient.computeHitlMsgId(nonce, 21, 99);
    const sig = await HyperIIClient.signHumanEnclaveApproval(humanSk, nonce, 21, 1);

    expect(pk.length).toBe(32);
    expect(msgIdA.length).toBe(16);
    expect(Buffer.from(msgIdA).equals(Buffer.from(msgIdB))).toBe(false);
    expect(sig.length).toBe(64);
  });
});
